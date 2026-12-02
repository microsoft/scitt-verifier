//! The scoped MAA comparison through the built binary, using real corpus bytes.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

const FIXTURE_TARGET_HOST: &str = "sharedweu.weu.attest.azure.net";
const FIXTURE_UVM_ISSUER: &str = "did:x509:0:sha256:I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s";
const FIXTURE_UVM_EKU: &str = "1.3.6.1.4.1.311.76.59.1.2";
const FIXTURE_UVM_FEED: &str = "ContainerPlat-AMD-UVM";
const FIXTURE_UVM_SVN: u64 = 104;
const FIXTURE_GENOA_TCB: &str = "0x541700000000000a";

fn default_maa_policy(path: Value) -> Value {
    json!({
        "target": {"host": FIXTURE_TARGET_HOST},
        "trust": {
            "uvmIssuer": FIXTURE_UVM_ISSUER,
            "uvmEku": FIXTURE_UVM_EKU
        },
        "binding": {
            "path": path,
            "encoding": "base64",
            "uvmFeed": FIXTURE_UVM_FEED,
            "minUvmSvn": FIXTURE_UVM_SVN,
            "minimumTcb": [
                {"generation": "genoa", "reportedTcb": FIXTURE_GENOA_TCB}
            ]
        }
    })
}

fn run_with_policy(name: &str, maa_policy: Value, bundle: Option<Value>) -> (i32, Value) {
    let corpus = root().join("corpus");
    let mut policy: Value = serde_json::from_slice(include_bytes!(
        "../../../corpus/policies/image-reproduction.json"
    ))
    .unwrap();
    policy["adapters"] = json!({"azure-attestation": maa_policy});
    let dir = root()
        .join("target")
        .join(format!("maa-cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.json");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let evidence = dir.join("evidence");
    if let Some(bundle) = bundle {
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::write(
            evidence.join("maa-evidence.json"),
            serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_scitt-verifier"))
        .arg("verify")
        .arg("--statement")
        .arg(
            corpus
                .join("fixtures")
                .join("image-reproduction")
                .join("statement.cose"),
        )
        .arg("--scitt-keys")
        .arg(corpus.join("fixtures").join("mst-test-scitt-keys.cbor"))
        .arg("--policy")
        .arg(&policy_path)
        .args([
            "--adapter",
            "azure-attestation",
            "--binding-mode",
            "saved-evidence",
        ])
        .arg("--evidence")
        .arg(evidence)
        .args(["--format", "json"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    let record = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid result: {e}; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), record)
}

fn run(name: &str, path: Value, bundle: Option<Value>) -> (i32, Value) {
    run_with_policy(name, default_maa_policy(path), bundle)
}

fn public_bundle() -> Value {
    let certs: Value =
        serde_json::from_slice(include_bytes!("../../../corpus/fixtures/maa-certs.json")).unwrap();
    json!({
        "schemaVersion": 1, "targetHost": FIXTURE_TARGET_HOST,
        "serviceVersion": "metadata-not-an-acceptance-requirement", "certs": certs
    })
}

fn adapter_check<'a>(record: &'a Value, name: &str) -> &'a Value {
    record["appraisal"]["checks"]["adapter"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == name)
        .unwrap()
}

fn assert_statement_accepted(record: &Value) {
    assert_eq!(record["appraisal"]["checks"]["statementSignature"], "pass");
    assert_eq!(record["appraisal"]["checks"]["receiptInclusion"], "pass");
    assert_eq!(record["appraisal"]["checks"]["policy"], "pass");
}

#[test]
fn unavailable_comparison_preserves_explicit_structured_limitations() {
    let (code, record) = run(
        "gaps",
        json!(["security-policy-base64"]),
        Some(public_bundle()),
    );
    assert_eq!(code, 3, "{record}");
    assert_statement_accepted(&record);
    assert_eq!(record["appraisal"]["verdict"], "cannot-evaluate");
    let gaps = record["appraisal"]["notChecked"].as_array().unwrap();
    for code in [
        "MaaSigningKeyBindingNotEstablished",
        "MaaFreshnessNotEstablished",
        "MaaCertificateValidityNotChecked",
        "MaaVersionHeaderNotAttested",
        "MaaCertificateScopeLimited",
        "MaaSavedMetadataUnsigned",
        "MaaAppraisalLimitation",
    ] {
        assert!(gaps.iter().any(|gap| gap["code"] == code), "{code}");
    }
    for removed in [
        "MaaGuestEnforcementNotEstablished",
        "MaaPlatformPolicyNotAppraised",
    ] {
        assert!(
            !gaps.iter().any(|gap| gap["code"] == removed),
            "{removed} should no longer be reported"
        );
    }
    #[cfg(not(feature = "adapter-azure-attestation"))]
    assert!(adapter_check(&record, "snp-validation")["detail"]
        .as_str()
        .unwrap()
        .contains("adapter-azure-attestation"));
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn real_statement_without_the_policy_claim_is_explicitly_unevaluable() {
    let (code, record) = run(
        "absent-policy",
        json!(["security-policy-base64"]),
        Some(public_bundle()),
    );
    assert_eq!(code, 3, "{record}");
    assert_statement_accepted(&record);
    assert!(adapter_check(&record, "cce-policy-host-data")["detail"]
        .as_str()
        .unwrap()
        .contains("no such claim"));
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn missing_saved_evidence_is_reached_after_a_real_claim_is_decoded() {
    // This real fixture's zero-valued source commit is valid base64, but it is
    // deliberately not a CCE policy; it lets this case reach the missing-file check.
    let (code, record) = run("missing-evidence", json!(["source", "commit"]), None);
    assert_eq!(code, 3, "{record}");
    assert_statement_accepted(&record);
    assert!(adapter_check(&record, "snp-validation")["detail"]
        .as_str()
        .unwrap()
        .contains("evidence directory:"));
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn real_snp_reports_fail_a_wrong_statement_claim_digest_regardless_of_version_metadata() {
    // The wrong binding path must fail by digest comparison, not by skipping
    // report authentication or by demanding a matching build string.
    for (name, version) in [
        ("wrong-claim-version", json!("does-not-match-build")),
        ("wrong-claim-no-version", Value::Null),
    ] {
        let mut bundle = public_bundle();
        bundle["serviceVersion"] = version;
        let (code, record) = run(name, json!(["source", "commit"]), Some(bundle));
        assert_eq!(code, 2, "{record}");
        assert_statement_accepted(&record);
        assert_eq!(record["appraisal"]["verdict"], "resource-failed");
        assert_eq!(adapter_check(&record, "snp-validation")["state"], "pass");
        assert_eq!(adapter_check(&record, "uvm-endorsement")["state"], "pass");
        assert_eq!(adapter_check(&record, "platform-policy")["state"], "pass");
        assert_eq!(
            adapter_check(&record, "maa-certificate-cn")["state"],
            "pass"
        );
        assert_eq!(
            adapter_check(&record, "maa-certificate-coverage")["state"],
            "pass"
        );
        assert_eq!(
            adapter_check(&record, "cce-policy-host-data")["state"],
            "fail"
        );
        let notes = record["appraisal"]["notChecked"].as_array().unwrap();
        assert!(
            notes.iter().any(|note| {
                note["code"] == "MaaAppraisalLimitation"
                    && note["message"].as_str().is_some_and(|message| {
                        message.contains("version metadata does not affect acceptance")
                            || message.contains("it was not compared with the statement")
                    })
            }),
            "{record}"
        );
        let checks = record["appraisal"]["checks"]["adapter"].as_array().unwrap();
        assert_eq!(checks.len(), 6);
        assert!(!checks
            .iter()
            .any(|check| check["name"] == "maa-signing-key-binding"));
    }
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn tcb_floor_violation_fails_platform_policy_through_cli() {
    let mut maa_policy = default_maa_policy(json!(["source", "commit"]));
    maa_policy["binding"]["minimumTcb"] = json!([
        {"generation": "genoa", "reportedTcb": "0x581b00000000000a"}
    ]);
    let (code, record) = run_with_policy("tcb-fail", maa_policy, Some(public_bundle()));
    assert_eq!(code, 2, "{record}");
    assert_statement_accepted(&record);
    assert_eq!(record["appraisal"]["verdict"], "resource-failed");
    assert_eq!(adapter_check(&record, "platform-policy")["state"], "fail");
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn unnamed_generation_in_tcb_floor_reports_cannot_evaluate_through_cli() {
    let mut maa_policy = default_maa_policy(json!(["source", "commit"]));
    maa_policy["binding"]["minimumTcb"] = json!([
        {"generation": "milan", "reportedTcb": "0x0101010101010101"}
    ]);
    let (code, record) = run_with_policy("tcb-unnamed", maa_policy, Some(public_bundle()));
    // HOST_DATA also fails for the dummy claim path, so overall exit is 2,
    // while platform-policy itself must report cannot-evaluate.
    assert_eq!(code, 2, "{record}");
    assert_statement_accepted(&record);
    assert_eq!(
        adapter_check(&record, "platform-policy")["state"],
        "cannot-evaluate"
    );
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn wrong_uvm_feed_fails_uvm_endorsement_through_cli() {
    let mut maa_policy = default_maa_policy(json!(["source", "commit"]));
    maa_policy["binding"]["uvmFeed"] = json!("Different-UVM-Feed");
    let (code, record) = run_with_policy("uvm-feed-fail", maa_policy, Some(public_bundle()));
    assert_eq!(code, 2, "{record}");
    assert_statement_accepted(&record);
    assert_eq!(adapter_check(&record, "uvm-endorsement")["state"], "fail");
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn saved_target_metadata_must_still_match_the_selected_policy() {
    let mut bundle = public_bundle();
    bundle["targetHost"] = json!("other.example");
    let (code, record) = run("wrong-target", json!(["source", "commit"]), Some(bundle));
    assert_eq!(code, 3, "{record}");
    assert_statement_accepted(&record);
    assert!(adapter_check(&record, "snp-validation")["detail"]
        .as_str()
        .unwrap()
        .contains("does not exactly match"));
}

#[test]
fn live_maa_missing_endpoint_is_a_usage_error_before_any_input_or_network_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_scitt-verifier"))
        .args([
            "verify",
            "--statement",
            "nonexistent-statement.cose",
            "--policy",
            "nonexistent-policy.json",
            "--online",
            "--adapter",
            "azure-attestation",
            "--binding-mode",
            "live-evidence",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --maa-endpoint"));
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
#[ignore = "requires genuine matching registered statement and saved evidence; set SCITT_MAA_E2E_DIR"]
fn genuine_matching_statement_and_saved_maa_evidence_exit_zero() {
    let dir = PathBuf::from(std::env::var_os("SCITT_MAA_E2E_DIR")
        .expect("set SCITT_MAA_E2E_DIR to a directory with statement.cose, policy.json, keys.cbor and evidence/maa-evidence.json"));
    let output = Command::new(env!("CARGO_BIN_EXE_scitt-verifier"))
        .arg("verify")
        .arg("--statement")
        .arg(dir.join("statement.cose"))
        .arg("--policy")
        .arg(dir.join("policy.json"))
        .arg("--scitt-keys")
        .arg(dir.join("keys.cbor"))
        .args([
            "--adapter",
            "azure-attestation",
            "--binding-mode",
            "saved-evidence",
        ])
        .arg("--evidence")
        .arg(dir.join("evidence"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let record: Value = serde_json::from_slice(&output.stdout).expect("complete JSON verdict");
    assert_statement_accepted(&record);
    assert_eq!(record["appraisal"]["verdict"], "resource-transparent");
    for check in [
        "snp-validation",
        "uvm-endorsement",
        "platform-policy",
        "cce-policy-host-data",
        "maa-certificate-cn",
        "maa-certificate-coverage",
    ] {
        assert_eq!(adapter_check(&record, check)["state"], "pass", "{record}");
    }
    assert!(!record["appraisal"]["notChecked"]
        .as_array()
        .unwrap()
        .is_empty());
}
