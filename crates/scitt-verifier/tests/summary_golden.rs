//! The default text summary of each verify flow, pinned in full.
//!
//! Every other text test asserts a property; these pin the whole layout, so a
//! change to what a reader sees is reviewed as a diff of `tests/golden/`.
//! Each run uses corpus or adapter fixtures and a fixed `--now`, so the bytes
//! are reproducible offline. Set `SCITT_UPDATE_GOLDEN=1` to rewrite the files
//! after an intended change, then review the diff.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn corpus(path: &str) -> PathBuf {
    root().join("corpus").join(path)
}

#[cfg(any(
    feature = "adapter-amd-snp-device",
    feature = "adapter-azure-attestation",
    feature = "adapter-azure-confidential-ledger"
))]
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scitt-golden-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run `verify` with default text output and return (exit code, stdout).
fn summary(statement: &Path, policy: &Path, extra: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_scitt-verifier"))
        .arg("verify")
        .arg("--statement")
        .arg(statement)
        .arg("--scitt-keys")
        .arg(corpus("fixtures/mst-test-scitt-keys.cbor"))
        .arg("--policy")
        .arg(policy)
        .args(["--now", "1800000000"])
        .args(extra)
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    assert!(
        output.stderr.is_empty(),
        "without a terminal nothing but the summary is printed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

fn assert_golden(name: &str, code: i32, text: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.txt"));
    let actual = format!("{text}(exit {code})\n");
    if std::env::var_os("SCITT_UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n");
    assert_eq!(
        actual,
        expected,
        "{} differs; rerun with SCITT_UPDATE_GOLDEN=1 if the change is intended",
        path.display()
    );
    assert_ascii_summary(&actual);
}

/// What every summary must be, whatever the flow.
fn assert_ascii_summary(text: &str) {
    assert!(text.is_ascii(), "the summary is ASCII:\n{text}");
    assert!(!text.contains('\u{1b}'), "no color without a terminal");
    let mut lines = text.lines();
    let headline = lines.next().unwrap();
    assert!(
        ["PASS  ", "FAIL  ", "CANNOT EVALUATE  ", "USAGE ERROR  "]
            .iter()
            .any(|b| headline.starts_with(b)),
        "the verdict comes first: {headline}"
    );
    for line in lines.filter(|l| !l.starts_with("(exit ")) {
        assert!(line.starts_with("  "), "only the headline is unindented");
        assert!(line.len() <= 80 || !line.trim().contains(' '), "{line}");
    }
}

#[test]
fn statement_only() {
    let (code, text) = summary(
        &corpus("fixtures/transparent-statement.cose"),
        &corpus("policies/fixture-mst.json"),
        &[],
    );
    assert_golden("statement-only", code, &text);
}

#[test]
fn image_reproduction() {
    let dir = "fixtures/image-reproduction";
    let (code, text) = summary(
        &corpus(&format!("{dir}/statement.cose")),
        &corpus("policies/image-reproduction.json"),
        &[
            "--binding-mode",
            "saved-evidence",
            "--adapter",
            "image-reproduction",
            "--evidence",
            corpus(dir).to_str().unwrap(),
        ],
    );
    assert_golden("image-reproduction", code, &text);
}

#[cfg(feature = "adapter-amd-snp-device")]
#[test]
fn amd_snp_device() {
    let fixture = |name: &str| {
        std::fs::read(
            root()
                .join("adapters/amd-snp-device/tests/fixtures")
                .join(name),
        )
        .unwrap()
    };
    let evidence = scratch("snp").join("evidence");
    std::fs::create_dir_all(&evidence).unwrap();
    std::fs::write(
        evidence.join("report.bin"),
        fixture("turin_attestation_report.bin"),
    )
    .unwrap();
    std::fs::write(evidence.join("vcek.der"), fixture("turin_vcek.pem")).unwrap();
    let mut chain = fixture("turin_kds_ask.pem");
    chain.extend(fixture("turin_kds_ark.pem"));
    std::fs::write(evidence.join("cert_chain.pem"), chain).unwrap();
    let (code, text) = summary(
        &corpus("fixtures/amd-snp-device/statement.cose"),
        &corpus("policies/amd-snp-device.json"),
        &[
            "--binding-mode",
            "saved-evidence",
            "--adapter",
            "amd-snp-device",
            "--evidence",
            evidence.to_str().unwrap(),
        ],
    );
    let _ = std::fs::remove_dir_all(evidence.parent().unwrap());
    assert_golden("amd-snp-device", code, &text);
}

#[cfg(feature = "adapter-azure-attestation")]
#[test]
fn azure_attestation_mismatch() {
    let dir = scratch("maa");
    let mut policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(corpus("policies/image-reproduction.json")).unwrap())
            .unwrap();
    policy["adapters"] = serde_json::json!({"azure-attestation": {
        "target": {"host": "attestation.example"},
        "binding": {"path": ["source", "commit"], "encoding": "base64"}
    }});
    let policy_path = dir.join("policy.json");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let certs: serde_json::Value =
        serde_json::from_slice(&std::fs::read(corpus("fixtures/maa-certs.json")).unwrap()).unwrap();
    let evidence = dir.join("evidence");
    std::fs::create_dir_all(&evidence).unwrap();
    std::fs::write(
        evidence.join("maa-evidence.json"),
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1, "targetHost": "attestation.example",
            "serviceVersion": "metadata-not-an-acceptance-requirement", "certs": certs
        }))
        .unwrap(),
    )
    .unwrap();
    let (code, text) = summary(
        &corpus("fixtures/image-reproduction/statement.cose"),
        &policy_path,
        &[
            "--binding-mode",
            "saved-evidence",
            "--adapter",
            "azure-attestation",
            "--evidence",
            evidence.to_str().unwrap(),
        ],
    );
    let _ = std::fs::remove_dir_all(dir);
    assert_golden("azure-attestation-mismatch", code, &text);
}

/// Saved evidence that cannot be read: every appraisal check is named as
/// not having run, and nothing about a connection is claimed.
#[cfg(feature = "adapter-azure-confidential-ledger")]
#[test]
fn azure_confidential_ledger_missing_bundle() {
    let dir = scratch("acl");
    let mut policy: serde_json::Value = serde_json::from_slice(
        &std::fs::read(corpus("policies/azure-confidential-ledger.json")).unwrap(),
    )
    .unwrap();
    let statement_policy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(corpus("policies/fixture-mst.json")).unwrap())
            .unwrap();
    policy["assertions"] = statement_policy["assertions"].clone();
    let policy_path = dir.join("policy.json");
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let missing = dir.join("missing-bundle");
    let (code, text) = summary(
        &corpus("fixtures/transparent-statement.cose"),
        &policy_path,
        &[
            "--binding-mode",
            "saved-evidence",
            "--adapter",
            "azure-confidential-ledger",
            "--evidence",
            missing.to_str().unwrap(),
        ],
    );
    let _ = std::fs::remove_dir_all(dir);
    // The missing path is machine-specific; pin the layout around it.
    let text = text.replace(missing.to_str().unwrap(), "<evidence>");
    assert_golden("azure-confidential-ledger-missing-bundle", code, &text);
}
