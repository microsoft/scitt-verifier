//! Offline SNP, UVM, platform-policy, leaf CN and policy HOST_DATA appraisal,
//! not a complete MAA signing-key or live-service verdict.
//!
//! A successful appraisal establishes that AMD-authenticated SNP reports in
//! MAA certificate evidence carry a verified UVM endorsement meeting the
//! configured root, EKU, feed and SVN requirements, satisfy the configured
//! per-generation minimum TCB floor with guest debug disabled, bind `HOST_DATA`
//! to the caller's policy digest, and appear on leaf certificates whose
//! subject CN matches `https://<target_host>`. It does not authenticate an MAA
//! signing key (`REPORT_DATA` binding), connection identity, certificate
//! validity window or evidence freshness. Callers must escape untrusted finding
//! text before rendering it.

#[cfg(feature = "azure-attestation")]
mod evidence;
#[cfg(feature = "azure-attestation")]
mod snp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Pass,
    Fail,
    CannotEvaluate,
}

#[derive(Debug, Clone)]
pub struct Requirements {
    pub target_host: String,
    pub uvm_did_x509: String,
    pub uvm_feed: String,
    pub uvm_eku: String,
    pub min_uvm_svn: u64,
    pub min_tcb: Vec<TcbFloor>,
}

#[derive(Debug, Clone)]
pub struct TcbFloor {
    pub generation: String,
    pub reported_tcb: u64,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub label: &'static str,
    pub state: CheckState,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub check: &'static str,
    pub subject: String,
    pub state: CheckState,
    pub detail: String,
    pub expected: Option<String>,
    pub observed: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Appraisal {
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

pub const CHECK_NAMES: &[(&str, &str)] = &[
    ("snp-validation", "SNP report authentication"),
    ("uvm-endorsement", "UVM endorsement"),
    ("platform-policy", "SNP platform acceptance policy"),
    ("cce-policy-host-data", "CCE policy HOST_DATA"),
    ("maa-certificate-cn", "MAA certificate subject CN"),
    (
        "maa-certificate-coverage",
        "MAA evidence certificate coverage",
    ),
];

pub fn unevaluated(reason: &str) -> Appraisal {
    Appraisal {
        checks: CHECK_NAMES
            .iter()
            .map(|&(name, label)| Check {
                name,
                label,
                state: CheckState::CannotEvaluate,
                detail: reason.into(),
            })
            .collect(),
        findings: Vec::new(),
        notes: vec![
            "MAA service signing-key binding (REPORT_DATA / KID / public key) and connection identity are not established".into(),
            "Evidence freshness is not checked".into(),
            "Certificate validity time and revocation are not checked".into(),
            "Certificates without MAA evidence extensions are excluded from the report-evidence scope, not treated as attested signing keys".into(),
            "The certificate response, evidence-container association and service/build metadata have unsigned scope; reports can be copied between containers, and no binding to a live MAA service is established".into(),
        ],
    }
}

/// Appraise MAA certificate evidence against the caller's policy digest and
/// relying-party requirements.
pub fn appraise(
    certs_json: &[u8],
    policy_digest: &[u8; 32],
    requirements: &Requirements,
) -> Appraisal {
    #[cfg(feature = "azure-attestation")]
    {
        evidence::appraise(certs_json, policy_digest, requirements)
    }
    #[cfg(not(feature = "azure-attestation"))]
    {
        let _ = (certs_json, policy_digest, requirements);
        unevaluated("this build does not enable the azure-attestation feature")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unevaluated_never_reports_success_and_explains_limitations() {
        let appraisal = unevaluated("evidence unavailable");
        assert_eq!(appraisal.checks.len(), CHECK_NAMES.len());
        assert!(appraisal
            .checks
            .iter()
            .all(|c| c.state == CheckState::CannotEvaluate));
        assert!(appraisal.notes.iter().any(|n| n.contains("signing-key")));
        assert!(appraisal.notes.iter().any(|n| n.contains("freshness")));
        assert!(appraisal.notes.iter().any(|n| n.contains("unsigned")));
    }

    #[cfg(not(feature = "azure-attestation"))]
    #[test]
    fn feature_off_never_passes() {
        let requirements = Requirements {
            target_host: "attestation.example".into(),
            uvm_did_x509: "did:x509:0:sha256:abc".into(),
            uvm_feed: "ContainerPlat-AMD-UVM".into(),
            uvm_eku: "1.3.6.1.4.1.311.76.59.1.2".into(),
            min_uvm_svn: 104,
            min_tcb: vec![TcbFloor {
                generation: "genoa".into(),
                reported_tcb: 0x541700000000000a,
            }],
        };
        let appraisal = appraise(b"{}", &[0; 32], &requirements);
        assert!(appraisal
            .checks
            .iter()
            .all(|c| c.state == CheckState::CannotEvaluate));
    }
}
