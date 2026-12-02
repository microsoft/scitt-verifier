//! Offline SNP authenticity and policy HOST_DATA appraisal, not a resource verdict.
//!
//! A successful appraisal establishes only that AMD-authenticated reports
//! contain the caller's policy digest. It does not authenticate an MAA signing
//! key, endpoint or connection, or establish guest execution or enforcement.
//! Callers must escape untrusted finding text before rendering it.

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
    /// Observations about this evidence, such as certificates excluded from
    /// the report scope. The fixed limits of every appraisal are
    /// [`LIMITATIONS`], not repeated here.
    pub notes: Vec<String>,
}

/// One fixed limit of what any appraisal by this crate establishes.
///
/// Identified rather than only described so a caller that already reports a
/// limit in its own terms can recognise it instead of printing it twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limitation {
    pub id: &'static str,
    pub text: &'static str,
}

/// What a passing appraisal does not establish, whatever the evidence.
pub const LIMITATIONS: &[Limitation] = &[
    Limitation {
        id: "service-identity",
        text: "MAA service signing-key, endpoint and connection identity are not established; KID and public-key binding are not checked",
    },
    Limitation {
        id: "freshness",
        text: "Evidence freshness is not checked",
    },
    Limitation {
        id: "guest-enforcement",
        text: "UVM endorsements are not interpreted or checked; guest execution and security-policy enforcement are not validated",
    },
    Limitation {
        id: "platform-policy",
        text: "No relying-party platform acceptance policy, minimum TCB floor, debug restriction or guest SVN minimum is evaluated; SNP authenticity and VCEK/report TCB consistency do not establish such a policy",
    },
    Limitation {
        id: "certificate-validity",
        text: "Certificate validity time and revocation are not checked",
    },
    Limitation {
        id: "certificate-scope",
        text: "Certificates without MAA evidence extensions are excluded from the report-evidence scope, not treated as attested signing keys",
    },
    Limitation {
        id: "unsigned-association",
        text: "The certificate response, evidence-container association and service/build metadata have unsigned scope; reports can be copied between containers, and no binding to a live MAA service is established",
    },
];

pub const CHECK_NAMES: &[(&str, &str)] = &[
    ("snp-validation", "SNP report authentication"),
    ("cce-policy-host-data", "CCE policy HOST_DATA"),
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
        notes: Vec::new(),
    }
}

/// Compare authenticated HOST_DATA to SHA256 of the exact decoded
/// security-policy-base64 bytes from a statement the caller already verified.
pub fn appraise(certs_json: &[u8], policy_digest: &[u8; 32]) -> Appraisal {
    #[cfg(feature = "azure-attestation")]
    {
        evidence::appraise(certs_json, policy_digest)
    }
    #[cfg(not(feature = "azure-attestation"))]
    {
        let _ = (certs_json, policy_digest);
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
        // The limits are stated once, as identified constants, for every
        // appraisal; an unevaluated one must not read as having fewer.
        let text: Vec<_> = LIMITATIONS.iter().map(|l| l.text).collect();
        assert!(text.iter().any(|n| n.contains("endpoint")));
        assert!(text.iter().any(|n| n.contains("freshness")));
        assert!(text.iter().any(|n| n.contains("unsigned")));
        let mut ids: Vec<_> = LIMITATIONS.iter().map(|l| l.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), LIMITATIONS.len(), "limitation ids are unique");
    }

    #[cfg(not(feature = "azure-attestation"))]
    #[test]
    fn feature_off_never_passes() {
        let appraisal = appraise(b"{}", &[0; 32]);
        assert!(appraisal
            .checks
            .iter()
            .all(|c| c.state == CheckState::CannotEvaluate));
    }
}
