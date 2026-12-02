//! Requirements for comparing Azure Attestation reports with an accepted statement.

pub use super::acl::{TcbFloorEntry, TrustInputs};
use crate::PathSegment;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MaaPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<MaaTarget>,
    pub trust: TrustInputs,
    pub binding: MaaBinding,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MaaTarget {
    pub host: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Base64,
    Base64url,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MaaBinding {
    pub path: Vec<PathSegment>,
    pub encoding: Encoding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decoded_bytes: Option<usize>,
    /// The UVM feed the endorsement must name, e.g. `ContainerPlat-AMD-UVM`.
    pub uvm_feed: String,
    /// Minimum acceptable UVM guest SVN.
    pub min_uvm_svn: u64,
    /// Minimum reported TCB, per CPU generation.
    pub minimum_tcb: Vec<TcbFloorEntry>,
}

impl MaaPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self
            .target
            .as_ref()
            .is_some_and(|target| target.host.trim().is_empty())
        {
            return Err("target.host is empty".into());
        }
        self.trust.validate()?;
        if self.binding.path.is_empty()
            || self
                .binding
                .path
                .iter()
                .any(|segment| matches!(segment, PathSegment::Text(key) if key.trim().is_empty()))
        {
            return Err("binding.path must be a nonempty claim path".into());
        }
        if self.binding.max_decoded_bytes == Some(0) {
            return Err("binding.maxDecodedBytes must be greater than zero".into());
        }
        if self.binding.uvm_feed.trim().is_empty() {
            return Err("binding.uvmFeed is empty".into());
        }
        if self.binding.minimum_tcb.is_empty() {
            return Err(
                "binding.minimumTcb is empty; an empty floor is not a floor — the \
                 attestation library skips the check entirely, accepting any reported TCB"
                    .into(),
            );
        }
        for (index, entry) in self.binding.minimum_tcb.iter().enumerate() {
            if entry.generation.trim().is_empty() {
                return Err(format!("binding.minimumTcb[{index}].generation is empty"));
            }
            entry
                .value()
                .map_err(|e| format!("binding.minimumTcb[{index}]: {e}"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{Outcome, Policy};
    use serde_json::{json, Value};

    pub(crate) fn document() -> Value {
        json!({
            "policyId": "example", "policyVersion": "1",
            "assertions": {"receiptCount": 1},
            "adapters": {"azure-attestation": {
                "target": {"host": "attestation.example"},
                "trust": {
                    "uvmIssuer": "did:x509:0:sha256:I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s",
                    "uvmEku": "1.3.6.1.4.1.311.76.59.1.2"
                },
                "binding": {
                    "path": ["security-policy-base64"],
                    "encoding": "base64",
                    "uvmFeed": "ContainerPlat-AMD-UVM",
                    "minUvmSvn": 104,
                    "minimumTcb": [
                        {"generation": "genoa", "reportedTcb": "0x541700000000000a"}
                    ]
                }
            }}
        })
    }

    #[test]
    fn committed_azure_attestation_policy_parses_with_the_appraisal_contract() {
        let policy = Policy::from_json(include_bytes!(
            "../../../../corpus/policies/azure-attestation.json"
        ))
        .expect("committed Azure Attestation example policy");
        let adapter = policy.adapters.maa.expect("azure-attestation requirements");
        assert_eq!(
            adapter.target.unwrap().host,
            "example.region.attest.azure.net"
        );
        assert!(adapter.trust.uvm_issuer.starts_with("did:x509:"));
        assert_eq!(adapter.trust.uvm_eku, "1.3.6.1.4.1.311.76.59.1.2");
        assert_eq!(adapter.binding.encoding, super::Encoding::Base64);
        assert_eq!(
            serde_json::to_value(&adapter.binding.path).unwrap(),
            json!(["security-policy-base64"])
        );
        assert_eq!(adapter.binding.max_decoded_bytes, Some(1_048_576));
        assert_eq!(adapter.binding.uvm_feed, "ContainerPlat-AMD-UVM");
        assert_eq!(adapter.binding.min_uvm_svn, 104);
        assert_eq!(adapter.binding.minimum_tcb.len(), 1);
    }

    #[test]
    fn complete_policy_round_trips_and_is_not_empty() {
        let mut value = document();
        let policy = Policy::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(!policy.adapters.is_empty());
        assert_eq!(
            serde_json::to_value(&policy).unwrap()["adapters"]["azure-attestation"],
            value["adapters"]["azure-attestation"]
        );
        value["assertions"] = json!({});
        assert!(Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_ok());
    }

    #[test]
    fn standalone_evaluation_never_skips_adapter_requirements() {
        let policy = Policy::from_json(&serde_json::to_vec(&document()).unwrap()).unwrap();
        let facts = scitt_receipt::StatementFacts {
            receipts_present: 1,
            ..Default::default()
        };
        let decision = policy.evaluate(&facts, 0);
        assert!(decision.results.iter().any(
            |r| r.name == "adapters.azure-attestation" && r.outcome == Outcome::CannotEvaluate
        ));
        assert!(!decision.satisfied());
    }

    #[test]
    fn target_can_be_supplied_by_the_live_cli_without_dropping_binding_requirements() {
        let mut value = document();
        value["adapters"]["azure-attestation"]
            .as_object_mut()
            .unwrap()
            .remove("target");
        let policy = Policy::from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(policy.adapters.maa.as_ref().unwrap().target.is_none());
        assert!(!policy.adapters.is_empty());
        value["adapters"]["azure-attestation"]
            .as_object_mut()
            .unwrap()
            .remove("binding");
        assert!(Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn absent_empty_unknown_and_removed_requirements_are_refused() {
        for (path, replacement) in [
            ("/target/host", json!("")),
            ("/trust/uvmIssuer", json!("not-a-did")),
            (
                "/trust/uvmIssuer",
                json!("did:x509:0:sha256:abc::eku:1.3.6.1.4.1.311.76.59.1.2"),
            ),
            ("/trust/uvmEku", json!("")),
            ("/trust/uvmEku", json!("not-an-oid")),
            ("/binding/path", json!([])),
            ("/binding/maxDecodedBytes", json!(0)),
            ("/binding/uvmFeed", json!("")),
            ("/binding/minimumTcb", json!([])),
            (
                "/binding/minimumTcb",
                json!([{"generation": "", "reportedTcb": "0x1"}]),
            ),
            (
                "/binding/minimumTcb",
                json!([{"generation": "genoa", "reportedTcb": "1234"}]),
            ),
        ] {
            let mut value = document();
            let adapter = &mut value["adapters"]["azure-attestation"];
            if path == "/binding/maxDecodedBytes" {
                adapter["binding"]["maxDecodedBytes"] = replacement;
            } else {
                *adapter.pointer_mut(path).unwrap() = replacement;
            }
            assert!(
                Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
                "{path}"
            );
        }
        for path in ["target", "trust", "binding"] {
            let mut value = document();
            value["adapters"]["azure-attestation"][path]["unknown"] = json!(true);
            assert!(Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        for missing in ["trust", "binding"] {
            let mut value = document();
            value["adapters"]["azure-attestation"]
                .as_object_mut()
                .unwrap()
                .remove(missing);
            assert!(
                Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
                "missing {missing}"
            );
        }
        for missing in ["path", "uvmFeed", "minUvmSvn", "minimumTcb"] {
            let mut value = document();
            value["adapters"]["azure-attestation"]["binding"]
                .as_object_mut()
                .unwrap()
                .remove(missing);
            assert!(
                Policy::from_json(&serde_json::to_vec(&value).unwrap()).is_err(),
                "missing binding.{missing}"
            );
        }
        let mut value = document();
        value["adapters"]["azure-attestation"]["binding"]["buildVersionPath"] =
            json!(["build", "number"]);
        let error = Policy::from_json(&serde_json::to_vec(&value).unwrap()).unwrap_err();
        assert!(error.contains("buildVersionPath"), "{error}");
    }
}
