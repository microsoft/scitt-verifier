//! Staged SNP, UVM endorsement and platform-policy verification for one MAA
//! evidence-bearing certificate.

use crate::evidence::Evidence;
use crate::{CheckState, Requirements};
use std::collections::BTreeSet;
use tav_caci::snp::report::{AttestationReport, TcbVersionForGeneration, TcbVersionRaw};
use tav_caci::snp::{Cpuid, Generation};
use tav_caci::{synchronous as tav, AciError};

const MAX_GUEST_VMPL: u32 = 3;

#[derive(Debug)]
pub(crate) struct CheckOutcome {
    pub state: CheckState,
    pub detail: String,
}

#[derive(Debug)]
pub(crate) struct VerifiedReport {
    pub host_data: [u8; 32],
    pub uvm_endorsement: CheckOutcome,
    pub platform_policy: CheckOutcome,
}

pub(crate) fn verify(
    evidence: &Evidence,
    policy_digest: &[u8; 32],
    requirements: &Requirements,
) -> Result<VerifiedReport, String> {
    // Stage 1: authenticate the SNP report and AMD certificate chain.
    let chain: Vec<&[u8]> = evidence.chain.iter().map(Vec::as_slice).collect();
    let report = tav::verify_attestation(&evidence.report, &chain)
        .map_err(|e| format!("SNP attestation verification: {}", describe(&e)))?;

    let (platform_policy, validated_floor) = evaluate_platform_policy(&report, requirements);
    let uvm_endorsement = evaluate_uvm_endorsement(
        report,
        evidence,
        policy_digest,
        requirements,
        &platform_policy,
        validated_floor,
    );

    Ok(VerifiedReport {
        host_data: report.host_data,
        uvm_endorsement,
        platform_policy,
    })
}

fn evaluate_platform_policy(
    report: &AttestationReport,
    requirements: &Requirements,
) -> (CheckOutcome, Option<Vec<(Cpuid, TcbVersionRaw)>>) {
    let floor = match tcb_floor(requirements) {
        Ok(floor) => floor,
        Err(reason) => {
            return (
                CheckOutcome {
                    state: CheckState::CannotEvaluate,
                    detail: reason,
                },
                None,
            );
        }
    };

    let generation = match report.cpu_generation() {
        Ok(generation) => generation,
        Err(e) => {
            return (
                CheckOutcome {
                    state: CheckState::CannotEvaluate,
                    detail: format!(
                        "report carries a CPU generation the library cannot decode: {e}"
                    ),
                },
                None,
            );
        }
    };

    if !floor_covers(generation, requirements) {
        let configured: Vec<&str> = requirements
            .min_tcb
            .iter()
            .map(|entry| entry.generation.as_str())
            .collect();
        return (
            CheckOutcome {
                state: CheckState::CannotEvaluate,
                detail: format!(
                    "report is a {generation} part, but the configured TCB floor covers only \
                     [{}]; no minimum TCB was evaluated for this generation",
                    configured.join(", ")
                ),
            },
            None,
        );
    }

    if report.policy().debug() {
        return (
            CheckOutcome {
                state: CheckState::Fail,
                detail: "SNP guest policy allows debug mode".into(),
            },
            Some(floor),
        );
    }

    if report.vmpl.get() > MAX_GUEST_VMPL {
        return (
            CheckOutcome {
                state: CheckState::Fail,
                detail: "SNP report VMPL is outside the guest range".into(),
            },
            Some(floor),
        );
    }

    for (cpuid, min_raw) in &floor {
        let Ok(entry_gen) = Generation::from_cpuid(cpuid) else {
            continue;
        };
        if entry_gen != generation {
            continue;
        }
        let minimum_tcb = TcbVersionForGeneration::new(*min_raw, generation);
        let reported_tcb = TcbVersionForGeneration::new(report.reported_tcb, generation);
        if !matches!(
            minimum_tcb.partial_cmp(&reported_tcb),
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        ) {
            return (
                CheckOutcome {
                    state: CheckState::Fail,
                    detail: format!(
                        "SNP reported TCB {:?} for generation {generation} is below configured \
                         minimum {:?}",
                        report.reported_tcb, minimum_tcb.tcb
                    ),
                },
                Some(floor),
            );
        }
    }

    (
        CheckOutcome {
            state: CheckState::Pass,
            detail: format!(
                "guest debug disabled and reported TCB meets configured minimum for {generation}"
            ),
        },
        Some(floor),
    )
}

fn evaluate_uvm_endorsement(
    report: AttestationReport,
    evidence: &Evidence,
    policy_digest: &[u8; 32],
    requirements: &Requirements,
    platform_policy: &CheckOutcome,
    validated_floor: Option<Vec<(Cpuid, TcbVersionRaw)>>,
) -> CheckOutcome {
    let uvm_bytes = match &evidence.uvm_endorsement {
        Ok(bytes) => bytes,
        Err(reason) => {
            return CheckOutcome {
                state: CheckState::Fail,
                detail: reason.clone(),
            };
        }
    };

    // Build the EKU-qualified did:x509 from configuration before verifying.
    // TAV 2.x requires `::eku:<oid>` and matches it against the endorsement's
    // issuer, and we also enforce the same predicate with our own resolver.
    let uvm_did = match trusted_uvm_did(requirements) {
        Ok(did) => did,
        Err(reason) => {
            return CheckOutcome {
                state: CheckState::CannotEvaluate,
                detail: reason,
            };
        }
    };

    // Stage 2: authenticate UVM endorsement signature, x5chain, and did:x509 (root + EKU).
    let uvm = match tav::verify_uvm_endorsement(uvm_bytes, &uvm_did) {
        Ok(uvm) => uvm,
        Err(e) => {
            return CheckOutcome {
                state: CheckState::Fail,
                detail: format!("UVM endorsement did not verify: {}", describe(&e)),
            };
        }
    };

    // Enforce the same EKU predicate through this workspace's did:x509 resolver.
    if let Err(reason) = enforce_uvm_eku(uvm_bytes, &uvm_did) {
        return CheckOutcome {
            state: CheckState::Fail,
            detail: reason,
        };
    }

    // If the report itself failed guest debug/VMPL checks, verify_caci_attestation
    // rejects before inspecting UVM feed/SVN/measurement.
    if report.policy().debug() || report.vmpl.get() > MAX_GUEST_VMPL {
        return CheckOutcome {
            state: CheckState::CannotEvaluate,
            detail: "UVM feed, SVN and launch-measurement binding were not evaluated because the \
                     SNP report failed guest policy or VMPL checks"
                .into(),
        };
    }

    // Stage 3: authoritative CACI appraisal of UVM feed, min SVN and launch
    // measurement == report.measurement. When platform_policy passed, pass the
    // real TCB floor (and policy_digest when HOST_DATA matches) so tav_caci
    // enforces every check as a fail-closed backstop. When platform_policy was
    // Fail/CannotEvaluate (TCB floor shortfall or unnamed generation), omit the
    // TCB floor here only so UVM feed/SVN/measurement can still be reported
    // independently while platform_policy keeps the overall verdict non-pass.
    let caci_floor = if platform_policy.state == CheckState::Pass {
        validated_floor.unwrap_or_default()
    } else {
        Vec::new()
    };
    let expected_host_data = if report.host_data == *policy_digest {
        *policy_digest
    } else {
        report.host_data
    };

    match tav::verify_caci_attestation(
        report,
        caci_floor,
        vec![expected_host_data],
        &uvm,
        &requirements.uvm_feed,
        requirements.min_uvm_svn,
    ) {
        Ok(_) => CheckOutcome {
            state: CheckState::Pass,
            detail: format!(
                "UVM endorsement authenticated (root, EKU, feed {:?}, SVN >= {}) and bound to \
                 SNP launch measurement",
                requirements.uvm_feed, requirements.min_uvm_svn
            ),
        },
        Err(e) => CheckOutcome {
            state: CheckState::Fail,
            detail: format!(
                "UVM endorsement did not meet configured requirements: {}",
                describe(&e)
            ),
        },
    }
}

fn floor_covers(generation: Generation, requirements: &Requirements) -> bool {
    requirements.min_tcb.iter().any(|floor| {
        cpuid_for(&floor.generation)
            .ok()
            .and_then(|cpuid| Generation::from_cpuid(&cpuid).ok())
            .is_some_and(|configured| configured == generation)
    })
}

fn tcb_floor(requirements: &Requirements) -> Result<Vec<(Cpuid, TcbVersionRaw)>, String> {
    if requirements.min_tcb.is_empty() {
        return Err(
            "no minimum TCB is configured; an empty floor is not a floor, and would accept \
             any reported TCB"
                .into(),
        );
    }
    let mut seen = BTreeSet::new();
    requirements
        .min_tcb
        .iter()
        .map(|floor| {
            let cpuid = cpuid_for(&floor.generation)?;
            if !seen.insert(cpuid.0) {
                return Err(format!(
                    "duplicate CPU generation '{}' in the configured TCB floor",
                    floor.generation
                ));
            }
            Ok((
                cpuid,
                TcbVersionRaw {
                    raw: floor.reported_tcb.to_le_bytes(),
                },
            ))
        })
        .collect()
}

fn cpuid_for(generation: &str) -> Result<Cpuid, String> {
    let raw: u32 = match generation.to_ascii_lowercase().as_str() {
        "milan" => 0x00A0_0F00,
        "genoa" => 0x00A1_0F00,
        "turin" => 0x00B0_0F00,
        other => {
            return Err(format!(
                "unknown CPU generation '{other}' in the configured TCB floor; expected one of \
                 milan, genoa, turin"
            ))
        }
    };
    Ok(Cpuid::from(raw))
}

fn trusted_uvm_did(requirements: &Requirements) -> Result<String, String> {
    if requirements.uvm_eku.is_empty() {
        return Err(
            "no UVM endorsement EKU is configured; a root pin alone does not constrain the \
             UVM signer role"
                .into(),
        );
    }
    Ok(format!(
        "{}::eku:{}",
        requirements.uvm_did_x509, requirements.uvm_eku
    ))
}

fn enforce_uvm_eku(uvm_endorsement: &[u8], did: &str) -> Result<(), String> {
    use scitt_receipt::didx509;

    let sign1 = scitt_receipt::Sign1::parse(uvm_endorsement)
        .map_err(|e| format!("the UVM endorsement is not a COSE_Sign1 document: {e}"))?;
    let chain = sign1.x5chain();
    if chain.is_empty() {
        return Err(
            "the UVM endorsement carries no x5chain to resolve its did:x509 against".into(),
        );
    }

    let parsed = didx509::parse(did)
        .map_err(|e| format!("the configured UVM did:x509 is not usable as written: {e}"))?;

    match didx509::resolve(&parsed, &chain) {
        Ok(didx509::Resolution::Matched { .. }) => Ok(()),
        Ok(didx509::Resolution::Mismatch(why)) => Err(format!(
            "the UVM endorsement does not satisfy the configured did:x509: {why}"
        )),
        Ok(didx509::Resolution::Unsupported(what)) => Err(format!(
            "the configured UVM did:x509 uses something this build cannot check: {what}"
        )),
        Err(e) => Err(format!(
            "the UVM endorsement's did:x509 could not be resolved: {e}"
        )),
    }
}

fn describe(error: &AciError) -> String {
    format!("{error:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TcbFloor;

    fn requirements(min_tcb: Vec<TcbFloor>) -> Requirements {
        Requirements {
            target_host: "sharedweu.weu.attest.azure.net".into(),
            uvm_did_x509: "did:x509:0:sha256:I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s".into(),
            uvm_feed: "ContainerPlat-AMD-UVM".into(),
            uvm_eku: "1.3.6.1.4.1.311.76.59.1.2".into(),
            min_uvm_svn: 104,
            min_tcb,
        }
    }

    #[test]
    fn each_generation_name_maps_to_a_cpuid_the_library_decodes_the_same_way() {
        for (name, expected) in [
            ("milan", Generation::Milan),
            ("genoa", Generation::Genoa),
            ("turin", Generation::Turin),
        ] {
            let cpuid = cpuid_for(name).unwrap();
            assert_eq!(Generation::from_cpuid(&cpuid).unwrap(), expected);
        }
        assert!(cpuid_for("unknown").is_err());
    }

    #[test]
    fn empty_or_duplicate_tcb_floor_is_refused() {
        assert!(tcb_floor(&requirements(vec![])).is_err());
        assert!(tcb_floor(&requirements(vec![
            TcbFloor {
                generation: "genoa".into(),
                reported_tcb: 1,
            },
            TcbFloor {
                generation: "Genoa".into(),
                reported_tcb: 2,
            },
        ]))
        .is_err());
    }

    #[test]
    fn floor_coverage_requires_matching_generation() {
        let milan_only = requirements(vec![TcbFloor {
            generation: "milan".into(),
            reported_tcb: 1,
        }]);
        assert!(floor_covers(Generation::Milan, &milan_only));
        assert!(!floor_covers(Generation::Genoa, &milan_only));
    }
}
