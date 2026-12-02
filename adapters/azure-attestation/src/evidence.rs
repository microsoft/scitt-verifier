use crate::{Appraisal, CheckState, Finding, Requirements};
use scitt_receipt::base64::{decode, Alphabet};
use serde::Deserialize;
use tav_crypto::CertificateBackend;

const MAX_JSON: usize = 16 * 1024 * 1024;
const MAX_KEYS: usize = 64;
const MAX_CERT: usize = 1024 * 1024;
const MAX_ENDORSEMENTS: usize = 1024 * 1024;
const MAX_CHAIN: usize = 8;
const EVIDENCE_OID: &str = "1.3.6.1.4.1.311.105.1000.1";
const TYPE_OID: &str = "1.3.6.1.4.1.311.105.1000.2";

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    x5c: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawEvidence {
    snp_report: String,
    vcek_cert_chain: String,
    #[serde(default)]
    endorsements: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawEndorsements {
    uvm: Vec<String>,
}

pub(crate) struct Evidence {
    pub report: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub uvm_endorsement: Result<Vec<u8>, String>,
    pub subject_cns: Result<Vec<String>, String>,
}

fn bounded_decode(text: &str, alphabet: Alphabet, limit: usize) -> Result<Vec<u8>, String> {
    if text.len() > limit.div_ceil(3) * 4 {
        return Err(format!("encoded value exceeds {limit} decoded bytes"));
    }
    let bytes = decode(alphabet, text)?;
    if bytes.len() > limit {
        return Err(format!("decoded value exceeds {limit} bytes"));
    }
    Ok(bytes)
}

// The extension asserts one DER UTF8String. Accepting other wrappers could
// disagree with the issuer about which bytes constitute its value.
fn utf8_string(der: &[u8]) -> Result<&str, String> {
    if der.first() != Some(&0x0c) {
        return Err("MAA extension is not a DER UTF8String".into());
    }
    let first = *der.get(1).ok_or("truncated DER UTF8String")?;
    let (length, offset) = if first < 128 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || der.len() < 2 + count || der[2] == 0 {
            return Err("invalid DER UTF8String length".into());
        }
        let length = der[2..2 + count]
            .iter()
            .fold(0usize, |n, b| (n << 8) | usize::from(*b));
        if length < 128 {
            return Err("nonminimal DER UTF8String length".into());
        }
        (length, 2 + count)
    };
    if der.len().checked_sub(offset) != Some(length) {
        return Err("DER UTF8String length does not cover exactly its value".into());
    }
    core::str::from_utf8(&der[offset..]).map_err(|_| "MAA extension is not UTF-8".into())
}

fn parse_uvm_endorsement(raw: Option<&serde_json::Value>) -> Result<Vec<u8>, String> {
    let encoded = raw
        .ok_or_else(|| "MAA evidence is missing Endorsements".to_string())?
        .as_str()
        .ok_or_else(|| "MAA Endorsements must be a base64url-encoded JSON string".to_string())?;
    let json_bytes = bounded_decode(encoded, Alphabet::UrlSafe, MAX_ENDORSEMENTS)
        .map_err(|e| format!("MAA Endorsements base64url: {e}"))?;
    let endorsements: RawEndorsements =
        serde_json::from_slice(&json_bytes).map_err(|e| format!("MAA Endorsements JSON: {e}"))?;
    if endorsements.uvm.len() != 1 {
        return Err(format!(
            "MAA Endorsements.Uvm must contain exactly 1 endorsement, got {}",
            endorsements.uvm.len()
        ));
    }
    bounded_decode(&endorsements.uvm[0], Alphabet::UrlSafe, MAX_ENDORSEMENTS)
        .map_err(|e| format!("MAA UVM endorsement base64url: {e}"))
}

fn parse_evidence(
    raw: &[u8],
    subject_cns: Result<Vec<String>, String>,
) -> Result<Evidence, String> {
    let raw: RawEvidence =
        serde_json::from_str(utf8_string(raw)?).map_err(|e| format!("MAA evidence JSON: {e}"))?;
    let report = bounded_decode(&raw.snp_report, Alphabet::UrlSafe, 1184)?;
    if report.len() != 1184 {
        return Err(format!(
            "SNP report must be 1184 bytes, got {}",
            report.len()
        ));
    }
    let pem = bounded_decode(&raw.vcek_cert_chain, Alphabet::UrlSafe, MAX_CERT)?;
    let pem = core::str::from_utf8(&pem).map_err(|_| "AMD chain is not UTF-8 PEM")?;
    let chain = scitt_receipt::chain::parse_pem_certificates(pem)
        .map_err(|e| format!("AMD certificate chain: {e}"))?;
    if chain.len() != 3 {
        return Err("AMD chain must contain exactly [vcek, ask, ark]".into());
    }
    let uvm_endorsement = parse_uvm_endorsement(raw.endorsements.as_ref());
    Ok(Evidence {
        report,
        chain,
        uvm_endorsement,
        subject_cns,
    })
}

const OID_COMMON_NAME_DER: &[u8] = &[0x55, 0x04, 0x03];

fn read_tlv_strict(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *der.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *der.get(1)?;
    let (length, offset) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || der.len() < 2 + count || der[2] == 0 {
            return None;
        }
        let length = der[2..2 + count]
            .iter()
            .fold(0usize, |n, b| (n << 8) | usize::from(*b));
        if length < 0x80 {
            return None;
        }
        (length, 2 + count)
    };
    let end = offset.checked_add(length)?;
    let value = der.get(offset..end)?;
    let rest = der.get(end..)?;
    Some((tag, value, rest))
}

/// Strictly extract every Common Name (`2.5.4.3`) attribute from a DER X.509 `Name`.
///
/// Unlike `scitt_receipt::der::parse_name_attributes` (which is for display and
/// silently skips BMPString, UniversalString, and undecodable attributes), this
/// counts every CN attribute and rejects malformed DER or unsupported encodings
/// so a conflicting CN cannot hide behind an unsupported string tag.
fn parse_subject_cns_strict(name_der: &[u8]) -> Result<Vec<String>, String> {
    let Some((0x30, mut rdns, [])) = read_tlv_strict(name_der) else {
        return Err("certificate subject Name is malformed DER".into());
    };
    let mut cn_count = 0usize;
    let mut cns = Vec::new();
    let mut unsupported_encoding: Option<String> = None;

    while !rdns.is_empty() {
        let Some((0x31, mut pairs, rest)) = read_tlv_strict(rdns) else {
            return Err("certificate subject RDN is malformed DER".into());
        };
        rdns = rest;
        if pairs.is_empty() {
            return Err("certificate subject contains an empty RDN".into());
        }
        while !pairs.is_empty() {
            let Some((0x30, pair, pair_rest)) = read_tlv_strict(pairs) else {
                return Err("certificate subject AttributeTypeAndValue is malformed DER".into());
            };
            pairs = pair_rest;
            let Some((0x06, oid_bytes, after_oid)) = read_tlv_strict(pair) else {
                return Err("certificate subject attribute OID is malformed DER".into());
            };
            let Some((value_tag, value_bytes, [])) = read_tlv_strict(after_oid) else {
                return Err("certificate subject attribute value is malformed DER".into());
            };
            if oid_bytes != OID_COMMON_NAME_DER {
                continue;
            }
            cn_count += 1;
            if !matches!(value_tag, 0x0c | 0x13 | 0x16 | 0x14) {
                if unsupported_encoding.is_none() {
                    unsupported_encoding = Some(format!(
                        "leaf certificate subject CN uses unsupported DER string encoding (tag 0x{value_tag:02x})"
                    ));
                }
                continue;
            }
            match core::str::from_utf8(value_bytes) {
                Ok(text) => cns.push(text.to_string()),
                Err(_) => {
                    if unsupported_encoding.is_none() {
                        unsupported_encoding =
                            Some("leaf certificate subject CN bytes are not valid UTF-8".into());
                    }
                }
            }
        }
    }

    if cn_count > 1 {
        return Err(format!(
            "leaf evidence certificate carries multiple subject CN attributes ({cn_count})"
        ));
    }
    if let Some(reason) = unsupported_encoding {
        return Err(reason);
    }
    Ok(cns)
}

fn subject_cns(
    cert: &<tav_crypto::Crypto as CertificateBackend>::Certificate,
) -> Result<Vec<String>, String> {
    let subject_der = <tav_crypto::Crypto as CertificateBackend>::subject_name_der(cert)
        .map_err(|e| format!("reading certificate subject: {e}"))?;
    parse_subject_cns_strict(&subject_der)
}

fn key_evidence(key: &Key) -> Result<Option<Evidence>, String> {
    if key.x5c.is_empty() || key.x5c.len() > MAX_CHAIN {
        return Err(format!("x5c must contain 1..={MAX_CHAIN} certificates"));
    }
    let mut evidence = None;
    for (index, encoded) in key.x5c.iter().enumerate() {
        let der = bounded_decode(encoded, Alphabet::Standard, MAX_CERT)?;
        let cert = scitt_receipt::der::parse_certificate(&der)
            .map_err(|e| format!("invalid x5c certificate: {e}"))?;
        let raw = <tav_crypto::Crypto as CertificateBackend>::get_extension_value_by_oid(
            &cert,
            EVIDENCE_OID,
        )
        .map_err(|e| format!("reading MAA evidence extension: {e}"))?;
        let kind =
            <tav_crypto::Crypto as CertificateBackend>::get_extension_value_by_oid(&cert, TYPE_OID)
                .map_err(|e| format!("reading MAA evidence type: {e}"))?;
        match (raw, kind) {
            (None, None) => {}
            (Some(raw), Some(kind)) if index == 0 => {
                if utf8_string(&kind)? != "acisevsnp" {
                    return Err("unsupported MAA evidence type; expected acisevsnp".into());
                }
                let cns = subject_cns(&cert);
                evidence = Some(parse_evidence(&raw, cns)?);
            }
            (Some(_), Some(_)) => {
                return Err("MAA evidence is on a non-leaf x5c certificate".into());
            }
            _ => return Err("MAA evidence and type extensions must both be present".into()),
        }
    }
    Ok(evidence)
}

fn finding(
    appraisal: &mut Appraisal,
    check: &'static str,
    subject: &str,
    state: CheckState,
    detail: impl Into<String>,
) {
    appraisal.findings.push(Finding {
        check,
        subject: subject.into(),
        state,
        detail: detail.into(),
        expected: None,
        observed: None,
    });
}

pub(crate) fn appraise(json: &[u8], digest: &[u8; 32], requirements: &Requirements) -> Appraisal {
    let mut appraisal = crate::unevaluated("no evidence-bearing certificate report was appraised");
    let keys = if json.len() > MAX_JSON {
        Err(format!("certificate response exceeds {MAX_JSON} bytes"))
    } else {
        serde_json::from_slice::<KeySet>(json)
            .map_err(|e| format!("certificate response JSON: {e}"))
            .and_then(|set| {
                if set.keys.is_empty() || set.keys.len() > MAX_KEYS {
                    Err(format!(
                        "certificate response must contain 1..={MAX_KEYS} keys"
                    ))
                } else {
                    Ok(set.keys)
                }
            })
    };
    match keys {
        Err(error) => finding(
            &mut appraisal,
            "maa-certificate-coverage",
            "response",
            CheckState::Fail,
            error,
        ),
        Ok(keys) => {
            let mut reports = 0;
            for (index, key) in keys.iter().enumerate() {
                let subject = format!("certificate[{index}]");
                match key_evidence(key) {
                    Err(error) => incomplete(&mut appraisal, &subject, &error),
                    Ok(None) => appraisal.notes.push(format!(
                        "{subject}: no MAA evidence extensions; excluded from report-evidence scope"
                    )),
                    Ok(Some(evidence)) => {
                        reports += 1;
                        appraise_report(&mut appraisal, &subject, &evidence, digest, requirements);
                    }
                }
            }
            if reports == 0 {
                finding(
                    &mut appraisal,
                    "maa-certificate-coverage",
                    "response",
                    CheckState::CannotEvaluate,
                    "no evidence-bearing certificate reports; ordinary certificates are excluded, not attested",
                );
            }
        }
    }
    for check in &mut appraisal.checks {
        let findings: Vec<_> = appraisal
            .findings
            .iter()
            .filter(|f| f.check == check.name)
            .collect();
        if findings.is_empty() {
            continue;
        }
        check.state = if findings.iter().any(|f| f.state == CheckState::Fail) {
            CheckState::Fail
        } else if findings
            .iter()
            .any(|f| f.state == CheckState::CannotEvaluate)
        {
            CheckState::CannotEvaluate
        } else {
            CheckState::Pass
        };
        check.detail = findings
            .iter()
            .map(|f| format!("{}: {}", f.subject, f.detail))
            .collect::<Vec<_>>()
            .join("; ");
    }
    appraisal
}

fn check_subject_cn(
    appraisal: &mut Appraisal,
    subject: &str,
    evidence: &Evidence,
    requirements: &Requirements,
) {
    if requirements.target_host.trim().is_empty() {
        finding(
            appraisal,
            "maa-certificate-cn",
            subject,
            CheckState::CannotEvaluate,
            "no target host was configured for certificate CN comparison",
        );
        return;
    }
    let expected = format!("https://{}", requirements.target_host);
    let cns = match &evidence.subject_cns {
        Ok(cns) => cns,
        Err(reason) => {
            finding(
                appraisal,
                "maa-certificate-cn",
                subject,
                CheckState::Fail,
                reason.clone(),
            );
            let entry = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            entry.expected = Some(expected);
            return;
        }
    };
    match cns.as_slice() {
        [observed] if observed == &expected => {
            finding(
                appraisal,
                "maa-certificate-cn",
                subject,
                CheckState::Pass,
                "leaf evidence certificate subject CN matches https://<target_host>",
            );
            let entry = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            entry.expected = Some(expected);
            entry.observed = Some(observed.clone());
        }
        [observed] => {
            finding(
                appraisal,
                "maa-certificate-cn",
                subject,
                CheckState::Fail,
                "leaf evidence certificate subject CN does not match https://<target_host>",
            );
            let entry = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            entry.expected = Some(expected);
            entry.observed = Some(observed.clone());
        }
        [] => {
            finding(
                appraisal,
                "maa-certificate-cn",
                subject,
                CheckState::Fail,
                "leaf evidence certificate has no subject CN",
            );
            let entry = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            entry.expected = Some(expected);
        }
        many => {
            finding(
                appraisal,
                "maa-certificate-cn",
                subject,
                CheckState::Fail,
                "leaf evidence certificate carries multiple subject CN attributes",
            );
            let entry = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            entry.expected = Some(expected);
            entry.observed = Some(many.join(", "));
        }
    }
}

fn appraise_report(
    appraisal: &mut Appraisal,
    subject: &str,
    evidence: &Evidence,
    digest: &[u8; 32],
    requirements: &Requirements,
) {
    check_subject_cn(appraisal, subject, evidence, requirements);
    match crate::snp::verify(evidence, digest, requirements) {
        Err(error) => incomplete(appraisal, subject, &error),
        Ok(verified) => {
            finding(
                appraisal,
                "snp-validation",
                subject,
                CheckState::Pass,
                "SNP report signature and AMD collateral authenticated",
            );
            finding(
                appraisal,
                "uvm-endorsement",
                subject,
                verified.uvm_endorsement.state,
                verified.uvm_endorsement.detail,
            );
            finding(
                appraisal,
                "platform-policy",
                subject,
                verified.platform_policy.state,
                verified.platform_policy.detail,
            );
            finding(
                appraisal,
                "cce-policy-host-data",
                subject,
                if verified.host_data == *digest {
                    CheckState::Pass
                } else {
                    CheckState::Fail
                },
                "compared authenticated HOST_DATA to SHA256 of the exact decoded security-policy-base64 bytes supplied by the caller",
            );
            let comparison = appraisal
                .findings
                .last_mut()
                .expect("finding just inserted");
            comparison.expected = Some(hex(digest));
            comparison.observed = Some(hex(&verified.host_data));
            finding(
                appraisal,
                "maa-certificate-coverage",
                subject,
                CheckState::Pass,
                "certificate report evidence was appraised; this does not authenticate its signing key or service association",
            );
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn incomplete(appraisal: &mut Appraisal, subject: &str, detail: &str) {
    for check in ["snp-validation", "maa-certificate-coverage"] {
        finding(appraisal, check, subject, CheckState::Fail, detail);
    }
    for check in ["uvm-endorsement", "platform-policy", "cce-policy-host-data"] {
        finding(
            appraisal,
            check,
            subject,
            CheckState::CannotEvaluate,
            "no authenticated report was available for this certificate",
        );
    }
    if !appraisal
        .findings
        .iter()
        .any(|f| f.check == "maa-certificate-cn" && f.subject == subject)
    {
        finding(
            appraisal,
            "maa-certificate-cn",
            subject,
            CheckState::CannotEvaluate,
            "certificate subject CN was not evaluated because certificate evidence could not be parsed",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TcbFloor;

    const PUBLIC_CERTS: &[u8] = include_bytes!("../../../corpus/fixtures/maa-certs.json");

    fn public_policy_digest() -> [u8; 32] {
        [
            0x01, 0x78, 0x24, 0x0e, 0xff, 0x4e, 0xf9, 0x68, 0xef, 0xdc, 0xd7, 0x35, 0xb8, 0xbc,
            0xee, 0x63, 0x57, 0x8c, 0x4e, 0xb9, 0xe4, 0x26, 0x41, 0x78, 0xf7, 0x47, 0xdf, 0x14,
            0x9b, 0xf5, 0x7b, 0xff,
        ]
    }

    fn public_requirements() -> Requirements {
        Requirements {
            target_host: "sharedweu.weu.attest.azure.net".into(),
            uvm_did_x509: "did:x509:0:sha256:I__iuL25oXEVFdTP_aBLx_eT1RPHbCQ_ECBQfYZpt9s".into(),
            uvm_feed: "ContainerPlat-AMD-UVM".into(),
            uvm_eku: "1.3.6.1.4.1.311.76.59.1.2".into(),
            min_uvm_svn: 104,
            min_tcb: vec![TcbFloor {
                generation: "genoa".into(),
                reported_tcb: 0x541700000000000a,
            }],
        }
    }

    fn appraise_public(json: &[u8]) -> Appraisal {
        appraise(json, &public_policy_digest(), &public_requirements())
    }

    fn state(appraisal: &Appraisal, name: &str) -> CheckState {
        appraisal
            .checks
            .iter()
            .find(|c| c.name == name)
            .unwrap()
            .state
    }

    fn all_pass(appraisal: &Appraisal) {
        assert_eq!(appraisal.checks.len(), crate::CHECK_NAMES.len());
        assert!(
            appraisal.checks.iter().all(|c| c.state == CheckState::Pass),
            "{appraisal:#?}"
        );
    }

    #[test]
    fn malformed_duplicate_and_empty_responses_fail_closed() {
        let reqs = public_requirements();
        for json in [
            b"not JSON".as_slice(),
            br#"{"keys":[]}"#,
            br#"{"keys":[],"keys":[]}"#,
            br#"{"keys":[{"x5c":[]}]}"#,
            br#"{"keys":[{"x5c":["bm90IGEgY2VydA=="]}]}"#,
        ] {
            let result = appraise(json, &[0; 32], &reqs);
            assert_eq!(state(&result, "maa-certificate-coverage"), CheckState::Fail);
            assert_ne!(state(&result, "snp-validation"), CheckState::Pass);
        }
    }

    #[test]
    fn response_key_count_and_certificate_sizes_are_bounded() {
        let reqs = public_requirements();
        let oversized = vec![b' '; MAX_JSON + 1];
        assert_eq!(
            state(
                &appraise(&oversized, &[0; 32], &reqs),
                "maa-certificate-coverage"
            ),
            CheckState::Fail
        );
        let keys = vec![serde_json::json!({"x5c": []}); MAX_KEYS + 1];
        let json = serde_json::to_vec(&serde_json::json!({"keys": keys})).unwrap();
        assert_eq!(
            state(
                &appraise(&json, &[0; 32], &reqs),
                "maa-certificate-coverage"
            ),
            CheckState::Fail
        );
        assert!(bounded_decode(
            &"A".repeat(MAX_CERT.div_ceil(3) * 4 + 1),
            Alphabet::Standard,
            MAX_CERT
        )
        .is_err());
    }

    #[test]
    fn der_utf8_requires_exact_minimal_wrapper() {
        assert_eq!(utf8_string(b"\x0c\x02{}").unwrap(), "{}");
        for invalid in [
            b"{}".as_slice(),
            b"\x04\x02{}",
            b"\x0c\x81\x02{}",
            b"\x0c\x80{}",
            b"\x0c\x02{}x",
            b"\x0c\x01\xff",
        ] {
            assert!(utf8_string(invalid).is_err());
        }
    }

    fn ordinary_certificate() -> serde_json::Value {
        let pem = include_str!("../../../corpus/fixtures/mst-test-service-cert.pem");
        let encoded = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        serde_json::json!({"x5c": [encoded]})
    }

    #[test]
    fn ordinary_certificates_are_excluded_and_no_report_never_passes() {
        let json =
            serde_json::to_vec(&serde_json::json!({"keys": [ordinary_certificate()]})).unwrap();
        let result = appraise_public(&json);
        assert!(result
            .checks
            .iter()
            .all(|c| c.state == CheckState::CannotEvaluate));
        assert!(result
            .notes
            .iter()
            .any(|n| n.contains("certificate[0]") && n.contains("excluded")));
    }

    #[test]
    fn a_malformed_certificate_is_not_skipped_alongside_an_ordinary_certificate() {
        let json = serde_json::to_vec(&serde_json::json!({
            "keys": [ordinary_certificate(), {"x5c": []}]
        }))
        .unwrap();
        let result = appraise_public(&json);
        assert_eq!(state(&result, "maa-certificate-coverage"), CheckState::Fail);
        assert_eq!(state(&result, "snp-validation"), CheckState::Fail);
    }

    #[test]
    fn public_snapshot_authenticates_both_reports_and_passes_all_checks() {
        assert_eq!(
            hex(&scitt_receipt::sha256(PUBLIC_CERTS)),
            "a9da33b4b00055eb912654f9685d8168eb873970a9e729a8a2f1d268c718f160"
        );
        let result = appraise_public(PUBLIC_CERTS);
        all_pass(&result);
        assert_eq!(
            result
                .findings
                .iter()
                .filter(|f| f.check == "snp-validation")
                .count(),
            2
        );
        assert_eq!(
            result
                .notes
                .iter()
                .filter(|n| n.contains("no MAA evidence extensions"))
                .count(),
            2
        );
        for comparison in result
            .findings
            .iter()
            .filter(|f| f.check == "cce-policy-host-data")
        {
            assert_eq!(comparison.expected, Some(hex(&public_policy_digest())));
            assert_eq!(comparison.observed, comparison.expected);
        }
    }

    fn standard_encode(bytes: &[u8]) -> String {
        let mut encoded = tav_crypto::base64::base64_encode_no_padding(bytes)
            .replace('-', "+")
            .replace('_', "/");
        while encoded.len() % 4 != 0 {
            encoded.push('=');
        }
        encoded
    }

    fn certificate_der(json: &serde_json::Value, index: usize) -> Vec<u8> {
        decode(
            Alphabet::Standard,
            json["keys"][index]["x5c"][0].as_str().unwrap(),
        )
        .unwrap()
    }

    fn raw_evidence(der: &[u8]) -> RawEvidence {
        let cert = scitt_receipt::der::parse_certificate(der).unwrap();
        let raw = <tav_crypto::Crypto as CertificateBackend>::get_extension_value_by_oid(
            &cert,
            EVIDENCE_OID,
        )
        .unwrap()
        .unwrap();
        serde_json::from_str(utf8_string(&raw).unwrap()).unwrap()
    }

    #[test]
    fn public_key_and_kid_mutations_do_not_change_the_report_only_claim() {
        let mut json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        json["keys"][0]["kid"] = serde_json::json!("unrelated-mutable-label");
        json["keys"][0]["n"] = serde_json::json!("unrelated-public-key-metadata");
        let mut der = certificate_der(&json, 0);
        let spki = scitt_receipt::spki_from_certificate_der(&der).unwrap();
        let offset = der.windows(spki.len()).position(|w| w == spki).unwrap();
        der[offset + spki.len() - 1] ^= 2;
        json["keys"][0]["x5c"][0] = serde_json::json!(standard_encode(&der));
        let result = appraise_public(&serde_json::to_vec(&json).unwrap());
        all_pass(&result);
        assert!(result
            .notes
            .iter()
            .any(|n| n.contains("signing-key binding")));
    }

    #[test]
    fn malformed_or_unsupported_later_evidence_cannot_hide_behind_a_passing_report() {
        for unsupported_type in [false, true] {
            let mut json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
            let last = json["keys"].as_array().unwrap().len() - 1;
            let mut der = certificate_der(&json, last);
            let target = if unsupported_type {
                "acisevsnp".to_string()
            } else {
                raw_evidence(&der).snp_report
            };
            let offset = der
                .windows(target.len())
                .position(|w| w == target.as_bytes())
                .unwrap();
            der[offset] = b'?';
            json["keys"][last]["x5c"][0] = serde_json::json!(standard_encode(&der));
            let result = appraise_public(&serde_json::to_vec(&json).unwrap());
            assert_eq!(
                state(&result, "maa-certificate-coverage"),
                CheckState::Fail,
                "{result:#?}"
            );
            assert_eq!(state(&result, "snp-validation"), CheckState::Fail);
            let crypto: Vec<_> = result
                .findings
                .iter()
                .filter(|f| f.check == "snp-validation")
                .collect();
            assert_eq!(crypto.len(), 2);
            assert_eq!(crypto[0].state, CheckState::Pass);
            assert_eq!(crypto[1].state, CheckState::Fail);
        }
    }

    #[test]
    fn modified_report_fails_without_skipping_the_other_report() {
        let mut json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        let mut der = certificate_der(&json, 0);
        let raw = raw_evidence(&der);
        let mut report = decode(Alphabet::UrlSafe, &raw.snp_report).unwrap();
        report[672] ^= 1;
        let mut modified = tav_crypto::base64::base64_encode_no_padding(&report);
        while modified.len() < raw.snp_report.len() {
            modified.push('=');
        }
        assert_eq!(modified.len(), raw.snp_report.len());
        let offset = der
            .windows(raw.snp_report.len())
            .position(|w| w == raw.snp_report.as_bytes())
            .unwrap();
        der[offset..offset + modified.len()].copy_from_slice(modified.as_bytes());
        json["keys"][0]["x5c"][0] = serde_json::json!(standard_encode(&der));
        let result = appraise_public(&serde_json::to_vec(&json).unwrap());
        assert_eq!(
            state(&result, "snp-validation"),
            CheckState::Fail,
            "{result:#?}"
        );
        assert_eq!(state(&result, "maa-certificate-coverage"), CheckState::Fail);
        let crypto: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.check == "snp-validation")
            .collect();
        assert_eq!(crypto.len(), 2);
        assert_eq!(crypto[0].state, CheckState::Fail);
        assert_eq!(crypto[1].state, CheckState::Pass);
    }

    #[test]
    fn another_policy_digest_fails_while_snp_uvm_platform_and_cn_still_pass() {
        let result = appraise(PUBLIC_CERTS, &[0; 32], &public_requirements());
        assert_eq!(
            state(&result, "cce-policy-host-data"),
            CheckState::Fail,
            "{result:#?}"
        );
        assert_eq!(state(&result, "snp-validation"), CheckState::Pass);
        assert_eq!(state(&result, "uvm-endorsement"), CheckState::Pass);
        assert_eq!(state(&result, "platform-policy"), CheckState::Pass);
        assert_eq!(state(&result, "maa-certificate-cn"), CheckState::Pass);
        for comparison in result
            .findings
            .iter()
            .filter(|f| f.check == "cce-policy-host-data")
        {
            assert_eq!(comparison.expected, Some(hex(&[0; 32])));
            assert_eq!(comparison.observed, Some(hex(&public_policy_digest())));
        }
    }

    #[test]
    fn uvm_root_eku_feed_and_svn_mismatches_fail_uvm_endorsement() {
        let mut wrong_root = public_requirements();
        wrong_root.uvm_did_x509 =
            "did:x509:0:sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();

        let mut wrong_eku = public_requirements();
        wrong_eku.uvm_eku = "1.3.6.1.5.5.7.3.1".into();

        let mut wrong_feed = public_requirements();
        wrong_feed.uvm_feed = "Other-Feed".into();

        let mut high_svn = public_requirements();
        high_svn.min_uvm_svn = 105;

        for (label, reqs) in [
            ("wrong_root", wrong_root),
            ("wrong_eku", wrong_eku),
            ("wrong_feed", wrong_feed),
            ("high_svn", high_svn),
        ] {
            let result = appraise(PUBLIC_CERTS, &public_policy_digest(), &reqs);
            assert_eq!(
                state(&result, "uvm-endorsement"),
                CheckState::Fail,
                "{label}: {result:#?}"
            );
            assert_eq!(
                state(&result, "snp-validation"),
                CheckState::Pass,
                "{label}"
            );
            assert_eq!(
                state(&result, "platform-policy"),
                CheckState::Pass,
                "{label}"
            );
        }
    }

    #[test]
    fn tcb_floor_below_reported_fails_and_unnamed_generation_is_cannot_evaluate() {
        // Key[0] has reported_tcb 0x541700000000000a; Key[3] has 0x581b00000000000a.
        let mut strict_floor = public_requirements();
        strict_floor.min_tcb = vec![TcbFloor {
            generation: "genoa".into(),
            reported_tcb: 0x581b00000000000a,
        }];
        let result = appraise(PUBLIC_CERTS, &public_policy_digest(), &strict_floor);
        assert_eq!(
            state(&result, "platform-policy"),
            CheckState::Fail,
            "{result:#?}"
        );
        let findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.check == "platform-policy")
            .collect();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].state, CheckState::Fail);
        assert_eq!(findings[1].state, CheckState::Pass);

        // Milan-only floor does not name Genoa: must be CannotEvaluate, never Pass.
        let mut milan_only = public_requirements();
        milan_only.min_tcb = vec![TcbFloor {
            generation: "milan".into(),
            reported_tcb: 0x1,
        }];
        let result = appraise(PUBLIC_CERTS, &public_policy_digest(), &milan_only);
        assert_eq!(
            state(&result, "platform-policy"),
            CheckState::CannotEvaluate,
            "{result:#?}"
        );
        assert_eq!(state(&result, "snp-validation"), CheckState::Pass);
        assert_eq!(state(&result, "uvm-endorsement"), CheckState::Pass);
    }

    #[test]
    fn wrong_target_host_fails_certificate_cn_check() {
        let mut wrong_host = public_requirements();
        wrong_host.target_host = "other.weu.attest.azure.net".into();
        let result = appraise(PUBLIC_CERTS, &public_policy_digest(), &wrong_host);
        assert_eq!(
            state(&result, "maa-certificate-cn"),
            CheckState::Fail,
            "{result:#?}"
        );
        assert_eq!(state(&result, "snp-validation"), CheckState::Pass);
        assert_eq!(state(&result, "uvm-endorsement"), CheckState::Pass);
        assert_eq!(state(&result, "platform-policy"), CheckState::Pass);
        for entry in result
            .findings
            .iter()
            .filter(|f| f.check == "maa-certificate-cn")
        {
            assert_eq!(
                entry.expected.as_deref(),
                Some("https://other.weu.attest.azure.net")
            );
            assert_eq!(
                entry.observed.as_deref(),
                Some("https://sharedweu.weu.attest.azure.net")
            );
        }
    }

    fn der_utf8(text: &[u8]) -> Vec<u8> {
        let mut result = vec![0x0c];
        if text.len() < 128 {
            result.push(u8::try_from(text.len()).unwrap());
        } else {
            let bytes = text.len().to_be_bytes();
            let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap()..];
            result.push(0x80 | u8::try_from(bytes.len()).unwrap());
            result.extend_from_slice(bytes);
        }
        result.extend_from_slice(text);
        result
    }

    #[test]
    fn missing_or_malformed_endorsements_fail_uvm_endorsement() {
        let json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        let raw = raw_evidence(&certificate_der(&json, 0));
        let reqs = public_requirements();
        for endorsements in [
            None,
            Some(serde_json::json!("not base64")),
            Some(serde_json::json!({"uninterpreted": true})),
        ] {
            let mut minimal = serde_json::json!({
                "SnpReport": raw.snp_report,
                "VcekCertChain": raw.vcek_cert_chain,
            });
            if let Some(value) = endorsements {
                minimal["Endorsements"] = value;
            }
            let evidence = parse_evidence(
                &der_utf8(&serde_json::to_vec(&minimal).unwrap()),
                Ok(vec!["https://sharedweu.weu.attest.azure.net".into()]),
            )
            .unwrap();
            let verified = crate::snp::verify(&evidence, &public_policy_digest(), &reqs).unwrap();
            assert_eq!(verified.uvm_endorsement.state, CheckState::Fail);
        }
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 128 {
            out.push(u8::try_from(value.len()).unwrap());
        } else {
            let bytes = value.len().to_be_bytes();
            let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap()..];
            out.push(0x80 | u8::try_from(bytes.len()).unwrap());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(value);
        out
    }

    fn der_cn_rdn(value_tag: u8, value: &[u8]) -> Vec<u8> {
        let mut atv = der_tlv(0x06, OID_COMMON_NAME_DER);
        atv.extend_from_slice(&der_tlv(value_tag, value));
        der_tlv(0x31, &der_tlv(0x30, &atv))
    }

    #[test]
    fn strict_subject_cn_parser_rejects_mixed_encoding_duplicates_and_unsupported_tags() {
        let expected = b"https://sharedweu.weu.attest.azure.net";
        let single_utf8 = der_tlv(0x30, &der_cn_rdn(0x0c, expected));
        assert_eq!(
            parse_subject_cns_strict(&single_utf8).unwrap(),
            vec!["https://sharedweu.weu.attest.azure.net"]
        );

        // Mixed-encoding duplicate: valid UTF8String CN + conflicting BMPString CN.
        let bmp_value: Vec<u8> = "https://evil.attest.azure.net"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let mut mixed = der_cn_rdn(0x0c, expected);
        mixed.extend_from_slice(&der_cn_rdn(0x1e, &bmp_value));
        let mixed_name = der_tlv(0x30, &mixed);
        let err = parse_subject_cns_strict(&mixed_name).unwrap_err();
        assert!(err.contains("multiple subject CN"), "{err}");

        // Single BMPString CN and UniversalString CN are rejected rather than silently skipped.
        let single_bmp = der_tlv(0x30, &der_cn_rdn(0x1e, &bmp_value));
        let err = parse_subject_cns_strict(&single_bmp).unwrap_err();
        assert!(err.contains("unsupported DER string encoding"), "{err}");

        let universal_value: Vec<u8> = "https://sharedweu.weu.attest.azure.net"
            .chars()
            .flat_map(|c| (c as u32).to_be_bytes())
            .collect();
        let single_universal = der_tlv(0x30, &der_cn_rdn(0x1c, &universal_value));
        let err = parse_subject_cns_strict(&single_universal).unwrap_err();
        assert!(err.contains("unsupported DER string encoding"), "{err}");

        // Trailing garbage after Name SEQUENCE is rejected.
        let mut trailing = single_utf8;
        trailing.push(0x00);
        assert!(parse_subject_cns_strict(&trailing).is_err());
    }

    #[test]
    fn later_key_evidence_failure_marks_certificate_cn_cannot_evaluate() {
        let mut json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        // Key[0] has a valid matching CN; corrupt Key[3]'s x5c so key_evidence fails on it.
        json["keys"][3]["x5c"][0] = serde_json::json!("not-valid-base64!!!");
        let bytes = serde_json::to_vec(&json).unwrap();
        let result = appraise(&bytes, &public_policy_digest(), &public_requirements());
        assert_eq!(
            state(&result, "maa-certificate-cn"),
            CheckState::CannotEvaluate,
            "{result:#?}"
        );
        assert_eq!(state(&result, "snp-validation"), CheckState::Fail);
        assert_eq!(state(&result, "maa-certificate-coverage"), CheckState::Fail);
    }

    #[test]
    fn cn_failure_is_preserved_when_snp_verification_fails() {
        let json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        let raw = raw_evidence(&certificate_der(&json, 0));
        let mut evidence = parse_evidence(
            &der_utf8(
                &serde_json::to_vec(&serde_json::json!({
                    "SnpReport": raw.snp_report,
                    "VcekCertChain": raw.vcek_cert_chain,
                    "Endorsements": raw.endorsements,
                }))
                .unwrap(),
            ),
            Ok(vec!["https://wrong.attest.azure.net".into()]),
        )
        .unwrap();
        // Corrupt the SNP report so SNP verification fails after the CN check runs.
        evidence.report[0] ^= 0xff;
        let mut appraisal = crate::unevaluated("test");
        let reqs = public_requirements();
        appraise_report(
            &mut appraisal,
            "key[0]",
            &evidence,
            &public_policy_digest(),
            &reqs,
        );
        let cn_findings: Vec<_> = appraisal
            .findings
            .iter()
            .filter(|f| f.check == "maa-certificate-cn")
            .collect();
        assert_eq!(cn_findings.len(), 1, "{appraisal:#?}");
        assert_eq!(cn_findings[0].state, CheckState::Fail);
        assert!(appraisal
            .findings
            .iter()
            .any(|f| f.check == "snp-validation" && f.state == CheckState::Fail));
    }

    #[test]
    fn missing_or_malformed_required_snp_and_amd_fields_are_refused() {
        let json: serde_json::Value = serde_json::from_slice(PUBLIC_CERTS).unwrap();
        let raw = raw_evidence(&certificate_der(&json, 0));
        for invalid in [
            serde_json::json!({"SnpReport": raw.snp_report}),
            serde_json::json!({"VcekCertChain": raw.vcek_cert_chain}),
            serde_json::json!({"SnpReport": "?", "VcekCertChain": raw.vcek_cert_chain}),
            serde_json::json!({"SnpReport": raw.snp_report, "VcekCertChain": "?"}),
            serde_json::json!({"SnpReport": raw.snp_report, "VcekCertChain": standard_encode(b"not a PEM chain")}),
        ] {
            assert!(parse_evidence(
                &der_utf8(&serde_json::to_vec(&invalid).unwrap()),
                Ok(vec![])
            )
            .is_err());
        }
    }
}
