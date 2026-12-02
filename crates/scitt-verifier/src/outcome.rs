//! The result model.
//!
//! Every path through `verify` — including the ones that fail before a single
//! signature is checked — produces exactly one `Assessment`. That is the point
//! of this module. Earlier releases built the evidence record only after all
//! the checks had run, so the failures most worth auditing were the ones that
//! left no record at all, and a pipeline archiving evidence on `always()` got
//! an empty hand precisely when it needed the file.

use scitt_policy::PolicyDecision;
use scitt_receipt::StatementFacts;

/// The answer, and what a caller should do about it.
///
/// Success is split in two because "the signature and receipt are good" and
/// "the thing I am about to deploy is the thing that was registered" are
/// different claims, and only the second one is what a release gate is
/// actually asking. Collapsing both into `verified` let a run that never
/// looked at the artifact print the same word as one that did.
///
/// `CannotEvaluate` exists because the honest answer to some questions is "I
/// don't know", and a tool that collapses that into either pass or fail is
/// lying in one direction or the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The statement is transparent *and* it describes the artifact supplied.
    ArtifactTransparent,
    /// The statement is transparent and the selected adapter's scoped
    /// requirements held. The adapter's scope bounds what that establishes.
    ///
    /// A third success rather than a reuse of `ArtifactTransparent` because it
    /// is a different claim about a different subject: one is about a file on
    /// disk, this is about what a service is running. A gate that accepted
    /// either without distinguishing them could be satisfied by the wrong one.
    ///
    /// Always scoped to the evidence assessed, and — for saved evidence —
    /// about a recording, not a live observation.
    /// The caller is responsible for saying so; see `report.rs`.
    ResourceTransparent,
    /// The statement is transparent, but no artifact binding was requested,
    /// so this run says nothing about what is being deployed.
    StatementTransparent,
    Untrusted,
    PolicyFailed,
    /// An adapter's requirement about the ledger was not met.
    ///
    /// Its own verdict rather than a reuse of `PolicyFailed` because the two
    /// name different subjects, and the human report prints both: a run whose
    /// policy assertions all passed but whose ledger check failed would
    /// otherwise read `STOP policy-failed` above `Policy decision: pass`,
    /// which invites the reader to distrust the report rather than the ledger.
    ///
    /// Deliberately the same exit code as `PolicyFailed`: to a pipeline, "the
    /// ledger does not enforce the policy you demanded" and "the signer is not
    /// the one you demanded" call for the same stop.
    ResourceFailed,
    CannotEvaluate,
    UsageError,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::ArtifactTransparent => "artifact-transparent",
            Verdict::ResourceTransparent => "resource-transparent",
            Verdict::StatementTransparent => "statement-transparent",
            Verdict::Untrusted => "untrusted",
            Verdict::PolicyFailed => "policy-failed",
            Verdict::ResourceFailed => "resource-failed",
            Verdict::CannotEvaluate => "cannot-evaluate",
            Verdict::UsageError => "usage-error",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::ArtifactTransparent | Verdict::StatementTransparent => 0,
            Verdict::ResourceTransparent => 0,
            Verdict::Untrusted => 1,
            Verdict::PolicyFailed | Verdict::ResourceFailed => 2,
            Verdict::CannotEvaluate => 3,
            Verdict::UsageError => 4,
        }
    }

    pub fn is_pass(self) -> bool {
        matches!(
            self,
            Verdict::ArtifactTransparent
                | Verdict::ResourceTransparent
                | Verdict::StatementTransparent
        )
    }

    /// The first word of human output.
    ///
    /// Only a pass may read as one. Every other verdict leads with a word that
    /// a reader scanning for "PASS" cannot mistake for it.
    pub fn banner(self) -> &'static str {
        match self {
            Verdict::ArtifactTransparent
            | Verdict::ResourceTransparent
            | Verdict::StatementTransparent => "PASS",
            Verdict::Untrusted | Verdict::PolicyFailed | Verdict::ResourceFailed => "FAIL",
            Verdict::CannotEvaluate => "CANNOT EVALUATE",
            Verdict::UsageError => "USAGE ERROR",
        }
    }

    /// The headline sentence: a fixed reading of the verdict in plain words.
    ///
    /// Fixed per verdict rather than assembled from findings, so it can never
    /// say more than the verdict token beside it.
    pub fn sentence(self) -> &'static str {
        match self {
            Verdict::ArtifactTransparent => {
                "Artifact matches a transparent statement that meets policy"
            }
            Verdict::ResourceTransparent => {
                "Statement meets policy and the resource evidence passed its scoped checks"
            }
            Verdict::StatementTransparent => "Statement is transparent and meets policy",
            Verdict::Untrusted => "Do not deploy: the statement could not be trusted",
            Verdict::PolicyFailed => "Statement does not meet policy",
            Verdict::ResourceFailed => {
                "Resource evidence does not meet the statement's requirements"
            }
            Verdict::CannotEvaluate => "Could not reach a decision; this is not a pass",
            Verdict::UsageError => "The run could not be completed; this is not a pass",
        }
    }
}

/// Where a problem came from. Kept coarse on purpose — these are the buckets a
/// responder triages by, not a taxonomy of every possible fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// The operator gave us something we could not use.
    Input,
    /// The trust material is missing, stale, or scoped to another service.
    Trust,
    /// A signature or inclusion proof did not hold.
    Crypto,
    /// The statement does not describe the artifact.
    Binding,
    /// The relying party's own rules were not met.
    Policy,
    /// Something about the signer we did not establish.
    SignerIdentity,
    /// A real feature of the input that this build does not implement.
    /// Never evidence of compromise, and kept apart from `Crypto` for exactly
    /// that reason.
    Unsupported,
    /// The tool itself failed — writing a file, for instance.
    Internal,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Input => "input",
            Category::Trust => "trust",
            Category::Crypto => "crypto",
            Category::Binding => "binding",
            Category::Policy => "policy",
            Category::SignerIdentity => "signer-identity",
            Category::Unsupported => "unsupported",
            Category::Internal => "internal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
        }
    }
}

/// A single named problem, with the thing to go do about it.
///
/// `action` is not decoration. A gate that says `ReceiptKeyUnknown` and stops
/// there has handed its user a research project; the difference between that
/// and "refresh the committed key set" is the difference between a five-minute
/// fix and an escalation.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub code: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub message: String,
    pub action: &'static str,
}

impl Diagnostic {
    pub fn error(
        code: &'static str,
        category: Category,
        message: impl Into<String>,
        action: &'static str,
    ) -> Self {
        Self {
            code,
            category,
            severity: Severity::Error,
            message: message.into(),
            action,
        }
    }

    /// Something that did not stop the run but that a reader must not miss.
    ///
    /// Emitted into `diagnostics` so a pipeline can detect it structurally
    /// rather than string-matching the human output for a notice.
    pub fn warning(
        code: &'static str,
        category: Category,
        message: impl Into<String>,
        action: &'static str,
    ) -> Self {
        Self {
            code,
            category,
            severity: Severity::Warning,
            message: message.into(),
            action,
        }
    }
}

/// The state of one of the four questions this tool answers.
///
/// `NotChecked` and `CannotEvaluate` are deliberately distinct: the first means
/// nobody asked, the second means we asked and could not find out. Reporting
/// them with the same token would hide the difference between an incomplete
/// invocation and a broken one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Pass,
    Fail,
    NotChecked,
    CannotEvaluate,
}

impl CheckState {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckState::Pass => "pass",
            CheckState::Fail => "fail",
            CheckState::NotChecked => "not-checked",
            CheckState::CannotEvaluate => "cannot-evaluate",
        }
    }

    /// The human rendering. Uppercase for anything that is not a clean pass,
    /// because these are the lines a reader must not skim past.
    pub fn label(self) -> &'static str {
        match self {
            CheckState::Pass => "pass",
            CheckState::Fail => "FAIL",
            CheckState::NotChecked => "NOT CHECKED",
            CheckState::CannotEvaluate => "CANNOT EVALUATE",
        }
    }
}

/// A check contributed by an adapter, rather than one of the fixed core four.
///
/// Named rather than positional because the set is open: an adapter decides
/// what it establishes, and the core cannot enumerate that in advance. The
/// `azure-confidential-ledger` adapter alone contributes identity binding, SNP/UVM
/// validation, policy comparison, node coverage, and two checks it reports as
/// permanently unevaluated.
///
/// There is deliberately no verdict here. An adapter reports what it found;
/// only the CLI decides what that means, and it may narrow the verdict but
/// never widen it. An adapter that could hand back a verdict could turn
/// missing evidence into success.
#[derive(Debug, Clone)]
pub struct AdapterCheck {
    /// Stable machine name for the record, e.g. `ledger-identity-binding`.
    pub name: String,
    /// The human label, for the report.
    pub label: String,
    pub state: CheckState,
    /// What was established, or why it could not be.
    pub detail: String,
}

/// One adapter finding about one named subject.
///
/// Kept generic so progress and records can expose per-subject results without
/// teaching the CLI about SNP reports, HOST_DATA, or any future adapter's
/// domain vocabulary.
#[derive(Debug, Clone)]
pub struct AdapterFinding {
    pub check: String,
    pub subject: String,
    pub state: CheckState,
    pub detail: String,
    pub expected: Option<String>,
    pub observed: Option<String>,
}

/// How an adapter's results read in the text summary.
///
/// Presentation only. It is never written to the record and never consulted
/// for the verdict, so an adapter cannot use it to say more than its checks
/// and findings do; it can only choose how they are laid out.
#[derive(Debug, Clone, Default)]
pub struct AdapterSummary {
    /// What a pass establishes, in one sentence. Printed only on a pass.
    pub proves: String,
    /// Where the evidence came from and how much of it there was.
    pub evidence: Option<String>,
    /// The heading for the subject column of the findings table.
    pub subject: &'static str,
    /// Short column headings, by check name, for the findings table. A check
    /// with a column is shown per subject rather than on its own line.
    pub columns: Vec<(&'static str, &'static str)>,
    /// What the reader can do to make a check that did not pass evaluable,
    /// by check name.
    pub remedies: Vec<(&'static str, &'static str)>,
}

/// What this run checked, and what it did not.
///
/// The four core checks are fixed fields because every run has an answer for
/// each of them, even if that answer is `NotChecked`. Adapter checks are a
/// list because the set is open and only the selected adapter knows it.
#[derive(Debug, Clone)]
pub struct Checks {
    pub statement_signature: CheckState,
    pub receipt_inclusion: CheckState,
    pub artifact_binding: CheckState,
    pub policy: CheckState,
    /// Empty for every run that selected no adapter, which is the default.
    pub adapter: Vec<AdapterCheck>,
    /// The names in `adapter` that had to pass for the adapter's claim to
    /// hold, as the adapter itself declared them.
    ///
    /// Carried alongside the results because the list of checks alone cannot
    /// answer whether the policy was met: an adapter may report a check it
    /// knows can never pass — `freshness` against CCF, say — which bounds the
    /// claim rather than deciding it. Reading "every check passed" off the
    /// results would make every genuine success look like a failure.
    pub adapter_required: Vec<String>,
}

/// Whether every required check ran exactly once and passed.
///
/// The one place this rule lives. `AdapterAssessment::blocking` decides the
/// verdict with it and the record reports it, and those two answers disagreeing
/// would mean the document contradicts the exit code that accompanied it.
///
/// An empty contract is not satisfaction. An adapter that declared nothing
/// required has established nothing, and treating that as a pass would let a
/// stub adapter authorise a deployment.
pub fn required_checks_pass(checks: &[AdapterCheck], required: &[String]) -> bool {
    if required.is_empty() {
        return false;
    }
    required.iter().all(|name| {
        let mut matches = checks.iter().filter(|check| check.name == *name);
        // A duplicate is refused rather than resolved: two entries under one
        // name mean the adapter contradicted itself, and picking either would
        // be this code deciding which of them to believe.
        matches!(
            (matches.next(), matches.next()),
            (Some(check), None) if check.state == CheckState::Pass
        )
    })
}

impl Checks {
    /// Nothing has been established yet. The starting point for every run, so
    /// that a failure at any depth reports the checks below it honestly.
    pub fn none() -> Self {
        Self {
            statement_signature: CheckState::NotChecked,
            receipt_inclusion: CheckState::NotChecked,
            artifact_binding: CheckState::NotChecked,
            policy: CheckState::NotChecked,
            adapter: Vec::new(),
            adapter_required: Vec::new(),
        }
    }
}

/// Something this run did not establish.
///
/// Structured rather than prose so that a fleet-wide report can count how many
/// deployments went out without artifact binding, which is a question no amount
/// of grepping English sentences answers reliably.
#[derive(Debug, Clone)]
pub struct Gap {
    pub code: &'static str,
    pub category: Category,
    pub message: String,
    pub impact: &'static str,
    /// A short phrase naming what was not established, for the summary.
    pub label: &'static str,
    /// What the operator can do to close the gap, when anything can.
    pub remedy: Option<&'static str>,
}

impl Gap {
    pub fn new(
        code: &'static str,
        category: Category,
        message: impl Into<String>,
        impact: &'static str,
    ) -> Self {
        let (label, remedy) = gap_label(code);
        Self {
            code,
            category,
            message: message.into(),
            impact,
            label,
            remedy,
        }
    }
}

/// The summary wording for each gap code.
///
/// Looked up by code rather than passed at each construction site so that one
/// code always reads the same, wherever it was raised. An unknown code falls
/// back to a label that sends the reader to `--verbose` rather than to nothing.
fn gap_label(code: &str) -> (&'static str, Option<&'static str>) {
    match code {
        "CertificateChainNotAnchoredExternally" => (
            "signer root came from the statement itself",
            Some("pass --trusted-roots to pin it"),
        ),
        "ArtifactBindingNotRequested" => ("which artifact this is (no --artifact)", None),
        "RevocationNotChecked" => ("certificate revocation", None),
        "CertificateChainNotValidated" => ("signer certificate chain", None),
        "CertificateChainUnsupported" => ("signer certificate chain (unsupported)", None),
        "NoCertificateChain" => ("signer certificate chain (none supplied)", None),
        "ExternalSignerChainNotValidated" => ("detached signer's certificate chain", None),
        "RootSourceFreshnessNotChecked" => ("freshness of the HTTPS root bundle", None),
        "PolicyNotEvaluated" => ("relying-party policy", None),
        "PolicyAssertionUnevaluable" => ("policy requirements that could not be evaluated", None),
        "StatementChoiceNotAttested" => (
            "which statement the ledger chose (discovered, not supplied)",
            None,
        ),
        "AmdCertificateRevocationNotChecked" => ("AMD certificate revocation", None),
        "GuestMeasurementNotAppraised" => {
            ("guest software (launch measurement not compared)", None)
        }
        "MaaSigningKeyBindingNotEstablished" => {
            ("which MAA service or key served the reports", None)
        }
        "MaaFreshnessNotEstablished" => ("report freshness (reports may be replayed)", None),
        "MaaGuestEnforcementNotEstablished" => ("guest enforcement and UVM endorsement", None),
        "MaaPlatformPolicyNotAppraised" => ("platform TCB and SVN policy", None),
        "MaaCertificateValidityNotChecked" => ("MAA certificate validity and revocation", None),
        "MaaCertificateScopeLimited" => ("certificates without MAA evidence", None),
        "MaaVersionHeaderNotAttested" => ("MAA service version", None),
        "MaaSavedMetadataUnsigned" => ("saved bundle metadata (unsigned)", None),
        "MaaAppraisalLimitation" => (
            "MAA evidence target, version and excluded certificates (see --verbose)",
            None,
        ),
        _ => ("further limits (see --verbose)", None),
    }
}

/// How the trust material arrived, and therefore what it is worth.
///
/// Promoted to a first-class field because "the receipt signature is valid" is
/// only as meaningful as the answer to "valid under whose key, and who says
/// so". A raw COSE key set carries no publisher signature, so the honest
/// description of this mode is that it is trust-on-first-use with a paper
/// trail.
#[derive(Debug, Clone)]
pub struct Trust {
    pub mode: &'static str,
    pub limitations: Vec<&'static str>,
}

impl Trust {
    pub fn unsigned_key_set() -> Self {
        let limitations = vec![
            "the key set carries no publisher signature",
            "no revocation status is available offline",
            "no anti-rollback protection: an older key set will verify happily",
        ];
        Self {
            mode: "unsigned-scitt-keys",
            limitations,
        }
    }

    /// Trust material fetched live from the service that issued the receipts.
    ///
    /// A fetch establishes who served the keys, over a connection authenticated
    /// to the service's own certificate. It is deliberately not described as
    /// stronger than that. The keys still carry no publisher signature; the
    /// service is still the sole authority on its own key history; and a live
    /// answer is not a fresh one, because nothing in the response says when it
    /// was produced or that it is the latest.
    pub fn acquired_key_set() -> Self {
        let limitations = vec![
            "the key set carries no publisher signature",
            "no revocation status is published, so a withdrawn key cannot be recognised",
            "no anti-rollback protection: the service is trusted to serve its current keys",
            "a successful fetch proves who served the keys, not that the statement's signer is trustworthy",
        ];
        Self {
            mode: "acquired-key-set",
            limitations,
        }
    }

    /// An online run that obtained nothing: selection refused, or every fetch
    /// failed. Reported separately from `acquired_key_set` because describing
    /// an empty-handed run as having acquired a key set is a claim about work
    /// that did not happen — and a reader who believes it looks for the cause
    /// in the wrong place, or does not look at all.
    pub fn no_key_set() -> Self {
        Self {
            mode: "no-key-set",
            limitations: vec!["no key set was obtained, so no receipt signature could be checked"],
        }
    }

    pub fn describe(&self) -> &'static str {
        match self.mode {
            "acquired-key-set" => "key set acquired from the transparency service",
            "no-key-set" => "none (no key set was obtained)",
            _ => "unsigned SCITT key set",
        }
    }
}

/// What online mode did, recorded whether or not it worked.
///
/// Kept whole rather than reduced to a pass/fail flag because the value of an
/// acquisition to an auditor is the provenance, not the outcome: which service
/// was asked, over a connection authenticated to what certificate, and what
/// exactly it served. A run that failed to fetch has to be able to say which
/// ledger it could not reach and why, or the record cannot distinguish an
/// outage from a ledger nobody was willing to talk to.
#[derive(Clone)]
pub struct Acquisition {
    /// The issuers selection authorised, in request order.
    pub selected: Vec<String>,
    pub acquired: Vec<scitt_network::Acquired>,
    pub failed: Vec<scitt_network::Failed>,
    /// Set when selection stopped before any request was made, with the reason.
    pub not_attempted: Option<String>,
    /// Each selected service's current configuration, one per selected issuer.
    ///
    /// Held beside the key material rather than inside it because it is not
    /// trust material: nothing reads it to decide anything, and a reader of the
    /// record must not be able to mistake it for something that was.
    pub configurations: Vec<scitt_network::configuration::Observation>,
    /// Policy-selected external root bundles, acquired over public-WebPKI TLS.
    pub external_roots: Vec<scitt_network::roots::Observation>,
}

/// Where a statement came from when no file was supplied.
///
/// Recorded whole because the choice of statement was made by the target, not
/// the operator: an auditor needs to see which URL the nodes named and what
/// was actually fetched in order to judge that choice afterwards.
#[derive(Clone, Debug)]
pub struct StatementSource {
    /// The ledger whose nodes named the statement.
    pub target: String,
    /// The location exactly as the nodes advertised it.
    pub advertised_url: String,
    /// The location actually fetched, rebuilt from the issuer and transaction id.
    pub url: String,
    pub issuer: String,
    pub transaction_id: String,
    /// How many trusted nodes were read; all of them named this location.
    pub trusted_nodes: usize,
    pub sha256: String,
    pub size: usize,
    pub attempts: u32,
    /// Real clock, Unix seconds.
    pub fetched_at: i64,
}

/// Everything one run of `verify` established, and everything it did not.
pub struct Assessment {
    pub verdict: Verdict,
    pub primary: Option<Diagnostic>,
    pub diagnostics: Vec<Diagnostic>,
    pub checks: Checks,
    pub adapter_findings: Vec<AdapterFinding>,
    pub not_checked: Vec<Gap>,
    pub trust: Trust,
    pub facts: Option<StatementFacts>,
    pub decision: Option<PolicyDecision>,
    pub binding: BindingResult,
    /// How the trust material was fetched, when it was fetched at all.
    pub acquisition: Option<Acquisition>,
    /// Present only when the statement was discovered rather than supplied.
    pub statement_source: Option<StatementSource>,
    /// Layout for the selected adapter's results; `None` without an adapter.
    pub adapter_summary: Option<AdapterSummary>,
}

impl Assessment {
    /// A run that stopped before it could establish anything.
    ///
    /// `not_checked` is a required argument rather than a default, because a
    /// run that stopped early has *more* gaps than one that finished, not
    /// fewer. Letting a caller omit it would produce the one output this tool
    /// must never emit: a failure report that claims nothing was skipped.
    pub fn incomplete(
        verdict: Verdict,
        trust: Trust,
        primary: Diagnostic,
        not_checked: Vec<Gap>,
    ) -> Self {
        Self {
            verdict,
            diagnostics: vec![primary.clone()],
            primary: Some(primary),
            checks: Checks::none(),
            adapter_findings: Vec::new(),
            not_checked,
            trust,
            facts: None,
            decision: None,
            binding: BindingResult::not_requested(),
            acquisition: None,
            statement_source: None,
            adapter_summary: None,
        }
    }
}

/// Outcome of comparing the statement to the artifact on disk.
///
/// Four states, not three, because "nobody asked" and "we were asked and could
/// not find out" are different facts about a deployment, and a boolean with a
/// `None` for both of them cannot report the difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// No artifact was supplied, or `--binding-mode none` was chosen.
    NotRequested,
    /// The artifact is the one the statement describes.
    Bound,
    /// The artifact is *not* the one the statement describes.
    Mismatch,
    /// A binding was requested, but the comparison could not be made — an
    /// unreadable artifact, or a statement whose payload is detached. This is
    /// not evidence of tampering, and must not be reported as though it were.
    CannotCompare,
}

#[derive(Debug, Clone)]
pub struct BindingResult {
    pub outcome: Binding,
    pub detail: String,
}

impl BindingResult {
    pub fn not_requested() -> Self {
        Self {
            outcome: Binding::NotRequested,
            detail: "no artifact binding was requested".into(),
        }
    }

    pub fn state(&self) -> CheckState {
        match self.outcome {
            Binding::Bound => CheckState::Pass,
            Binding::Mismatch => CheckState::Fail,
            Binding::CannotCompare => CheckState::CannotEvaluate,
            Binding::NotRequested => CheckState::NotChecked,
        }
    }

    /// What the record reports. `null` where no answer exists, so a consumer
    /// cannot read a missing comparison as a failed one.
    pub fn as_json_bool(&self) -> Option<bool> {
        match self.outcome {
            Binding::Bound => Some(true),
            Binding::Mismatch => Some(false),
            Binding::NotRequested | Binding::CannotCompare => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_successes_exit_zero_but_are_distinguishable() {
        assert_eq!(Verdict::ArtifactTransparent.exit_code(), 0);
        assert_eq!(Verdict::StatementTransparent.exit_code(), 0);
        assert_ne!(
            Verdict::ArtifactTransparent.as_str(),
            Verdict::StatementTransparent.as_str()
        );
    }

    #[test]
    fn only_the_two_transparent_verdicts_are_passes() {
        for v in [
            Verdict::Untrusted,
            Verdict::PolicyFailed,
            Verdict::ResourceFailed,
            Verdict::CannotEvaluate,
            Verdict::UsageError,
        ] {
            assert!(!v.is_pass(), "{} must not be a pass", v.as_str());
            assert_ne!(v.banner(), "PASS");
            assert!(!v.sentence().contains("pass") || v.sentence().contains("not a pass"));
        }
    }

    #[test]
    fn not_checked_and_cannot_evaluate_never_render_alike() {
        assert_ne!(
            CheckState::NotChecked.as_str(),
            CheckState::CannotEvaluate.as_str()
        );
        assert_ne!(
            CheckState::NotChecked.label(),
            CheckState::CannotEvaluate.label()
        );
    }

    #[test]
    fn an_incomplete_assessment_claims_nothing() {
        let a = Assessment::incomplete(
            Verdict::CannotEvaluate,
            Trust::unsigned_key_set(),
            Diagnostic::error("X", Category::Trust, "m", "a"),
            vec![Gap::new(
                "PolicyNotEvaluated",
                Category::Policy,
                "No policy was evaluated.",
                "no relying-party decision was made about these facts",
            )],
        );
        assert_eq!(a.checks.statement_signature, CheckState::NotChecked);
        assert_eq!(a.checks.policy, CheckState::NotChecked);
        // An early stop has established nothing, least of all an adapter
        // finding. A non-empty list here would be a claim about evidence that
        // was never gathered.
        assert!(a.checks.adapter.is_empty());
        assert!(a.primary.is_some());
        assert_eq!(a.diagnostics.len(), 1);
        // A run that stopped early has more gaps than one that finished, so
        // an empty `notChecked` here would be a lie of omission.
        assert!(!a.not_checked.is_empty());
    }

    #[test]
    fn a_comparison_that_could_not_be_made_is_not_a_mismatch() {
        // The distinction this enum exists for. "We could not compare" must
        // not reach a gate looking like "the artifact is wrong", because the
        // second sentence accuses someone and the first does not.
        let cannot = BindingResult {
            outcome: Binding::CannotCompare,
            detail: "detached".into(),
        };
        let mismatch = BindingResult {
            outcome: Binding::Mismatch,
            detail: "differs".into(),
        };
        assert_eq!(cannot.state(), CheckState::CannotEvaluate);
        assert_eq!(mismatch.state(), CheckState::Fail);
        assert_ne!(cannot.state(), mismatch.state());

        // In the record, only a real mismatch is `false`. An absent answer is
        // null, so a consumer cannot read it as a failed comparison.
        assert_eq!(cannot.as_json_bool(), None);
        assert_eq!(mismatch.as_json_bool(), Some(false));
    }

    #[test]
    fn not_requested_and_cannot_compare_are_different_facts() {
        let cannot = BindingResult {
            outcome: Binding::CannotCompare,
            detail: "unreadable".into(),
        };
        assert_eq!(
            BindingResult::not_requested().state(),
            CheckState::NotChecked
        );
        assert_eq!(cannot.state(), CheckState::CannotEvaluate);
    }
}
