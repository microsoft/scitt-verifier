//! Human-readable output.
//!
//! The completed verdict that follows the live verification transcript.
//!
//! The transcript says what ran as it happened; this renderer states the final
//! decision. The completed evidence report remains available with `--verbose`.

use scitt_policy::{Outcome, PolicyDecision};
use scitt_receipt::{CborValue, KeyLookup, Sign1, StatementFacts};
use std::io::{self, Write};

use crate::outcome::{Assessment, CheckState, Severity, Verdict};
use crate::progress::safe_text;

/// How much of one untrusted value the verbose report will print.
///
/// Larger than the progress transcript's limit because the verbose report
/// exists to be read in full, but still a limit: a single unbounded value can
/// push the verdict off the top of a terminal just as effectively as a
/// forged one can imitate it.
const DETAIL_LIMIT: usize = 4096;

/// Escape a value that came from the statement, the ledger or the policy file.
///
/// Everything printed by this module that did not originate as a literal in
/// this repository passes through here. A node id, a policy id or a diagnostic
/// message quoting either can carry newlines and terminal control sequences,
/// and an unescaped newline in the verbose report is enough to print a line
/// that reads like a verdict, or to scroll a real one out of view. The
/// progress transcript already escapes for the same reason; the completed
/// report is the same text read by the same terminal.
fn safe(value: &str) -> String {
    safe_text(value, DETAIL_LIMIT)
}

/// Escape a statement-controlled value without shortening it.
///
/// `inspect` promises that `--verbose` prints claims in full, and a length cap
/// here would quietly break that promise for the one command whose purpose is
/// to show what a file actually contains. Escaping alone is enough: it expands
/// a control character into visible text rather than removing it, so nothing
/// is concealed and nothing reaches the terminal as an instruction.
fn safe_whole(value: &str) -> String {
    safe_text(value, usize::MAX)
}

/// Text longer than this is summarised unless `--verbose` is given.
const TEXT_LIMIT: usize = 64;

/// Escape service-supplied configuration text, in full.
///
/// Stricter than [`safe_whole`]: bidirectional formatting characters are
/// escaped as well. They are not control characters, so the shared escaper
/// passes them, but in a policy script printed as code they can make the
/// terminal display a line in an order other than the one the service sent.
fn safe_config(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in safe_whole(value).chars() {
        match c {
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn verify(out: &mut impl Write, a: &Assessment, verbose: bool, color: bool) -> io::Result<()> {
    writeln!(out)?;
    headline(out, a, color)?;
    if verbose {
        writeln!(out)?;
        detail(out, a)?;
    }
    Ok(())
}

/// Width of the label column in the summary.
const LABEL_WIDTH: usize = 11;

/// How much of one untrusted value the summary prints. The summary is the view
/// meant to fit on a screen; the verbose report prints values in full.
const SUMMARY_LIMIT: usize = 384;

/// Lines are wrapped at word boundaries to this width where they can be.
const WRAP_WIDTH: usize = 80;

fn short(value: &str) -> String {
    safe_text(value, SUMMARY_LIMIT)
}

/// The default human output: one summary, built only from the assessment.
///
/// Verdict first, then one line per area. Only what did not pass expands.
/// Everything printed here is also in the record, so the text can never say
/// something the record does not.
pub fn summary(out: &mut impl Write, a: &Assessment, color: bool) -> io::Result<()> {
    writeln!(out, "{}", headline_line(a, color))?;

    if let Some(facts) = &a.facts {
        let algorithm = facts
            .alg
            .map(scitt_receipt::labels::alg::name)
            .unwrap_or_else(|| "algorithm unavailable".into());
        let signer = match &facts.leaf_subject {
            Some(subject) => format!("{}, {}", short(&algorithm), short(subject)),
            None => short(&algorithm),
        };
        field(
            out,
            "Signed",
            &with_state(a.checks.statement_signature, signer),
        )?;

        let verified: Vec<_> = facts
            .receipts
            .iter()
            .filter(|r| r.fully_verified())
            .collect();
        let mut issuers: Vec<String> = Vec::new();
        for issuer in verified.iter().filter_map(|r| r.issuer.as_deref()) {
            let issuer = short(issuer);
            if !issuers.contains(&issuer) {
                issuers.push(issuer);
            }
        }
        let registered = if a.checks.receipt_inclusion == CheckState::Pass {
            // A receipt that did not verify is still counted, so a pass on one
            // of two receipts never reads as a pass on both.
            let count = if verified.len() == facts.receipts_present {
                format!(
                    "{} receipt{} verified",
                    verified.len(),
                    if verified.len() == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "{} of {} receipts verified",
                    verified.len(),
                    facts.receipts_present
                )
            };
            format!("{}, {count}", issuers.join(", "))
        } else {
            with_state(
                a.checks.receipt_inclusion,
                format!(
                    "{} of {} receipts verified",
                    verified.len(),
                    facts.receipts_present
                ),
            )
        };
        field(out, "Registered", &registered)?;
    }

    if a.binding.outcome != crate::outcome::Binding::NotRequested {
        field(
            out,
            "Artifact",
            &with_state(a.checks.artifact_binding, short(&a.binding.detail)),
        )?;
    }

    if let Some(decision) = &a.decision {
        let met = decision
            .results
            .iter()
            .filter(|r| r.outcome == Outcome::Pass)
            .count();
        field(
            out,
            "Policy",
            &format!(
                "{} v{}: {met}/{} requirements met",
                short(&decision.policy_id),
                short(&decision.policy_version),
                decision.results.len()
            ),
        )?;
        for result in decision
            .results
            .iter()
            .filter(|r| r.outcome != Outcome::Pass)
        {
            let state = match result.outcome {
                Outcome::Fail => CheckState::Fail,
                _ => CheckState::CannotEvaluate,
            };
            item(
                out,
                "x",
                &format!(
                    "{}: {}",
                    short(&result.name),
                    with_state(state, short(&result.detail))
                ),
            )?;
        }
    }

    if a.trust.mode == "no-key-set" {
        field(out, "Keys", a.trust.describe())?;
    }

    let adapter = adapter_summary(out, a)?;
    // What a resource pass establishes is printed whole: a shortened sentence
    // could drop the qualifier that keeps it honest. Only on a pass, because
    // on anything else nothing was established.
    if a.verdict == Verdict::ResourceTransparent {
        let proves = a
            .adapter_summary
            .as_ref()
            .map(|s| s.proves.as_str())
            .filter(|p| !p.is_empty());
        let scope = a
            .diagnostics
            .iter()
            .find(|d| d.code == "ResourceAppraisalScoped")
            .map(|d| {
                d.message
                    .strip_prefix("this result is scoped: ")
                    .unwrap_or(&d.message)
            });
        if let Some(text) = proves.or(scope) {
            field(out, "Proves", &safe(text))?;
        }
    }

    let shown: Vec<_> = a
        .diagnostics
        .iter()
        .filter(|d| !shown_elsewhere(a, d, &adapter))
        .collect();
    for d in shown.iter().filter(|d| d.severity == Severity::Error) {
        item(out, "x", &format!("{}: {}", d.code, short(&d.message)))?;
    }
    for d in shown.iter().filter(|d| d.severity == Severity::Warning) {
        field(out, "Note", &short(&d.message))?;
    }
    if let Some(primary) = &a.primary {
        if !a
            .diagnostics
            .iter()
            .any(|d| d.code == primary.code && d.message == primary.message)
        {
            item(
                out,
                "x",
                &format!("{}: {}", primary.code, short(&primary.message)),
            )?;
        }
        // One next step, and only when the run did not pass: a pass has no
        // action to take, and repeating every diagnostic's action buries the
        // one that matters.
        if !a.verdict.is_pass() {
            field(out, "Next", &short(primary.action))?;
        }
    }

    // Gaps the operator can close come first, each with what to do; the rest
    // are inherent to this run and read as one list.
    let mut fixable: Vec<String> = Vec::new();
    let mut not_proven: Vec<String> = Vec::new();
    for gap in &a.not_checked {
        match gap.remedy {
            Some(remedy) => {
                let line = format!("{} -> {remedy}", gap.label);
                if !fixable.contains(&line) {
                    fixable.push(line);
                }
            }
            None => {
                if !not_proven.iter().any(|l| l == gap.label) {
                    not_proven.push(gap.label.to_string());
                }
            }
        }
    }
    for label in adapter.not_proven {
        if !not_proven.contains(&label) {
            not_proven.push(label);
        }
    }
    for line in &fixable {
        item(out, "!", line)?;
    }
    if !not_proven.is_empty() {
        field(out, "Not proven", &not_proven.join(", "))?;
    }

    if a.acquisition
        .as_ref()
        .is_some_and(|x| !x.configurations.is_empty())
    {
        writeln!(out, "  Service configuration is shown with --verbose.")?;
    }
    Ok(())
}

/// What the adapter section printed, so the rest of the summary does not
/// repeat it.
struct AdapterShown {
    /// A non-passing check was printed as a failure item.
    failure_items: bool,
    /// The details printed as failure items.
    details: Vec<String>,
    /// Labels of checks outside the adapter's claim that did not pass.
    not_proven: Vec<String>,
}

fn adapter_summary(out: &mut impl Write, a: &Assessment) -> io::Result<AdapterShown> {
    let mut shown = AdapterShown {
        failure_items: false,
        details: Vec::new(),
        not_proven: Vec::new(),
    };
    let checks = &a.checks.adapter;
    if checks.is_empty() {
        return Ok(shown);
    }
    let layout = a.adapter_summary.clone().unwrap_or_default();

    if let Some(evidence) = &layout.evidence {
        field(out, "Evidence", &short(evidence))?;
    }

    let column = |name: &str| layout.columns.iter().any(|(c, _)| *c == name);
    let tabled = findings_table(out, a, &layout)?;

    let passed: Vec<_> = checks
        .iter()
        .filter(|c| c.state == CheckState::Pass && !(tabled && column(&c.name)))
        .collect();
    let width = passed
        .iter()
        .map(|c| short(&c.label).chars().count())
        .max()
        .unwrap_or(0)
        .max(LABEL_WIDTH - 1);
    for check in &passed {
        let label = short(&check.label);
        wrap(
            out,
            &format!("  {label:<width$}  "),
            2 + width + 2,
            &short(&check.detail),
        )?;
    }

    // A check the adapter declared outside its claim bounds a pass rather
    // than deciding it, so on a pass it is a limit, not a failure. A failed
    // check is always a failure, and on a non-pass every unfinished check is
    // part of the reason.
    let mut groups: Vec<(String, Vec<&crate::outcome::AdapterCheck>)> = Vec::new();
    for check in checks.iter().filter(|c| c.state != CheckState::Pass) {
        let required = a.checks.adapter_required.contains(&check.name);
        if check.state != CheckState::Fail && !required && a.verdict.is_pass() {
            shown.not_proven.push(short(&check.label).to_lowercase());
            continue;
        }
        shown.details.push(check.detail.clone());
        let detail = with_state(check.state, short(&check.detail));
        match groups.iter_mut().find(|(d, _)| *d == detail) {
            Some((_, group)) => group.push(check),
            None => groups.push((detail, vec![check])),
        }
    }
    for (detail, group) in groups {
        let labels: Vec<_> = group.iter().map(|c| short(&c.label)).collect();
        let mut line = format!("{}: {detail}", labels.join(", "));
        let mut remedies: Vec<&str> = Vec::new();
        for check in &group {
            for (_, remedy) in layout.remedies.iter().filter(|(c, _)| *c == check.name) {
                if !remedies.contains(remedy) {
                    remedies.push(remedy);
                }
            }
        }
        for remedy in remedies {
            line.push_str(&format!(" -> {remedy}"));
        }
        item(out, "x", &line)?;
        for check in &group {
            compared_values(out, a, &check.name)?;
        }
        shown.failure_items = true;
    }

    Ok(shown)
}

/// The longest subject the findings table prints before shortening it.
const SUBJECT_WIDTH: usize = 24;

/// One row per subject, one column per check the adapter laid out, when the
/// findings cover more than one subject. Returns whether it printed.
///
/// Every cell is a state or an escaped subject, so an untrusted subject can
/// neither break a line nor shift a column: widths are measured after
/// escaping.
fn findings_table(
    out: &mut impl Write,
    a: &Assessment,
    layout: &crate::outcome::AdapterSummary,
) -> io::Result<bool> {
    let columns: Vec<_> = layout
        .columns
        .iter()
        .filter(|(name, _)| a.checks.adapter.iter().any(|c| c.name == *name))
        .collect();
    let mut subjects: Vec<&str> = Vec::new();
    for f in &a.adapter_findings {
        if columns.iter().any(|(name, _)| *name == f.check) && !subjects.contains(&&*f.subject) {
            subjects.push(&f.subject);
        }
    }
    if columns.is_empty() || subjects.len() < 2 {
        return Ok(false);
    }

    let full: Vec<String> = subjects.iter().map(|s| short(s)).collect();
    // Both ends are kept: generated subjects tend to differ at the end
    // (`...node-1`, `...node-2`) as often as at the start.
    // Cut before escaping, so the bound on the escaped value cannot eat the
    // end, and escape each part, so the cut cannot split an escape.
    let shortened: Vec<String> = subjects
        .iter()
        .map(|s| {
            let chars: Vec<char> = s.chars().collect();
            if chars.len() > SUBJECT_WIDTH {
                let tail = (SUBJECT_WIDTH - 3) / 2;
                let head = SUBJECT_WIDTH - 3 - tail;
                format!(
                    "{}...{}",
                    short(&chars[..head].iter().collect::<String>()),
                    short(&chars[chars.len() - tail..].iter().collect::<String>())
                )
            } else {
                short(s)
            }
        })
        .collect();
    // Two subjects that shorten to the same text would read as one, so the
    // table then prints them in full.
    let distinct = shortened
        .iter()
        .enumerate()
        .all(|(i, s)| !shortened[..i].contains(s));
    let names = if distinct { shortened } else { full };

    let mut widths = vec![names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(0)
        .max(layout.subject.len())];
    for (_, heading) in &columns {
        widths.push(heading.len().max("CANNOT EVAL".len()));
    }
    let row = |cells: Vec<&str>| {
        let mut line = String::from(" ");
        for (cell, width) in cells.iter().zip(&widths) {
            line.push_str(&format!(" {cell:<width$} "));
        }
        line.trim_end().to_string()
    };

    let mut heading = vec![layout.subject];
    heading.extend(columns.iter().map(|(_, h)| *h));
    writeln!(out, "{}", row(heading))?;
    for (subject, name) in subjects.iter().zip(&names) {
        let mut cells = vec![name.as_str()];
        for (check, _) in &columns {
            let state = a
                .adapter_findings
                .iter()
                .find(|f| f.check == *check && f.subject == *subject)
                .map(|f| f.state);
            cells.push(match state {
                Some(CheckState::Pass) => "PASS",
                Some(CheckState::Fail) => "FAIL",
                Some(_) => "CANNOT EVAL",
                None => "-",
            });
        }
        writeln!(out, "{}", row(cells))?;
    }
    Ok(true)
}

/// What a check that did not pass compared, for the subjects where it did not
/// pass: the expected value once when every subject shares it, and the
/// observed value once or per subject.
fn compared_values(out: &mut impl Write, a: &Assessment, check: &str) -> io::Result<()> {
    let findings: Vec<_> = a
        .adapter_findings
        .iter()
        .filter(|f| f.check == check && f.state != CheckState::Pass)
        .collect();
    let expected: Vec<_> = findings
        .iter()
        .filter_map(|f| f.expected.as_deref().map(|v| (f.subject.as_str(), v)))
        .collect();
    let observed: Vec<_> = findings
        .iter()
        .filter_map(|f| f.observed.as_deref().map(|v| (f.subject.as_str(), v)))
        .collect();
    for (label, values) in [("expected", expected), ("observed", observed)] {
        let Some((_, first)) = values.first() else {
            continue;
        };
        let lead = format!("    {label}  ");
        if values.iter().all(|(_, v)| v == first) {
            wrap(out, &lead, lead.len(), &short(first))?;
        } else {
            for (subject, value) in &values {
                let line = format!("{}: {}", short(subject), short(value));
                wrap(out, &lead, lead.len(), &line)?;
            }
        }
    }
    Ok(())
}

/// Whether a diagnostic's content is already on screen in another line.
///
/// Only ever true when the other line carries the same failure: a diagnostic
/// is never skipped merely because it is long or repetitive.
fn shown_elsewhere(a: &Assessment, d: &crate::outcome::Diagnostic, adapter: &AdapterShown) -> bool {
    match d.code {
        // Each failing assertion is printed under the policy line.
        "PolicyAssertionFailed" | "PolicyAssertionUnevaluable" => a.decision.is_some(),
        // Printed as the adapter's failure items.
        "ResourceCheckFailed" | "ResourceAppraisalIncomplete" => adapter.failure_items,
        // Printed as the scope line or as the adapter's claim.
        "ResourceAppraisalScoped" => true,
        // The same words as a failure item already printed.
        "ResourceAppraisalNote" => adapter.details.contains(&d.message),
        // A warning that restates a gap is shown once, as the gap.
        _ => d.severity == Severity::Warning && a.not_checked.iter().any(|gap| gap.code == d.code),
    }
}

fn headline_line(a: &Assessment, color: bool) -> String {
    let banner = styled_banner(a.verdict.banner(), a.verdict.is_pass(), color);
    format!(
        "{banner}  {}  ({}, exit {})",
        a.verdict.sentence(),
        a.verdict.as_str(),
        a.verdict.exit_code()
    )
}

/// A check's value, prefixed with its state unless it passed.
fn with_state(state: CheckState, text: String) -> String {
    if state == CheckState::Pass {
        text
    } else {
        format!("{}: {text}", state.label())
    }
}

fn field(out: &mut impl Write, label: &str, value: &str) -> io::Result<()> {
    wrap(
        out,
        &format!("  {label:<LABEL_WIDTH$} "),
        2 + LABEL_WIDTH + 1,
        value,
    )
}

fn item(out: &mut impl Write, mark: &str, text: &str) -> io::Result<()> {
    wrap(out, &format!("  {mark} "), 4, text)
}

/// Write `first` followed by `text`, wrapped at spaces.
///
/// `text` is already escaped, so it holds no line breaks of its own, and every
/// continuation line is indented: nothing from an untrusted value can reach
/// the start of a line.
fn wrap(out: &mut impl Write, first: &str, indent: usize, text: &str) -> io::Result<()> {
    let mut line = first.to_string();
    let mut empty = true;
    for word in text.split(' ') {
        if !empty && line.chars().count() + 1 + word.chars().count() > WRAP_WIDTH {
            writeln!(out, "{}", line.trim_end())?;
            line = " ".repeat(indent);
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        line.push_str(word);
        empty = false;
    }
    writeln!(out, "{}", line.trim_end())
}

/// Caveats that apply to the run as a whole rather than to one gap.
fn run_limitations(a: &Assessment) -> Vec<&'static str> {
    let mut lines = Vec::new();
    let anchored = a.facts.as_ref().is_some_and(|facts| {
        matches!(&facts.chain_outcome,
            Some(scitt_receipt::chain::Outcome::Valid(details)) if details.anchored_externally)
    });
    let pinned_root = a.decision.as_ref().is_some_and(|decision| {
        decision.results.iter().any(|r| {
            matches!(
                r.name.as_str(),
                "requireChainToRootSha256" | "requireChainToRootFromHttps"
            ) && r.outcome == scitt_policy::Outcome::Pass
        })
    });
    if !anchored && !pinned_root {
        lines.push(
            "No independent publisher authorization is established by a receipt issuer assertion.",
        );
    }
    if a.trust.mode == "acquired-key-set" {
        lines.push("Receipt-key freshness is not established by acquisition.");
    }
    lines
}

/// Each selected service's current configuration, after everything that
/// decided the verdict.
///
/// Placed last, under a heading that says it changed nothing, so it cannot be
/// read as part of the reasoning above it. Every key and value came from the
/// service and is escaped; the document is printed in full because showing
/// the policy text is the whole point of the section.
fn service_configuration(out: &mut impl Write, a: &Assessment) -> io::Result<()> {
    use scitt_network::configuration::Outcome;

    let Some(acquisition) = &a.acquisition else {
        return Ok(());
    };
    if acquisition.configurations.is_empty() {
        return Ok(());
    }
    writeln!(out)?;
    writeln!(
        out,
        "Service configuration (informational; does not affect the verdict)"
    )?;
    for o in &acquisition.configurations {
        writeln!(out, "  {}", safe_config(&o.issuer))?;
        if let Some(url) = &o.url {
            writeln!(out, "    endpoint            {}", safe_config(url))?;
        }
        match &o.outcome {
            Outcome::Retrieved(c) => {
                writeln!(
                    out,
                    "    observed at UTC     {}",
                    crate::display::timestamp(o.observed_at)
                )?;
                if let Some(cert) = &o.service_cert_sha256 {
                    writeln!(out, "    TLS service cert    sha256:{cert}")?;
                }
                writeln!(
                    out,
                    "    response            sha256:{} ({} bytes)",
                    c.sha256,
                    c.bytes.len()
                )?;
                if c.document.is_empty() {
                    writeln!(out, "    (empty object)")?;
                }
                for (key, value) in &c.document {
                    json_lines(out, key, value, 2)?;
                }
            }
            Outcome::Failed(e) => {
                writeln!(
                    out,
                    "    not read            [{}] {}",
                    e.diagnostic.code(),
                    safe(&e.detail)
                )?;
            }
            Outcome::NotAttempted(why) => {
                writeln!(out, "    not asked           {}", safe(why))?;
            }
        }
    }
    writeln!(out, "  Limitations:")?;
    for l in crate::record::CONFIGURATION_LIMITATIONS {
        writeln!(out, "    - {l}")?;
    }
    Ok(())
}

/// Print one JSON member as indented `key: value` lines.
///
/// Generic on purpose: the tool does not know, and should not pretend to
/// know, what a given service's configuration fields mean. A multi-line string
/// such as a policy script is printed as an indented block so it reads as
/// code rather than as one escaped line.
fn json_lines(
    out: &mut impl Write,
    key: &str,
    value: &serde_json::Value,
    depth: usize,
) -> io::Result<()> {
    use serde_json::Value;

    let pad = "  ".repeat(depth);
    let key = safe_config(key);
    match value {
        Value::Object(members) if members.is_empty() => writeln!(out, "{pad}{key}: {{}}"),
        Value::Object(members) => {
            writeln!(out, "{pad}{key}:")?;
            for (k, v) in members {
                json_lines(out, k, v, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(items) if items.is_empty() => writeln!(out, "{pad}{key}: []"),
        Value::Array(items) => {
            writeln!(out, "{pad}{key}:")?;
            for (i, v) in items.iter().enumerate() {
                json_lines(out, &format!("[{i}]"), v, depth + 1)?;
            }
            Ok(())
        }
        Value::String(s) if s.contains('\n') => {
            writeln!(out, "{pad}{key}: |")?;
            for line in s.split('\n') {
                writeln!(out, "{pad}  {}", safe_config(line.trim_end_matches('\r')))?;
            }
            Ok(())
        }
        Value::String(s) => writeln!(out, "{pad}{key}: {}", safe_config(s)),
        other => writeln!(out, "{pad}{key}: {other}"),
    }
}

/// Everything a reader needs in order to act, before any evidence.
fn headline(out: &mut impl Write, a: &Assessment, color: bool) -> io::Result<()> {
    writeln!(out, "Verdict")?;
    writeln!(out, "-------")?;
    writeln!(out, "{}", headline_line(a, color))?;
    writeln!(out)?;

    if let Some(d) = &a.primary {
        writeln!(
            out,
            "Primary diagnostic:  {} ({})",
            safe(d.code),
            d.category.as_str()
        )?;
        writeln!(out, "  {}", safe(&d.message))?;
        writeln!(out)?;
    }

    if let Some(decision) = &a.decision {
        writeln!(
            out,
            "Policy document:     {} v{}",
            safe(&decision.policy_id),
            safe(&decision.policy_version)
        )?;
    }
    writeln!(out, "Trust material:      {}", a.trust.describe())?;

    // Named "decision" rather than "policy" so it cannot be misread as a
    // second mention of the policy document above it.
    writeln!(
        out,
        "Statement signature: {}",
        a.checks.statement_signature.label()
    )?;
    writeln!(
        out,
        "Receipt inclusion:   {}",
        a.checks.receipt_inclusion.label()
    )?;
    writeln!(
        out,
        "Artifact binding:    {}",
        a.checks.artifact_binding.label()
    )?;
    writeln!(out, "Policy decision:     {}", a.checks.policy.label())?;

    // Adapter checks follow the fixed four, so the core result reads the same
    // whether or not an adapter ran. Labels are padded to the same column as
    // the lines above, and the detail sits underneath rather than inline,
    // because an adapter's reason is usually a sentence and not a word.
    for check in &a.checks.adapter {
        // Padded to the same column as the four above, but with the space
        // written explicitly rather than left to the padding. Adapter labels
        // are longer than the core ones and several overflow the column; with
        // padding alone the label and its state ran together into one word.
        let head = format!("{}:", safe(&check.label));
        writeln!(out, "{head:<20} {}", check.state.label())?;
        if !check.detail.is_empty() {
            writeln!(out, "  {}", safe(&check.detail))?;
        }
    }

    // The distinction the verdict exists to make. A pass that never looked at
    // an artifact is a pass about a file, not about a deployment.
    if a.verdict == Verdict::StatementTransparent {
        writeln!(out)?;
        writeln!(
            out,
            "NOTICE: artifact binding was not requested. This run says the statement is"
        )?;
        writeln!(
            out,
            "        transparent; it does not say which artifact it describes."
        )?;
    }

    // A resource pass is always bounded, and the bound is not a footnote: it
    // names the nodes the claim covers and says the evidence was recorded
    // rather than observed. Printed in the headline, beside the verdict,
    // because this is the sentence most likely to be dropped when the result
    // is quoted to someone else.
    if a.verdict == Verdict::ResourceTransparent {
        if let Some(scope) = a
            .diagnostics
            .iter()
            .find(|d| d.code == "ResourceAppraisalScoped")
        {
            writeln!(out)?;
            writeln!(out, "NOTICE: this pass is scoped.")?;
            writeln!(out, "        {}", safe(&scope.message))?;
        }
    }

    if let Some(d) = &a.primary {
        writeln!(out)?;
        writeln!(out, "Action: {}", safe(d.action))?;
    }

    // Spelled out because this is the case people misread. A non-zero exit that
    // does not mean "compromised" still means "do not proceed".
    if a.verdict == Verdict::CannotEvaluate {
        writeln!(out)?;
        writeln!(
            out,
            "This is not a pass. The tool could not answer the question;"
        )?;
        writeln!(
            out,
            "the usual causes are stale trust material or an unsupported feature."
        )?;
    }
    Ok(())
}

fn detail(out: &mut impl Write, a: &Assessment) -> io::Result<()> {
    writeln!(out, "Details")?;

    if let Some(facts) = &a.facts {
        statement_detail(out, facts)?;
        receipts_detail(out, facts)?;
    } else {
        writeln!(out)?;
        writeln!(
            out,
            "  The run stopped before any statement facts were established."
        )?;
    }

    writeln!(out)?;
    writeln!(out, "  Artifact binding")?;
    writeln!(out, "    {}", safe(&a.binding.detail))?;

    if let Some(decision) = &a.decision {
        policy_detail(out, decision)?;
    }

    // Everything the primary diagnostic did not already say. Gating on
    // `len() > 1` hid a lone diagnostic whenever it was not the primary one,
    // which is precisely when a reader most needs to see it.
    let primary = a.primary.as_ref();
    let rest: Vec<_> = a
        .diagnostics
        .iter()
        .filter(|d| !primary.is_some_and(|p| p.code == d.code && p.message == d.message))
        .collect();
    if !rest.is_empty() {
        writeln!(out)?;
        writeln!(out, "  Diagnostics")?;
        for d in rest {
            writeln!(out, "    [{}] {}", safe(d.code), safe(&d.message))?;
        }
    }

    if !a.not_checked.is_empty() {
        writeln!(out)?;
        writeln!(out, "  Not checked")?;
        for g in &a.not_checked {
            writeln!(out, "    [{}] {}", safe(g.code), safe(&g.message))?;
            writeln!(out, "      impact: {}", safe(g.impact))?;
        }
    }

    let run = run_limitations(a);
    if !a.trust.limitations.is_empty() || !run.is_empty() {
        writeln!(out)?;
        writeln!(out, "  Limitations")?;
        for l in &a.trust.limitations {
            writeln!(out, "    - {}", safe(l))?;
        }
        for l in run {
            writeln!(out, "    - {l}")?;
        }
    }
    service_configuration(out, a)?;
    Ok(())
}

fn statement_detail(out: &mut impl Write, facts: &StatementFacts) -> io::Result<()> {
    writeln!(out)?;
    writeln!(out, "  Statement")?;
    writeln!(out, "    claim digest        {}", facts.claim_digest)?;
    writeln!(
        out,
        "    signed bytes        {}",
        facts.signed_statement_len
    )?;
    writeln!(
        out,
        "    algorithm           {}",
        facts
            .alg
            .map(scitt_receipt::labels::alg::name)
            .unwrap_or_else(|| "(none)".into())
    )?;
    writeln!(
        out,
        "    signature           {}",
        tri(facts.signature_valid)
    )?;
    if let Some(subject) = &facts.leaf_subject {
        writeln!(out, "    signing cert subject {}", safe(subject))?;
    }
    if let Some(iss) = &facts.cwt.iss {
        writeln!(out, "    statement issuer    {}", safe(iss))?;
    }
    if let Some(sub) = &facts.cwt.sub {
        writeln!(out, "    statement subject   {}", safe(sub))?;
    }

    for problem in &facts.problems {
        writeln!(out, "    ! {}", safe(problem))?;
    }
    Ok(())
}

fn receipts_detail(out: &mut impl Write, facts: &StatementFacts) -> io::Result<()> {
    if facts.receipts_present == 0 {
        writeln!(out)?;
        writeln!(out, "  Receipts")?;
        writeln!(
            out,
            "    none — this statement is signed, but not transparent"
        )?;
        return Ok(());
    }
    // Walked by position in the statement so an unreadable receipt keeps its
    // place and number rather than vanishing, which would make a statement
    // whose only receipt is unreadable look like one that carries none. Both
    // lists are in statement order, so each is consumed once: a statement
    // padded with junk blobs must not make this quadratic.
    let mut unevaluable = facts.unevaluable_receipts.iter().peekable();
    let mut evaluated = facts.receipts.iter().peekable();
    for index in 0..facts.receipts_present {
        if let Some(u) = unevaluable.next_if(|u| u.index == index) {
            writeln!(out)?;
            writeln!(out, "  Receipt {}", index + 1)?;
            writeln!(out, "    could not be evaluated  {}", safe(&u.reason))?;
            continue;
        }
        let Some(r) = evaluated.next_if(|r| r.index == index) else {
            continue;
        };
        writeln!(out)?;
        writeln!(out, "  Receipt {}", index + 1)?;
        writeln!(
            out,
            "    receipt issuer      {}",
            safe(r.issuer.as_deref().unwrap_or("(none)"))
        )?;
        writeln!(
            out,
            "    receipt key id      {}",
            safe(r.kid.as_deref().unwrap_or("(none)"))
        )?;
        writeln!(
            out,
            "    registered at UTC   {}",
            crate::display::optional_timestamp(r.registered_at)
        )?;
        writeln!(
            out,
            "    merkle root         {}",
            safe(r.root.as_deref().unwrap_or("(not computed)"))
        )?;
        writeln!(
            out,
            "    key lookup          {}",
            r.key_lookup
                .as_ref()
                .map(describe_lookup)
                .unwrap_or("(not attempted)")
        )?;
        writeln!(
            out,
            "    root signature      {}",
            tri(r.root_signature_valid)
        )?;
        writeln!(out, "    bound to statement  {}", tri(r.bound_to_statement))?;
        for problem in &r.problems {
            writeln!(out, "    ! {}", safe(problem))?;
        }
    }
    Ok(())
}

fn policy_detail(out: &mut impl Write, decision: &PolicyDecision) -> io::Result<()> {
    writeln!(out)?;
    writeln!(
        out,
        "  Policy {} v{}",
        safe(&decision.policy_id),
        safe(&decision.policy_version)
    )?;
    for r in &decision.results {
        // Spelled out rather than symbolic. "????" was memorable but told an
        // auditor nothing about whether the rule was skipped or unanswerable.
        let mark = match r.outcome {
            Outcome::Pass => CheckState::Pass,
            Outcome::Fail => CheckState::Fail,
            Outcome::CannotEvaluate => CheckState::CannotEvaluate,
        };
        writeln!(
            out,
            "    [{}] {} — {}",
            mark.label(),
            safe(&r.name),
            safe(&r.detail)
        )?;
    }
    Ok(())
}

/// Describe a statement without verifying any part of it.
///
/// Everything printed here is read straight off the file. None of it has been
/// checked against a key, a trust anchor, or a policy — a forged statement will
/// inspect exactly as cleanly as a genuine one. The purpose is to let someone
/// see what a statement contains *before* they have the trust material to
/// judge it, which is where most people start.
pub fn inspect(
    statement: &Sign1,
    verbose: bool,
    decoded: Option<&crate::decode::Decoded>,
) -> scitt_receipt::Result<()> {
    // Before the claims, not only after them. Everything below is what the
    // file says about itself, and a reader who scrolls away at the first
    // interesting field never reaches a notice placed at the foot. It is
    // repeated at the end for the reader who does.
    println!("Inspection only — nothing here has been verified.");
    println!();
    println!("COSE_Sign1");
    println!("  {:<19} {}", "tagged", statement.was_tagged);
    println!(
        "  {:<19} {}",
        "claim digest",
        scitt_receipt::cbor::hex(&statement.claim_digest()?)
    );
    println!(
        "  {:<19} {}",
        "signed bytes",
        statement.signed_statement_bytes()?.len()
    );

    print_bucket("Protected headers", &statement.protected, verbose, true);
    print_bucket(
        "Unprotected headers",
        &statement.unprotected,
        verbose,
        false,
    );

    println!();
    println!("Payload");
    match &statement.payload {
        Some(bytes) => {
            println!("  {:<19} {}", "bytes", bytes.len());
            if let Some(cty) = statement.content_type() {
                println!("  {:<19} {}", "content type", safe_whole(&cty));
            }
            // In a hash envelope the payload *is* a digest of something else
            // (RFC 9995). Printing sha-256 of it would be the hash of a hash —
            // a number that looks like the artifact digest a reader is hunting
            // for, and is not. Show the digest itself instead.
            if let Some(alg) = statement.payload_hash_alg() {
                println!(
                    "  {:<19} {} digest of the preimage, not the preimage itself",
                    "hash envelope",
                    scitt_receipt::labels::alg::name(alg)
                );
                println!("  {:<19} {}", "digest", scitt_receipt::cbor::hex(bytes));
                if let Some(cty) = statement.payload_preimage_content_type() {
                    println!("  {:<19} {}", "preimage cty", safe_whole(&cty));
                }
                if let Some(loc) = statement.payload_location() {
                    println!("  {:<19} {}", "preimage at", safe_whole(&loc));
                }
            } else {
                println!("  {:<19} {}", "sha-256", scitt_receipt::sha256_hex(bytes));
                print_payload_json(statement, bytes, verbose);
            }
        }
        None => println!("  detached — the payload is not carried in this file"),
    }

    println!();
    println!("Signature");
    println!("  {:<19} {}", "bytes", statement.signature.len());

    if verbose {
        inspect_chain(statement);
    } else if let Ok(Some((subject, issuer))) = statement.leaf_names() {
        println!();
        println!("Signing certificate");
        println!("  {:<19} {}", "subject", safe_whole(&subject));
        println!("  {:<19} {}", "issuer", safe_whole(&issuer));
    }

    inspect_receipts(statement, verbose);

    if let Some(decoded) = decoded {
        print_decoded(decoded);
    }

    println!();
    println!("inspect does not verify anything. Use `verify` to make a decision.");
    Ok(())
}

/// Print an explicitly requested decoded claim.
///
/// The digest leads, because it is the reason to run this: a producer that
/// embeds an encoded document usually publishes the digest of its decoded
/// bytes in a neighbouring field, and the point of the section is to put the
/// two side by side. The preview is last and bounded, so a 19 KB policy cannot
/// push the digest off the screen.
fn print_decoded(decoded: &crate::decode::Decoded) {
    println!();
    println!("Decoded claim");
    println!("  {:<19} {}", "path", decoded.path);
    println!("  {:<19} {}", "encoding", decoded.encoding);
    println!("  {:<19} {}", "decoded bytes", decoded.bytes.len());
    println!("  {:<19} {}", "sha-256", decoded.sha256);
    if !decoded.utf8 {
        println!(
            "  {:<19} the decoded bytes are not valid UTF-8, so they are shown as hex",
            "not text"
        );
    }
    // Restated here and not only at the foot of the report: this section is
    // the one a reader is most likely to screenshot or paste on its own.
    println!(
        "  {:<19} not verified — inspect authenticates nothing",
        "authentication"
    );

    println!();
    println!("  preview");
    for line in decoded.preview.lines() {
        println!("    {line}");
    }
    if decoded.preview_truncated {
        println!("    … truncated; --verbose prints it all, --decode-out writes the exact bytes");
    }
}

/// Print one COSE header bucket.
///
/// Grouping by bucket is not cosmetic. Everything under `Unprotected headers`
/// sits *outside* the signature and can be changed by anyone who handled the
/// file. A reader who cannot tell the two apart cannot tell what the signer
/// actually committed to.
/// Print a header bucket.
///
/// `addressable` says whether a `protectedHeaders` policy assertion can reach
/// these headers. Only the protected bucket qualifies, so only there is the
/// label printed in `path` form — advertising that syntax over the unprotected
/// bucket would offer an author a path that resolves to nothing.
fn print_bucket(title: &str, bucket: &CborValue, verbose: bool, addressable: bool) {
    println!();
    println!("{title}");
    let CborValue::Map(entries) = bucket else {
        println!("  (not a header map)");
        return;
    };
    if entries.is_empty() {
        println!("  (none)");
        return;
    }
    for (key, value) in entries {
        print_header(key, value, verbose, addressable);
    }
}

/// The `path` segment a policy would use to address this header, or `None` for
/// a key no policy can name.
///
/// Integer labels print bare and text labels quoted, because that is precisely
/// the distinction a policy `path` draws: a JSON number and a JSON string
/// address different headers. Serialising through `serde_json` rather than
/// `Debug` keeps the quoting honest for labels outside ASCII.
fn path_segment(key: &CborValue) -> Option<String> {
    match key {
        CborValue::Int(i) => Some(i.to_string()),
        CborValue::TextString(s) => serde_json::to_string(s).ok(),
        _ => None,
    }
}

/// Print one header, naming the label when this build understands it.
///
/// Headers we do not interpret are still printed, and marked. A header nobody
/// renders is a header nobody audits.
///
/// The bracketed label is the other half of that: a name alone tells an author
/// what a header means but not how to write a rule about it, and the numbers
/// live in an IANA registry rather than in this output.
fn print_header(key: &CborValue, value: &CborValue, verbose: bool, addressable: bool) {
    let (name, known) = match key {
        CborValue::Int(i) => match scitt_receipt::labels::header_display_name(*i) {
            Some(name) => (name.to_string(), true),
            None => (i.to_string(), false),
        },
        CborValue::TextString(s) => (safe_whole(s), false),
        other => (scitt_receipt::cbor::type_name(other).to_string(), false),
    };

    let heading = match path_segment(key).filter(|_| addressable) {
        Some(segment) if known => format!("{name} [{segment}]"),
        Some(segment) => format!("[{segment}]"),
        None => name,
    };

    if matches!(key, CborValue::Int(i) if *i == scitt_receipt::labels::CWT_CLAIMS) {
        println!("  {heading}");
        let parent = addressable.then_some(scitt_receipt::labels::CWT_CLAIMS);
        print_cwt_claims(value, verbose, parent);
        return;
    }

    let rendered = header_value_text(key, value, verbose, known);
    if known {
        println!("  {heading:<24} {rendered}");
    } else {
        println!("  {heading:<24} {rendered}  (not interpreted)");
        // "array of 1" names the shape and stops. That is enough to prove a
        // header is there and nowhere near enough to write a rule about it,
        // so the author's next move is to decode the file by hand in another
        // tool. Descending here removes that step: every member is printed
        // with the `path` a policy would use to reach it.
        //
        // Only for headers this build does not interpret. A known label has a
        // renderer that already says something better than its raw structure.
        if let Some(root) = path_segment(key).filter(|_| addressable) {
            print_members(value, &root, verbose, 1);
        }
    }
}

/// Print the members of an uninterpreted container, each with its full policy
/// `path`.
///
/// `depth` counts segments already spent, so the walk stops where
/// `MAX_HEADER_PATH_DEPTH` stops: past it a policy cannot address the value,
/// and printing one would advertise a rule the engine refuses to parse.
fn print_members(value: &CborValue, path: &str, verbose: bool, depth: usize) {
    let members: Vec<(String, &CborValue)> = match value {
        // An integer indexes an array, which is what the policy engine does
        // with a numeric segment at this position.
        CborValue::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        CborValue::Map(entries) => entries
            .iter()
            .map(|(k, v)| {
                // A label that is neither an integer nor text has no `path`
                // spelling. Render it so it is still visible, but do not
                // print a path an author cannot type.
                let segment =
                    path_segment(k).unwrap_or_else(|| safe_whole(&scitt_receipt::render_scalar(k)));
                (segment, v)
            })
            .collect(),
        _ => return,
    };

    let indent = "  ".repeat(depth + 1);
    if depth >= scitt_policy::MAX_HEADER_PATH_DEPTH {
        println!("{indent}… deeper than a policy path can address");
        return;
    }

    for (segment, member) in members {
        let child = format!("{path}, {segment}");
        let heading = format!("[{child}]");
        println!("{indent}{heading:<28} {}", scalar(member, verbose, false));
        print_members(member, &child, verbose, depth + 1);
    }
}

/// Print the payload's claims, each with the `path` a policy uses to reach it.
///
/// `bytes 72096` names the shape and stops, which is the same dead end
/// `print_members` was written to remove one level up: it proves a payload is
/// there, gives an author nothing to write a rule against, and sends them to
/// decode the file in a second tool. The fields a gate actually wants — a
/// build id, a source commit — live here and nowhere else.
///
/// Only a payload the statement *declares* to be JSON is decoded, matching
/// what `payloadJson` will read. Sniffing the bytes would print structure the
/// issuer never claimed was there, and invite a rule against it that the
/// policy engine would then refuse to evaluate.
fn print_payload_json(statement: &Sign1, bytes: &[u8], verbose: bool) {
    let Some(content_type) = statement.content_type() else {
        return;
    };
    if !scitt_policy::declares_json(&content_type) {
        return;
    }

    println!("  json");
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(document) => print_claims(&document, None, verbose, 0),
        // Loud rather than silent: a statement whose content type and payload
        // disagree is a defect, and `payloadJson` will fail against it.
        Err(why) => println!(
            "    not valid JSON, despite the declared content type: {}",
            safe_whole(&why.to_string())
        ),
    }
}

/// Print each claim in a JSON document beside its policy `path`.
///
/// `path` is `None` at the root, where there is no segment to print yet.
/// `depth` counts segments already spent, so the walk stops where
/// `MAX_HEADER_PATH_DEPTH` stops — printing a claim past it would advertise a
/// rule the policy engine refuses to parse.
fn print_claims(value: &serde_json::Value, path: Option<&str>, verbose: bool, depth: usize) {
    let members: Vec<(String, &serde_json::Value)> = match value {
        serde_json::Value::Object(fields) => fields
            .iter()
            // A key is quoted because that is how it is written in a path; a
            // bare `build` would suggest an identifier rather than a string.
            .map(|(k, v)| (format!("'{}'", safe_whole(k)), v))
            .collect(),
        serde_json::Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        _ => return,
    };

    let indent = "  ".repeat(depth + 2);
    if depth >= scitt_policy::MAX_HEADER_PATH_DEPTH {
        println!("{indent}… deeper than a policy path can address");
        return;
    }

    for (segment, member) in members {
        let child = match path {
            Some(parent) => format!("{parent}, {segment}"),
            None => segment,
        };
        let heading = format!("[{child}]");
        println!("{indent}{heading:<44} {}", json_scalar(member, verbose));
        print_claims(member, Some(&child), verbose, depth + 1);
    }
}

/// Render one JSON value for the payload listing.
///
/// A container names its shape, because its members are printed underneath it
/// on their own lines. A long string is summarised unless asked for, so a
/// 20 KB base64 blob does not bury the four fields worth reading.
fn json_scalar(value: &serde_json::Value, verbose: bool) -> String {
    match value {
        serde_json::Value::Null => "null".into(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) if !verbose && s.chars().count() > TEXT_LIMIT => {
            let head: String = s.chars().take(32).collect();
            format!("{} chars: {}…", s.chars().count(), safe_whole(&head))
        }
        serde_json::Value::String(s) => format!("'{}'", safe_whole(s)),
        serde_json::Value::Array(items) => format!("array of {}", items.len()),
        serde_json::Value::Object(fields) => format!("object of {}", fields.len()),
    }
}

/// An algorithm as `NAME (value)`.
///
/// The name is what a person reads; the number is what a policy has to write,
/// since `protectedHeaders` matches the integer on the wire and not this
/// rendering. Printing only the name left the author to find `ES256 = -7` in
/// an IANA registry — the same dead end the bracketed labels removed.
fn alg_display(alg: i64) -> String {
    format!("{} ({alg})", scitt_receipt::labels::alg::name(alg))
}

fn header_value_text(key: &CborValue, value: &CborValue, verbose: bool, known: bool) -> String {
    use scitt_receipt::cbor;
    use scitt_receipt::labels;

    let CborValue::Int(label) = key else {
        return scalar(value, verbose, known);
    };
    match *label {
        labels::ALG => cbor::as_int(value)
            .map(alg_display)
            .unwrap_or_else(|_| scalar(value, verbose, known)),
        // Same registry as `alg`, so the same naming applies. Left as a bare
        // integer this reads as an opaque constant, when it is the single fact
        // that decides how an artifact gets hashed.
        labels::PAYLOAD_HASH_ALG => cbor::as_int(value)
            .map(alg_display)
            .unwrap_or_else(|_| scalar(value, verbose, known)),
        // A CCF `kid` is a byte string holding ASCII hex, not raw digest bytes.
        labels::KID => cbor::as_kid(value)
            .map(|kid| safe_whole(&kid))
            .unwrap_or_else(|_| scalar(value, verbose, known)),
        labels::X5T => x5t_text(value).unwrap_or_else(|| scalar(value, verbose, known)),
        labels::X5CHAIN => format!("{} certificate(s)", count_items(value)),
        labels::RECEIPTS => count_items(value).to_string(),
        labels::VERIFIABLE_DATA_STRUCTURE => match cbor::as_int(value) {
            Ok(labels::CCF_LEDGER_SHA256) => "2 (CCF_LEDGER_SHA256)".into(),
            Ok(other) => format!("{other} (not supported by this build)"),
            Err(_) => scalar(value, verbose, known),
        },
        labels::VDP => "present — see the inclusion proof below".into(),
        _ => scalar(value, verbose, known),
    }
}

/// Print the CWT claims bucket.
///
/// `parent` carries the enclosing header's label so each claim can show its
/// **full** path. A claim is two segments deep, and that is exactly where an
/// author is most likely to guess wrong.
fn print_cwt_claims(value: &CborValue, verbose: bool, parent: Option<i64>) {
    use scitt_receipt::cbor;
    use scitt_receipt::labels;

    let CborValue::Map(entries) = value else {
        println!("    {}", scalar(value, verbose, false));
        return;
    };
    for (key, claim) in entries {
        let (name, known) = match key {
            CborValue::Int(i) => match labels::cwt_claim_name(*i) {
                Some(name) => (name.to_string(), true),
                None => (i.to_string(), false),
            },
            CborValue::TextString(s) => (safe_whole(s), false),
            other => (cbor::type_name(other).to_string(), false),
        };
        let heading = match (parent, path_segment(key)) {
            (Some(outer), Some(segment)) if known => format!("{name} [{outer}, {segment}]"),
            (Some(outer), Some(segment)) => format!("[{outer}, {segment}]"),
            _ => name,
        };
        let rendered = match key {
            CborValue::Int(i)
                if matches!(*i, labels::CWT_IAT | labels::CWT_NBF | labels::CWT_EXP) =>
            {
                crate::display::optional_timestamp(cbor::as_numeric_date(claim).ok())
            }
            _ => scalar(claim, verbose, known),
        };
        println!("    {heading:<22} {rendered}");
    }
}

/// `x5t` is `[hashAlg, hashValue]`, and the algorithm is addressable on its own
/// at `[34, 0]`, so it carries its numeric form like any other.
fn x5t_text(value: &CborValue) -> Option<String> {
    use scitt_receipt::cbor;
    let items = cbor::as_array(value).ok()?;
    if items.len() != 2 {
        return None;
    }
    Some(format!(
        "{} {}",
        alg_display(cbor::as_int(&items[0]).ok()?),
        cbor::hex(cbor::as_bytes(&items[1]).ok()?)
    ))
}

/// A single certificate or receipt may be encoded bare rather than in an array.
fn count_items(value: &CborValue) -> usize {
    match value {
        CborValue::Array(items) => items.len(),
        CborValue::ByteString(_) => 1,
        _ => 0,
    }
}

/// A rendering that cannot flood a terminal, or drive one.
///
/// Only values under labels this build does *not* interpret are summarised. A
/// field we chose to name is a field somebody came to read: truncating `iss`
/// would hide the exact string a policy has to match. Unknown fields are the
/// flood risk — one statement we tested against carries a 684-character
/// detached signature in a header nothing here interprets.
///
/// Every text string is escaped whether or not it was summarised. A statement
/// is untrusted input here — `inspect` verifies nothing — and its text is
/// chosen by whoever produced the file. Unescaped, a header value can end a
/// line and start one that reads exactly like a verdict this command never
/// reaches, or emit a colour sequence that paints it.
fn scalar(value: &CborValue, verbose: bool, known: bool) -> String {
    match value {
        CborValue::TextString(s) if !known && !verbose && s.chars().count() > TEXT_LIMIT => {
            let head: String = s.chars().take(32).collect();
            format!("{} chars: {}…", s.chars().count(), safe_whole(&head))
        }
        CborValue::TextString(s) => safe_whole(s),
        other => safe_whole(&scitt_receipt::render_scalar(other)),
    }
}

fn inspect_chain(statement: &Sign1) {
    let chain = statement.describe_chain();
    if chain.is_empty() {
        println!();
        println!("Certificate chain");
        println!("  none — this statement carries no x5chain");
        return;
    }
    for cert in chain {
        println!();
        println!(
            "Certificate {} {}",
            cert.index + 1,
            if cert.index == 0 { "(leaf)" } else { "" }
        );
        if let Some(problem) = &cert.problem {
            println!("  problem             {}", safe_whole(problem));
            println!("  sha-256             {}", cert.sha256);
            continue;
        }
        // A distinguished name is chosen by whoever built the certificate, and
        // `inspect` has established nothing about who that was.
        println!(
            "  subject             {}",
            cert.subject
                .as_deref()
                .map(safe_whole)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  issuer              {}",
            cert.issuer
                .as_deref()
                .map(safe_whole)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  version             {}",
            cert.version
                .map(|v| format!("v{}", v + 1))
                .unwrap_or_else(|| "(unknown)".into())
        );
        println!("  sha-256             {}", cert.sha256);
        println!(
            "  basic constraints   {}",
            match cert.basic_constraints {
                Some((critical, ca, path_len)) => format!(
                    "ca={ca}{}{}",
                    path_len
                        .map(|n| format!(", path len {n}"))
                        .unwrap_or_default(),
                    if critical { ", critical" } else { "" }
                ),
                None => "(not present)".into(),
            }
        );
        println!(
            "  key cert sign       {}",
            match cert.key_cert_sign {
                Some(true) => "yes",
                Some(false) => "no",
                None => "(no key usage extension)",
            }
        );
        if cert.extended_key_usage.is_empty() {
            println!("  extended key usage  (none present)");
        } else {
            for (i, oid) in cert.extended_key_usage.iter().enumerate() {
                let label = if i == 0 { "extended key usage" } else { "" };
                println!("  {label:<19} {oid}");
            }
            if cert.eku_critical == Some(true) {
                println!("  {:<19} marked critical", "");
            }
        }
        // Loud, because this predicts a verify-time rejection rather than
        // describing a property. Someone inspecting a chain that cannot pass
        // should learn it here, not from an opaque failure later.
        for oid in &cert.unhandled_critical_extensions {
            println!("  unhandled critical  {oid} — `verify` will reject this chain");
        }
    }
}

fn inspect_receipts(statement: &Sign1, verbose: bool) {
    let receipts = statement.receipts();
    if receipts.is_empty() {
        println!();
        println!("Receipts");
        println!("  none — this statement is signed, but not transparent");
        return;
    }
    for (index, bytes) in receipts.iter().enumerate() {
        println!();
        println!("Receipt {}", index + 1);
        let summary = match scitt_receipt::describe_receipt(bytes) {
            Ok(s) => s,
            Err(e) => {
                println!("  could not be read    {}", safe_whole(&e.to_string()));
                continue;
            }
        };
        println!(
            "  algorithm           {}",
            summary
                .algorithm
                .map(scitt_receipt::labels::alg::name)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  receipt key id      {}",
            summary
                .kid
                .as_deref()
                .map(safe_whole)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  receipt issuer      {}",
            summary
                .issuer
                .as_deref()
                .map(safe_whole)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  receipt subject     {}",
            summary
                .subject
                .as_deref()
                .map(safe_whole)
                .unwrap_or_else(|| "(none)".into())
        );
        println!(
            "  registered at UTC   {}",
            crate::display::optional_timestamp(summary.registered_at)
        );
        println!(
            "  data structure      {}",
            match summary.vds {
                Some(scitt_receipt::labels::CCF_LEDGER_SHA256) => "2 (CCF_LEDGER_SHA256)".into(),
                Some(other) => format!("{other} (not supported by this build)"),
                None => "(none)".into(),
            }
        );
        println!(
            "  registration txid   {}",
            match (&summary.registration_txid, &summary.commit_evidence) {
                (Some(txid), _) => safe_whole(txid),
                (None, Some(_)) =>
                    "(commit evidence is not in ce:<view>.<seqno>:<nonce> form)".into(),
                (None, None) => "(none)".into(),
            }
        );
        // Labelled because readers took this for the registration and looked
        // the statement up by it, which the ledger refuses: it is where the
        // Merkle root was signed, not where the statement was submitted.
        println!(
            "  ccf txid            {}",
            summary
                .ccf_txid
                .as_deref()
                .map(|t| format!("{} (signature transaction)", safe_whole(t)))
                .unwrap_or_else(|| "(none)".into())
        );

        if verbose {
            print_inclusion_proof(&summary);
            print_labels("  protected headers  ", &summary.protected_labels);
            print_labels("  unprotected headers", &summary.unprotected_labels);
        }

        for problem in &summary.problems {
            println!("  problem             {}", safe_whole(problem));
        }
    }
}

/// The receipt's inclusion proof, decoded but not evaluated.
///
/// These are the components the receipt stores. No hash is computed and no root
/// is reached: `verify` does that. A Merkle root printed beside an unchecked
/// proof is exactly the sort of thing a reader mistakes for evidence.
fn print_inclusion_proof(summary: &scitt_receipt::ReceiptSummary) {
    let Some(proof) = &summary.inclusion_proof else {
        return;
    };
    println!("  inclusion proof");
    println!("    {:<17} {}", "write set digest", proof.write_set_digest);
    println!(
        "    {:<17} {}",
        "commit evidence",
        safe_whole(&proof.commit_evidence)
    );
    println!("    {:<17} {}", "claims digest", proof.claims_digest);
    println!("    {:<17} {} step(s)", "merkle path", proof.path.len());
    for (index, step) in proof.path.iter().enumerate() {
        println!(
            "      {index:<2} sibling {:<5} {}",
            if step.sibling_left { "left" } else { "right" },
            step.digest
        );
    }
}

fn print_labels(prefix: &str, labels: &[String]) {
    if labels.is_empty() {
        println!("{prefix} (none)");
        return;
    }
    let escaped: Vec<String> = labels.iter().map(|l| safe_whole(l)).collect();
    println!("{prefix} {}", escaped.join(", "));
}

fn styled_banner(banner: &str, pass: bool, color: bool) -> String {
    if !color {
        return banner.to_string();
    }
    let code = if pass { "1;32" } else { "1;31" };
    format!("\u{1b}[{code}m{banner}\u{1b}[0m")
}

/// Render a tri-state honestly.
///
/// `None` prints as "not checked", never as a blank or a dash that could be
/// skimmed as a pass.
fn tri(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "valid",
        Some(false) => "INVALID",
        None => "not checked",
    }
}

fn describe_lookup(lookup: &KeyLookup) -> &'static str {
    match lookup {
        KeyLookup::Found => "found",
        KeyLookup::UnknownKid => "unknown kid — trust material may be stale",
        KeyLookup::Revoked => "REVOKED",
    }
}

#[cfg(test)]
mod tests {
    use super::{path_segment, styled_banner};
    use scitt_receipt::CborValue;

    #[test]
    fn maa_success_renders_only_the_scoped_host_data_claim_in_every_format() {
        use crate::cli::{self, Command};
        use crate::outcome::{Assessment, Category, Diagnostic, Trust, Verdict};

        let command: Vec<_> = [
            "verify",
            "--statement",
            "statement.cose",
            "--policy",
            "policy.json",
            "--scitt-keys",
            "keys.cbor",
            "--adapter",
            "azure-attestation",
            "--binding-mode",
            "saved-evidence",
            "--evidence",
            "evidence",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let Command::Verify(args) = cli::parse(&command).unwrap() else {
            panic!("verify command expected")
        };
        let mut assessment = Assessment::incomplete(
            Verdict::ResourceTransparent,
            Trust::acquired_key_set(),
            Diagnostic::warning(
                "ResourceAppraisalScoped",
                Category::Binding,
                crate::adapters::MAA_SCOPE,
                "Interpret only within this scope.",
            ),
            Vec::new(),
        );
        assessment.primary = None;
        let mut compact = Vec::new();
        super::summary(&mut compact, &assessment, false).unwrap();
        let mut verbose = Vec::new();
        super::verify(&mut verbose, &assessment, true, false).unwrap();
        let record = crate::record::build(&args, &assessment, 0);
        assert_eq!(record["appraisal"]["verdict"], "resource-transparent");
        for rendered in [
            String::from_utf8(compact).unwrap(),
            String::from_utf8(verbose).unwrap(),
            serde_json::to_string(&record).unwrap(),
        ] {
            // Wrapping may move a word to the next line; the words, in order,
            // are what must survive.
            let flat = rendered.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(flat.contains(crate::adapters::MAA_SCOPE), "{rendered}");
            assert!(!rendered.contains("MAA enforces policy"), "{rendered}");
            assert!(!rendered.contains("service enforces policy"), "{rendered}");
        }
    }

    /// The completed report escapes what the transcript escapes.
    ///
    /// Node ids, policy ids and the adapter details quoting them come from the
    /// ledger and the policy file. An unescaped newline in the verbose report
    /// is enough to print a line that reads like a verdict; an unescaped
    /// control sequence can scroll the real one away. The compact path already
    /// escaped these, which made the verbose path — the one an auditor reads —
    /// the weaker of the two.
    #[test]
    fn untrusted_values_are_escaped_in_the_verbose_report_too() {
        use crate::outcome::{
            AdapterCheck, Assessment, Category, CheckState, Diagnostic, Trust, Verdict,
        };

        let hostile = "ok\nPASS statement-transparent\r\u{1b}[2J";
        let mut assessment = Assessment::incomplete(
            Verdict::ResourceFailed,
            Trust::acquired_key_set(),
            Diagnostic::error("Hostile", Category::Binding, hostile, hostile),
            Vec::new(),
        );
        assessment.checks.adapter.push(AdapterCheck {
            name: "node".into(),
            label: hostile.into(),
            state: CheckState::Fail,
            detail: hostile.into(),
        });
        assessment.binding.detail = hostile.into();

        let mut verbose = Vec::new();
        super::verify(&mut verbose, &assessment, true, false).unwrap();
        let mut summary = Vec::new();
        super::summary(&mut summary, &assessment, false).unwrap();

        for text in [verbose, summary].map(|b| String::from_utf8(b).unwrap()) {
            assert!(text.contains("\\n"), "{text}");
            assert!(text.contains("\\r"), "{text}");
            assert!(text.contains("\\u{1b}"), "{text}");
            assert!(!text.contains('\r'), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
            // The forged verdict must not reach the start of a line, where a
            // reader — or a pipeline matching on the transcript — would take
            // it for this run's own.
            assert!(
                !text.lines().any(|l| l.starts_with("PASS")),
                "a hostile value produced a line that reads as a verdict:\n{text}"
            );
        }
    }

    /// The summary is bounded per value: one oversized value cannot push the
    /// verdict off screen, and the cut is visible.
    #[test]
    fn summary_values_are_bounded_and_wrapped_lines_stay_indented() {
        use crate::outcome::{Assessment, Category, Diagnostic, Trust, Verdict};

        let huge = format!("start {}", "word ".repeat(2000));
        let assessment = Assessment::incomplete(
            Verdict::ResourceFailed,
            Trust::acquired_key_set(),
            Diagnostic::error("Huge", Category::Binding, huge.clone(), "Fix it."),
            Vec::new(),
        );
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &assessment, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.len() < super::SUMMARY_LIMIT * 2, "{text}");
        assert!(text.contains("..."), "{text}");
        assert!(text.starts_with("FAIL "), "{text}");
        assert!(
            text.lines().skip(1).all(|l| l.starts_with("  ")),
            "only the headline starts at column 0:\n{text}"
        );
    }

    #[test]
    fn resource_pass_summary_has_one_scope_and_keeps_distinct_warnings_and_limits() {
        use crate::outcome::{
            AdapterCheck, Assessment, Category, CheckState, Diagnostic, Trust, Verdict,
        };
        let warning = Diagnostic::warning(
            "DistinctWarning",
            Category::Trust,
            "do not hide this\nwarning",
            "Read the evidence.",
        );
        let mut assessment = Assessment::incomplete(
            Verdict::ResourceTransparent,
            Trust::acquired_key_set(),
            warning,
            Vec::new(),
        );
        assessment.primary = None;
        assessment.checks.adapter_required = vec!["ledger-identity-binding".into()];
        assessment.checks.adapter.push(AdapterCheck {
            name: "ledger-identity-binding".into(),
            label: "Test binding".into(),
            state: CheckState::Pass,
            detail: "bound".into(),
        });
        for name in ["freshness", "connection-binding", "future-excluded-check"] {
            assessment.checks.adapter.push(AdapterCheck {
                name: name.into(),
                label: name.into(),
                state: CheckState::CannotEvaluate,
                detail: format!("full detail for {name}"),
            });
        }
        assessment.diagnostics.push(Diagnostic::warning(
            "ResourceAppraisalScoped",
            Category::Binding,
            "offline evidence appraisal of 1 node(s) [long-node-id]; not an observation \
             of the live ledger",
            "Interpret within this scope.",
        ));
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &assessment, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("PASS "), "{text}");
        assert_eq!(text.matches("Proves").count(), 1, "{text}");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains("not an observation of the live ledger"),
            "{text}"
        );
        assert!(
            text.contains("Note        do not hide this\\nwarning"),
            "{text}"
        );
        // Checks outside the claim that did not pass are named, never dropped.
        for name in ["freshness", "connection-binding", "future-excluded-check"] {
            assert!(text.contains(name), "{name} hidden:\n{text}");
        }
        assert!(!text.contains("x freshness"), "{text}");
        assert!(text.contains("Not proven"), "{text}");
        assert!(!text.contains("Next"), "a pass has no next step:\n{text}");

        // Once the claim's own check does not pass, every unfinished check is
        // part of the reason and is printed as a failure item.
        assessment.verdict = Verdict::CannotEvaluate;
        assessment.checks.adapter[0].state = CheckState::CannotEvaluate;
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &assessment, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("CANNOT EVALUATE "), "{text}");
        assert!(!text.contains("PASS"), "{text}");
        assert!(!text.contains("Proves"), "{text}");
        assert!(text.contains("x freshness: CANNOT EVALUATE"), "{text}");

        let mut bytes = Vec::new();
        super::verify(&mut bytes, &assessment, true, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("  Limitations\n"), "{text}");
        assert!(
            text.contains("Receipt-key freshness is not established"),
            "{text}"
        );
    }

    fn ledger_assessment(verdict: crate::outcome::Verdict) -> crate::outcome::Assessment {
        use crate::outcome::{
            AdapterCheck, AdapterFinding, AdapterSummary, Assessment, Category, CheckState,
            Diagnostic, Trust,
        };
        let mut a = Assessment::incomplete(
            verdict,
            Trust::acquired_key_set(),
            Diagnostic::warning("Placeholder", Category::Trust, "cleared", "None."),
            Vec::new(),
        );
        a.primary = None;
        a.diagnostics.clear();
        let columns = [
            ("ledger-identity-binding", "Service key"),
            ("snp-uvm-validation", "SNP / UVM"),
            ("cce-policy-host-data", "Policy match"),
            ("node-coverage", "Coverage"),
        ];
        for (name, _) in columns {
            a.checks.adapter_required.push(name.into());
            a.checks.adapter.push(AdapterCheck {
                name: name.into(),
                label: name.into(),
                state: CheckState::Pass,
                detail: format!("{name} detail"),
            });
            for node in ["node-a", "node-b", "node-c"] {
                a.adapter_findings.push(AdapterFinding {
                    check: name.into(),
                    subject: node.into(),
                    state: CheckState::Pass,
                    detail: "ok".into(),
                    expected: Some("aaaa".into()),
                    observed: Some("aaaa".into()),
                });
            }
        }
        a.adapter_summary = Some(AdapterSummary {
            proves: "every node in the saved recording of example.ledger runs the policy; \
                     not an observation of the live ledger"
                .into(),
            evidence: Some(
                "saved bundle recorded from example.ledger at 2027-01-15T08:00:00Z \
                 (collector-asserted), 3 node(s)"
                    .into(),
            ),
            subject: "Node",
            columns: columns.to_vec(),
            remedies: vec![("cce-policy-host-data", "redeploy the nodes with the policy")],
        });
        a
    }

    /// The saved-evidence ledger pass, which needs a ledger bundle no fixture
    /// provides: one row per node, the evidence's provenance, and what the
    /// pass proves, with no per-check prose repeated beside the table.
    #[test]
    fn a_ledger_pass_renders_one_row_per_node() {
        let a = ledger_assessment(crate::outcome::Verdict::ResourceTransparent);
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &a, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "PASS  Statement meets policy and the resource evidence passed its scoped checks  \
             (resource-transparent, exit 0)\n\
             \x20 Evidence    saved bundle recorded from example.ledger at 2027-01-15T08:00:00Z\n\
             \x20             (collector-asserted), 3 node(s)\n\
             \x20 Node    Service key  SNP / UVM    Policy match  Coverage\n\
             \x20 node-a  PASS         PASS         PASS          PASS\n\
             \x20 node-b  PASS         PASS         PASS          PASS\n\
             \x20 node-c  PASS         PASS         PASS          PASS\n\
             \x20 Proves      every node in the saved recording of example.ledger runs the\n\
             \x20             policy; not an observation of the live ledger\n"
        );
    }

    /// A failing node is a FAIL cell, the failing check is an item carrying
    /// its remedy, and the compared values are printed once when shared.
    #[test]
    fn a_failing_node_is_a_fail_cell_with_its_values_and_remedy() {
        use crate::outcome::CheckState;
        let mut a = ledger_assessment(crate::outcome::Verdict::ResourceFailed);
        a.checks.adapter[2].state = CheckState::Fail;
        a.checks.adapter[2].detail = "node-b runs another policy".into();
        let finding = a
            .adapter_findings
            .iter_mut()
            .find(|f| f.check == "cce-policy-host-data" && f.subject == "node-b")
            .unwrap();
        finding.state = CheckState::Fail;
        finding.observed = Some("bbbb".into());
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &a, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("FAIL "), "{text}");
        assert!(
            !text.contains("Proves"),
            "a failure proves nothing:\n{text}"
        );
        assert!(
            text.contains("  node-b  PASS         PASS         FAIL          PASS\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "  x cce-policy-host-data: FAIL: node-b runs another policy -> redeploy the nodes\n    \
                 with the policy\n    expected  aaaa\n    observed  bbbb\n"
            ),
            "{text}"
        );
    }

    /// Subjects come from the evidence. In the table they are escaped before
    /// widths are measured, so a hostile subject can neither start a line nor
    /// shift the columns, and two that shorten alike are printed in full.
    #[test]
    fn table_subjects_are_escaped_bounded_and_aligned() {
        let mut a = ledger_assessment(crate::outcome::Verdict::ResourceTransparent);
        let long = "n".repeat(500);
        let hostile = "x\nPASS forged\u{1b}[2J";
        for f in &mut a.adapter_findings {
            f.subject = match f.subject.as_str() {
                "node-a" => hostile.to_string(),
                "node-b" => format!("{long}1"),
                _ => format!("{long}2"),
            };
        }
        let mut bytes = Vec::new();
        super::summary(&mut bytes, &a, false).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("x\\nPASS forged\\u{1b}[2J"), "{text}");
        assert!(
            !text.lines().any(|l| l.starts_with("PASS forged")),
            "{text}"
        );
        // Long subjects are shortened at both ends, so two that differ only
        // at the end still read as two.
        assert!(text.contains("  nnnnnnnnnnn...nnnnnnnnn1  PASS"), "{text}");
        assert!(text.contains("  nnnnnnnnnnn...nnnnnnnnn2  PASS"), "{text}");
        assert!(text.lines().skip(1).all(|l| l.len() <= 80), "{text}");
        let rows: Vec<_> = text
            .lines()
            .filter(|l| l.starts_with("  ") && l.ends_with("PASS"))
            .collect();
        assert_eq!(rows.len(), 3, "{text}");
        let column = |l: &str| l.find("  PASS").unwrap();
        assert!(rows.iter().all(|r| column(r) == column(rows[0])), "{text}");
    }

    /// The bracketed label is meant to be pasted into a policy `path`, so an
    /// integer label must print bare rather than quoted.
    #[test]
    fn an_integer_label_is_a_bare_number() {
        assert_eq!(path_segment(&CborValue::Int(258)).unwrap(), "258");
        assert_eq!(path_segment(&CborValue::Int(-1)).unwrap(), "-1");
    }

    /// A text label must print quoted, because a policy `path` distinguishes
    /// the two: `[15]` and `["15"]` address different headers.
    #[test]
    fn a_text_label_is_quoted() {
        let key = CborValue::TextString("external-signatures".into());
        assert_eq!(path_segment(&key).unwrap(), "\"external-signatures\"");
    }

    /// Quoting goes through a JSON serialiser, so a label needing an escape
    /// still yields something a policy author can paste. `Debug` would emit
    /// `\u{e9}` here, which is Rust syntax and not JSON.
    #[test]
    fn a_label_needing_an_escape_is_still_valid_json() {
        let key = CborValue::TextString("a\"b\\c".into());
        let rendered = path_segment(&key).unwrap();
        assert_eq!(rendered, r#""a\"b\\c""#);
        let parsed: String = serde_json::from_str(&rendered).expect("must parse as JSON");
        assert_eq!(parsed, "a\"b\\c");
    }

    /// CBOR permits any type as a map key, but a policy `path` can only name
    /// integers and text. Offering a path for anything else would be a lie.
    #[test]
    fn a_key_no_policy_can_name_has_no_path() {
        assert!(path_segment(&CborValue::bytes(vec![1, 2, 3])).is_none());
        assert!(path_segment(&CborValue::Array(vec![])).is_none());
    }

    #[test]
    fn verdict_color_is_limited_to_the_verdict_word() {
        assert_eq!(styled_banner("PASS", true, false), "PASS");
        assert_eq!(
            styled_banner("FAIL", false, true),
            "\u{1b}[1;31mFAIL\u{1b}[0m"
        );
    }
}

#[cfg(test)]
mod service_configuration_tests {
    use crate::outcome::{Acquisition, Assessment, Category, Diagnostic, Trust, Verdict};
    use scitt_network::configuration::{Configuration, Observation, Outcome};

    fn with(observations: Vec<Observation>) -> Assessment {
        let mut a = Assessment::incomplete(
            Verdict::StatementTransparent,
            Trust::acquired_key_set(),
            Diagnostic::warning("Placeholder", Category::Trust, "cleared", "None."),
            Vec::new(),
        );
        a.primary = None;
        a.diagnostics.clear();
        a.acquisition = Some(Acquisition {
            selected: observations.iter().map(|o| o.issuer.clone()).collect(),
            acquired: Vec::new(),
            failed: Vec::new(),
            not_attempted: None,
            configurations: observations,
            external_roots: Vec::new(),
        });
        a
    }

    fn retrieved(issuer: &str, body: &str) -> Observation {
        Observation {
            issuer: issuer.into(),
            url: Some(format!("https://{issuer}/configuration")),
            service_cert_sha256: Some("cc".into()),
            observed_at: 0,
            outcome: Outcome::Retrieved(Configuration {
                bytes: body.as_bytes().to_vec(),
                sha256: scitt_receipt::sha256_hex(body.as_bytes()),
                document: serde_json::from_str(body).unwrap(),
            }),
        }
    }

    fn render(a: &Assessment, verbose: bool) -> String {
        let mut bytes = Vec::new();
        if verbose {
            super::verify(&mut bytes, a, true, false).unwrap();
        } else {
            super::summary(&mut bytes, a, false).unwrap();
        }
        String::from_utf8(bytes).unwrap()
    }

    /// The policy script is the point of the section, so it is printed in
    /// full, as indented code, under a heading that says it decided nothing.
    #[test]
    fn a_retrieved_policy_script_is_shown_in_full_and_marked_informational() {
        let body = r#"{"authentication":{"allowUnauthenticated":true},"policy":{"policyScript":"export function apply(phdr) {\n  return true;\n}"}}"#;
        let a = with(vec![retrieved("ledger.example", body)]);

        {
            let text = render(&a, true);
            assert!(
                text.contains("Service configuration (informational; does not affect the verdict)"),
                "{text}"
            );
            assert!(text.contains("allowUnauthenticated: true"), "{text}");
            assert!(text.contains("policyScript: |"), "{text}");
            assert!(
                text.contains("      export function apply(phdr) {\n"),
                "{text}"
            );
            assert!(text.contains("        return true;\n"), "{text}");
            assert!(
                text.contains(&format!(
                    "sha256:{} ({} bytes)",
                    scitt_receipt::sha256_hex(body.as_bytes()),
                    body.len()
                )),
                "{text}"
            );
            assert!(text.contains("not runtime attestation"), "{text}");
        }
    }

    /// Every key and value came from the service. A script line must not be
    /// able to reach the start of a line, clear the terminal, or reorder
    /// itself on screen.
    #[test]
    fn hostile_configuration_text_is_escaped() {
        let body = r#"{"x\u001b[2J":"a\u007fb\u0085c\u202ed","policy":{"policyScript":"ok\nFORGED-VERDICT\r\u001b[2J"}}"#;
        let a = with(vec![retrieved("ledger.example", body)]);

        {
            let text = render(&a, true);
            for raw in ['\u{1b}', '\r', '\u{7f}', '\u{85}', '\u{202e}'] {
                assert!(!text.contains(raw), "{raw:?} reached the terminal:\n{text}");
            }
            assert!(text.contains("\\u{1b}[2J"), "{text}");
            assert!(text.contains("\\u{202e}"), "{text}");
            assert!(
                !text.lines().any(|l| l.starts_with("FORGED-VERDICT")),
                "a script line reached the start of a line:\n{text}"
            );
            assert!(text.contains("      FORGED-VERDICT\\r"), "{text}");
        }
    }

    #[test]
    fn a_service_that_was_not_asked_or_did_not_answer_says_so() {
        let mut failed = retrieved("b.example", "{}");
        failed.outcome = Outcome::Failed(scitt_network::AcquireError::new(
            scitt_network::Diagnostic::EndpointNotServed,
            "https://b.example/configuration returned HTTP 404",
        ));
        let skipped = Observation::not_attempted("a.example", "key set not acquired", 0);
        let text = render(&with(vec![skipped, failed]), true);

        assert!(
            text.contains("not asked           key set not acquired"),
            "{text}"
        );
        assert!(
            text.contains("not read            [endpointNotServed]"),
            "{text}"
        );
    }

    /// Offline runs have no section: nothing was asked.
    #[test]
    fn an_offline_run_prints_no_configuration_section() {
        let mut a = with(Vec::new());
        a.acquisition = None;
        assert!(!render(&a, true).contains("Service configuration"));
        let compact = render(&a, false);
        assert!(!compact.contains("ervice configuration"), "{compact}");
    }

    /// Compact output points to the section and prints none of it: no policy
    /// text, no limitations.
    #[test]
    fn compact_output_leaves_the_configuration_and_limitations_to_verbose() {
        let body = r#"{"policy":{"policyScript":"export function apply() { return true; }"}}"#;
        let text = render(&with(vec![retrieved("ledger.example", body)]), false);

        assert!(
            text.contains("Service configuration is shown with --verbose."),
            "{text}"
        );
        assert!(!text.contains("Service configuration ("), "{text}");
        assert!(!text.contains("policyScript"), "{text}");
        assert!(!text.contains("not runtime attestation"), "{text}");
        assert!(!text.contains("Receipt-key freshness"), "{text}");
    }
}
