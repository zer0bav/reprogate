//! T0 slop rules: cheap textual tells, each with a log-odds weight.
//!
//! Weights are starting points and MUST be tuned on bench/ (record every
//! change with a bench run). Negative = evidence of slop, positive = evidence
//! of a real, reproduced issue. A rule fires at most once per report.

use std::sync::LazyLock;

use regex::Regex;

use crate::{MAX_INPUT, cap};

#[derive(Debug, Clone, PartialEq)]
pub struct RuleHit {
    pub rule: &'static str,
    pub description: &'static str,
    pub weight: f64,
    pub span_start: u32,
    pub span_end: u32,
}

struct Rule {
    name: &'static str,
    description: &'static str,
    weight: f64,
    re: Regex,
}

fn rule(name: &'static str, description: &'static str, weight: f64, pattern: &str) -> Rule {
    Rule {
        name,
        description,
        weight,
        re: Regex::new(pattern).expect(name),
    }
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        rule(
            "llm_boilerplate",
            "assistant-style boilerplate phrasing",
            -0.5,
            r"(?i)\b(?:as an ai\b|i hope this (?:report )?helps|certainly[!,]|it is (?:important|worth) (?:to note|noting)|in conclusion,|let me know if you (?:need|have)|i apologi[sz]e for)",
        ),
        rule(
            "hedged_impact",
            "impact stated only as possibility (could potentially / may lead to)",
            -0.4,
            r"(?i)\b(?:could potentially|might potentially|may potentially|could theoretically|may (?:lead|result) (?:to|in)|if (?:successfully )?exploited,? (?:this|an attacker) (?:could|may))\b",
        ),
        rule(
            "hypothetical_poc",
            "PoC described as hypothetical, simulated or conceptual",
            -0.9,
            r"(?i)\b(?:hypothetical(?:ly)?|conceptual (?:poc|proof|exploit)|simulated (?:poc|exploit|crash|output)|theoretical (?:poc|exploit|attack)|(?:poc|exploit) (?:would|should) (?:trigger|crash|work)|not (?:been )?(?:tested|verified|run))\b",
        ),
        rule(
            "lint_style_finding",
            "finding is about a 'dangerous function' pattern, not a demonstrated bug",
            -0.6,
            r"(?i)\b(?:use of (?:deprecated|unsafe|dangerous|banned) (?:function|api)|(?:deprecated|unsafe|dangerous|banned) (?:function|api) (?:strcpy|sprintf|strcat|gets)|static analysis (?:tool )?(?:flagged|reported|detected))",
        ),
        rule(
            "severity_inflation",
            "maximal severity claim (CVSS 9+/critical RCE) in the text",
            -0.3,
            r"(?i)(?:cvss(?:\s*v?3(?:\.1)?)?\s*(?:score)?\s*[:=]?\s*(?:9\.\d|10(?:\.0)?)\b|\[critical\]|leading to (?:full )?remote code execution)",
        ),
        rule(
            "markdown_report_template",
            "generic report template headings (Summary/Impact/Mitigation/References)",
            -0.2,
            r"(?im)^#{1,4}\s*(?:recommended )?(?:mitigation|remediation|recommendations?)\s*:?\s*$",
        ),
        rule(
            "has_sanitizer_trace",
            "sanitizer or crash output present (verified against source in T1)",
            0.6,
            r"(?:==\d+==ERROR: (?:Address|Memory|Thread|Leak)Sanitizer|runtime error: |SUMMARY: (?:Address|UndefinedBehavior)Sanitizer)",
        ),
        rule(
            "has_repro_command",
            "concrete reproduction command (curl invocation, build or run line)",
            0.4,
            r"(?m)^\s*(?:\$\s*)?(?:\./)?(?:curl|src/curl|\./configure|cmake|make|gcc|clang|python3?|nc)\s+\S",
        ),
        rule(
            "references_commit",
            "names a specific commit hash",
            0.3,
            r"\b[0-9a-f]{12,40}\b",
        ),
    ]
});

/// Apply all rules. "no_repro_steps" fires when there is neither a code block
/// nor any reproduction wording.
pub fn slop_rules(title: &str, body: &str) -> Vec<RuleHit> {
    let (body, _) = cap(body, MAX_INPUT);
    let mut hits = Vec::new();
    for r in RULES.iter() {
        // Title matches count (e.g. "[Critical]") but carry an empty span.
        if let Some(m) = r.re.find(body) {
            hits.push(RuleHit {
                rule: r.name,
                description: r.description,
                weight: r.weight,
                span_start: m.start() as u32,
                span_end: m.end() as u32,
            });
        } else if r.re.is_match(title) {
            hits.push(RuleHit {
                rule: r.name,
                description: r.description,
                weight: r.weight,
                span_start: 0,
                span_end: 0,
            });
        }
    }
    let lower = body.to_ascii_lowercase();
    // "PoC" alone does not count: slop often mentions a PoC it never gives.
    if !body.contains("```") && !lower.contains("reproduc") && !lower.contains("steps to") {
        hits.push(RuleHit {
            rule: "no_repro_steps",
            description: "no code block and no reproduction steps",
            weight: -0.7,
            span_start: 0,
            span_end: 0,
        });
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(h: &[RuleHit]) -> Vec<&'static str> {
        h.iter().map(|h| h.rule).collect()
    }

    #[test]
    fn slop_like_text() {
        let body = "## Summary\nThis could potentially allow an attacker to execute code. \
                    The PoC is hypothetical. CVSS: 9.8\n## Mitigation\nI hope this helps!";
        let n = names(&slop_rules("[Critical] Buffer overflow", body));
        for r in [
            "hedged_impact",
            "hypothetical_poc",
            "severity_inflation",
            "markdown_report_template",
            "llm_boilerplate",
            "no_repro_steps",
        ] {
            assert!(n.contains(&r), "missing {r}: {n:?}");
        }
        assert!(!n.contains(&"has_sanitizer_trace"));
    }

    #[test]
    fn real_like_text() {
        let body = "Steps to reproduce:\n```\n$ ./configure --enable-debug && make\n$ src/curl http://localhost:8080/x\n\
                    ==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200000eff1\n```\n\
                    Introduced in 1a2b3c4d5e6f7a8b.";
        let n = names(&slop_rules("heap overflow in ws decode", body));
        for r in [
            "has_sanitizer_trace",
            "has_repro_command",
            "references_commit",
        ] {
            assert!(n.contains(&r), "missing {r}: {n:?}");
        }
        assert!(!n.contains(&"no_repro_steps"));
    }

    #[test]
    fn each_rule_fires_once() {
        let body = "could potentially ".repeat(1000);
        let hits = slop_rules("", &body);
        assert_eq!(hits.iter().filter(|h| h.rule == "hedged_impact").count(), 1);
    }
}
