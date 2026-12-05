//! Which lines can be trusted, which `defaults` a section takes, and how a setting that
//! appears in both resolves.

use super::report::Report;
use crate::Directive;
use crate::{HaproxyConfig, Section, SectionKind};

const CONTINUED: &str = "at or after a continued line, which HAProxy may read differently; \
                         join the lines and rerun";
const CONDITIONAL: &str = "inside a conditional block, which is not evaluated";
pub(crate) const ENVIRONMENT: &str =
    "holds an environment variable reference, which is not expanded";
pub(crate) const NO_EQUIVALENT: &str = "anvil has no equivalent of this section";
const INCLUDED: &str = "follows an .include, so which section it belongs to is unknown";

impl Section {
    pub(crate) fn keyword(&self) -> &str {
        match &self.kind {
            SectionKind::Global => "global",
            SectionKind::Defaults => "defaults",
            SectionKind::Frontend => "frontend",
            SectionKind::Backend => "backend",
            SectionKind::Listen => "listen",
            SectionKind::Other(k) => k,
        }
    }

    pub(crate) fn label(&self) -> String {
        match &self.name {
            Some(name) => format!("{} {name}", self.keyword()),
            None => self.keyword().to_string(),
        }
    }

    pub(crate) fn is_userlist(&self) -> bool {
        self.keyword() == "userlist"
    }

    /// The header as a directive, for the report.
    pub(crate) fn header(&self) -> Directive {
        let mut args: Vec<String> = self.name.iter().cloned().collect();
        args.extend(
            self.from
                .iter()
                .flat_map(|f| ["from".to_string(), f.clone()]),
        );
        args.extend(self.extra_args.iter().cloned());
        Directive {
            name: self.keyword().to_string(),
            args,
            line: self.line,
            inside_conditional: self.inside_conditional,
            env_expansion: self.env_expansion,
            continued: self.continued,
        }
    }
}

/// One directive as a section sees it. `bad` says why it may not be translated.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Line<'a> {
    pub d: &'a Directive,
    pub section: &'a Section,
    pub bad: Option<&'static str>,
    /// Inherited from a `defaults` section.
    pub inherited: bool,
}

impl<'a> Line<'a> {
    pub fn name(&self) -> &'a str {
        &self.d.name
    }

    pub fn args(&self) -> &'a [String] {
        &self.d.args
    }

    pub fn arg(&self, i: usize) -> &'a str {
        self.d.args.get(i).map_or("", String::as_str)
    }
}

/// The first line from which nothing is translated.
fn cutoff(cfg: &HaproxyConfig) -> Option<usize> {
    cfg.continuation_lines.iter().copied().min()
}

pub(crate) fn lines<'a>(cfg: &'a HaproxyConfig, section: &'a Section) -> Vec<Line<'a>> {
    let cut = cutoff(cfg);
    section
        .directives
        .iter()
        .map(|d| {
            let included = cfg
                .preprocessor
                .iter()
                .any(|p| p.name == ".include" && p.line > section.line && p.line < d.line);
            let bad = if cut.is_some_and(|c| d.line >= c) {
                Some(CONTINUED)
            } else if d.inside_conditional {
                Some(CONDITIONAL)
            } else if d.env_expansion {
                Some(ENVIRONMENT)
            } else if included {
                Some(INCLUDED)
            } else {
                None
            };
            Line {
                d,
                section,
                bad,
                inherited: false,
            }
        })
        .collect()
}

/// Why nothing of this section can be translated, from its header alone.
pub(crate) fn header_problem(cfg: &HaproxyConfig, s: &Section) -> Option<&'static str> {
    if cutoff(cfg).is_some_and(|c| s.line >= c) {
        Some(CONTINUED)
    } else if s.inside_conditional {
        Some(CONDITIONAL)
    } else if s.env_expansion {
        Some(ENVIRONMENT)
    } else if matches!(s.kind, SectionKind::Other(_)) {
        Some(NO_EQUIVALENT)
    } else if !s.extra_args.is_empty() {
        Some("the section header has words the converter does not understand")
    } else {
        None
    }
}

/// Report everything that is untranslatable before looking at what it says.
pub(crate) fn preflight(cfg: &HaproxyConfig, report: &mut Report) {
    for d in &cfg.preprocessor {
        let why = match d.name.as_str() {
            ".include" => "the included file is not read, so the output is incomplete",
            _ => "preprocessor lines are not evaluated",
        };
        report.add(
            "preprocessor".to_string(),
            false,
            &d.name,
            &d.args,
            d.line,
            why.to_string(),
            &[],
        );
    }
    for s in &cfg.sections {
        let header = s.header();
        let line = Line {
            d: &header,
            section: s,
            bad: None,
            inherited: false,
        };
        if let Some(why) = header_problem(cfg, s) {
            report.reject(&line, why);
        }
        for line in lines(cfg, s) {
            if let Some(why) = line.bad {
                report.reject(&line, why);
            }
        }
    }
    // A continued line that is no directive and has nothing after it.
    if let Some(cut) = cutoff(cfg) {
        let after = cfg
            .sections
            .iter()
            .any(|s| s.line >= cut || s.directives.iter().any(|d| d.line >= cut));
        if !after {
            report.add(
                "file".to_string(),
                false,
                "continuation",
                &[],
                cut,
                CONTINUED.to_string(),
                &[],
            );
        }
    }
}

/// A setting that takes one value.
pub(crate) enum Setting<'a> {
    Absent,
    One(Line<'a>),
    /// Set in a way that cannot be trusted; its lines are reported.
    Bad,
}

/// The one value among the lines `matches` selects: the section's own overrides the
/// inherited one. Twice at one level, negated, or untrusted is `Bad`.
pub(crate) fn setting<'a>(
    lines: &[Line<'a>],
    keyword: &str,
    matches: impl Fn(&Line) -> bool,
    report: &mut Report,
) -> Setting<'a> {
    let negated = lines
        .iter()
        .any(|l| matches!(l.name(), "no" | "default") && l.args().iter().any(|a| a == keyword));
    let all: Vec<Line> = lines.iter().filter(|l| matches(l)).copied().collect();
    if all.is_empty() {
        return if negated {
            Setting::Bad
        } else {
            Setting::Absent
        };
    }
    let own: Vec<Line> = all.iter().filter(|l| !l.inherited).copied().collect();
    let level = if own.is_empty() { &all } else { &own };
    if negated || level.len() > 1 || level.iter().any(|l| l.bad.is_some()) {
        for l in level {
            report.reject(
                l,
                "set more than once, negated or not trusted, so no value is taken",
            );
        }
        return Setting::Bad;
    }
    // An overridden inherited line is faithfully without effect.
    if !own.is_empty() {
        for l in all.iter().filter(|l| l.inherited && l.bad.is_none()) {
            report.done(l);
        }
    }
    Setting::One(level[0])
}
