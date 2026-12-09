//! `option forwardfor` (spec 4.9). HAProxy appends `X-Forwarded-For: <src>` once a
//! request's frontend and backend `http-request` rules have run, keeping any the client
//! sent ahead of it; anvil replaces the client's with the client address before any
//! rule. Plain, the option emits nothing.

use super::cond::Taint;
use super::section::{Line, Setting, setting};
use super::{Mapper, Proxy, rules};
use std::collections::BTreeMap;

/// What a translated plain `option forwardfor` notes.
const NOTE: &str = "HAProxy appends the client address after the client's own \
     X-Forwarded-For; anvil sends only the client address (stricter for an upstream reading \
     the first value, identical for one reading the last)";

const NEGATED: &str = "HAProxy does not load a configuration with this line: negation and \
     default are not supported for option forwardfor";

const ARGUMENTS: &str = "HAProxy accepts only except, header and if-none after option \
     forwardfor";

const EXCEPT: &str = "with except HAProxy adds no X-Forwarded-For for a client address in the \
     network and passes the client's own through; anvil always sends the client address, and \
     never the client's own";

const IF_NONE: &str = "with if-none HAProxy passes the client's X-Forwarded-For through \
     unchanged whenever the request has one; anvil never forwards a client-supplied \
     X-Forwarded-For; the upstream will see only the real client address";

const REAL_IP: &str = "HAProxy appends X-Real-IP with the client address after any X-Real-IP \
     the client sent, and adds no X-Forwarded-For, so the client's passes through; anvil sets \
     X-Real-IP to the client address in place of the client's, and always sends its own \
     X-Forwarded-For";

const HEADER: &str = "HAProxy appends this header with the client address after any the \
     client sent, and adds no X-Forwarded-For, so the client's passes through; anvil has no \
     action that appends a header, and always sends its own X-Forwarded-For";

const SET_SRC: &str = "the configuration has a set-src, expect-proxy, expect-netscaler-cip, \
     accept-proxy or accept-netscaler-cip that is not translated: the address HAProxy appends \
     may be other than anvil's client address";

/// Why a plain option is not translated where a rule touches the header on its way.
fn after_rule(at: usize) -> String {
    format!(
        "a rule on line {at} sets or removes X-Forwarded-For on a way through this section: \
         HAProxy sends what the rule leaves and then appends the client address, anvil sends \
         only what the rule leaves (it has no action that appends a header)"
    )
}

/// A plain `option forwardfor` of one side of a proxy, waiting for every rule to be known.
pub(crate) struct Pending<'a> {
    pub line: Line<'a>,
    pub side: Side,
    /// A rule setting or removing X-Forwarded-For before the append, on some way.
    pub rule: Option<usize>,
    /// A translated set-src before the append, on some way.
    pub real_ip: Option<usize>,
}

pub(crate) enum Side {
    /// A frontend's (or a listen section's own): what the backends it reaches add is
    /// settled later. The proxy's index.
    Front(usize),
    Back,
}

/// The first `http-request` line that sets or removes X-Forwarded-For.
pub(crate) fn xff_rule(lines: &[Line], section: &str) -> Option<usize> {
    lines
        .iter()
        .filter(|l| l.name() == "http-request")
        .find(|l| {
            let mut taint = Taint::default();
            taint.changes(l.name(), l.args(), section);
            taint.headers.contains("x-forwarded-for")
        })
        .map(|l| l.d.line)
}

impl<'a> Mapper<'a> {
    /// The plain `option forwardfor` of `lines`; any other form is reported.
    pub(crate) fn forwardfor(&mut self, lines: &[Line<'a>]) -> Option<Line<'a>> {
        for l in lines.iter().filter(|l| {
            matches!(l.name(), "no" | "default") && l.arg(0) == "option" && l.arg(1) == "forwardfor"
        }) {
            self.report.reject(l, NEGATED);
        }
        let option = |l: &Line| l.name() == "option" && l.arg(0) == "forwardfor";
        let Setting::One(l) = setting(lines, "forwardfor", option, &mut self.report) else {
            return None;
        };
        let (mut except, mut if_none, mut header) = (false, false, None);
        let mut words = l.args()[1..].iter();
        while let Some(word) = words.next() {
            let known = match word.as_str() {
                "except" => {
                    except = true;
                    words.next().is_some()
                }
                "header" => {
                    header = words.next();
                    header.is_some()
                }
                "if-none" => {
                    if_none = true;
                    true
                }
                _ => false,
            };
            if !known {
                self.report.reject(&l, ARGUMENTS);
                return None;
            }
        }
        let mut plain = true;
        if let Some(name) = header.filter(|h| !h.eq_ignore_ascii_case("x-forwarded-for")) {
            let why = if name.eq_ignore_ascii_case("x-real-ip") {
                REAL_IP
            } else {
                HEADER
            };
            self.report.reject(&l, why);
            plain = false;
        }
        if if_none {
            self.report.refuse_security(&l, IF_NONE);
            plain = false;
        }
        if except {
            self.report.reject(&l, EXCEPT);
            plain = false;
        }
        plain.then_some(l)
    }

    /// Each plain option: noted where nothing on its ways touches X-Forwarded-For,
    /// refused where a rule does. The line the note on uncovered backends goes on.
    pub(crate) fn forwardfor_read(&mut self, proxies: &[Proxy<'a>]) -> Option<usize> {
        // What each translated backend's own rules do.
        let own: BTreeMap<&str, (Option<usize>, Option<usize>)> = proxies
            .iter()
            .filter(|p| self.sites.contains_key(p.name))
            .map(|p| {
                let real_ip = p
                    .lines
                    .iter()
                    .map(|l| l.d.line)
                    .find(|n| self.real_ip_lines.contains(n));
                (p.name, (xff_rule(&p.lines, p.name), real_ip))
            })
            .collect();
        let changed = self.src_changed();
        let mut first = None;
        for pending in std::mem::take(&mut self.forwardfor_pending) {
            let (mut rule, mut real_ip) = (pending.rule, pending.real_ip);
            if let Side::Front(index) = pending.side {
                for target in super::frontend::targets(&proxies[index], proxies) {
                    if let Some((r, ip)) = own.get(target) {
                        rule = rule.or(*r);
                        real_ip = real_ip.or(*ip);
                    }
                }
            }
            let line = pending.line;
            first = Some(first.map_or(line.d.line, |f: usize| f.min(line.d.line)));
            if let Some(at) = rule {
                self.report.reject(&line, after_rule(at));
                continue;
            }
            self.report.done(&line);
            self.report.note(line.d.line, NOTE);
            if changed {
                self.report.approximate(&line, true, SET_SRC);
            } else if let Some(at) = real_ip {
                self.report.note(line.d.line, rules::after_real_ip(at));
            }
        }
        first
    }
}
