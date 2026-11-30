use anvil_haproxy::{
    ConditionalBlock, Directive, FileKind, HaproxyConfig, MAX_CONDITIONAL_DEPTH, MAX_INPUT_BYTES,
    ParseErrorKind, ReferencedFile, Section, SectionKind, parse,
};
use std::path::PathBuf;

fn ok(text: &str) -> HaproxyConfig {
    parse(text).unwrap()
}

fn error(text: &str) -> (usize, ParseErrorKind) {
    let e = parse(text).unwrap_err();
    (e.line, e.kind)
}

fn names(section: &Section) -> Vec<&str> {
    section.directives.iter().map(|d| d.name.as_str()).collect()
}

fn find<'a>(config: &'a HaproxyConfig, name: &str) -> &'a Directive {
    config
        .sections
        .iter()
        .flat_map(|s| &s.directives)
        .find(|d| d.name == name)
        .unwrap()
}

fn file(kind: FileKind, path: &str, line: usize) -> ReferencedFile {
    ReferencedFile {
        kind,
        path: PathBuf::from(path),
        referenced_from_line: line,
        optional: false,
    }
}

#[test]
fn parse_global_defaults_frontend_backend_listen_sections() {
    let config = ok("\
global
    maxconn 100
defaults
    mode http
frontend web
    bind :80
backend app
    server a 127.0.0.1:8001
listen stats
    bind 127.0.0.1:9000
");
    let got: Vec<_> = config
        .sections
        .iter()
        .map(|s| (s.kind.clone(), s.name.as_deref(), s.line, names(s)))
        .collect();
    assert_eq!(
        got,
        [
            (SectionKind::Global, None, 1, vec!["maxconn"]),
            (SectionKind::Defaults, None, 3, vec!["mode"]),
            (SectionKind::Frontend, Some("web"), 5, vec!["bind"]),
            (SectionKind::Backend, Some("app"), 7, vec!["server"]),
            (SectionKind::Listen, Some("stats"), 9, vec!["bind"]),
        ]
    );
    assert!(config.referenced_files.is_empty());
    assert!(config.conditional_blocks.is_empty());
    assert!(config.preprocessor.is_empty());
}

#[test]
fn parse_keeps_name_from_and_extra_header_words() {
    let config = ok("\
defaults base
defaults web from base
defaults from base
frontend x from web
listen l 127.0.0.1:9 extra
global ignored
");
    let got: Vec<_> = config
        .sections
        .iter()
        .map(|s| (s.name.as_deref(), s.from.as_deref(), s.extra_args.clone()))
        .collect();
    let none = Vec::<String>::new;
    assert_eq!(
        got,
        [
            (Some("base"), None, none()),
            (Some("web"), Some("base"), none()),
            (None, Some("base"), none()),
            (Some("x"), Some("web"), none()),
            (
                Some("l"),
                None,
                vec!["127.0.0.1:9".to_string(), "extra".to_string()]
            ),
            (None, None, vec!["ignored".to_string()]),
        ]
    );
}

#[test]
fn parse_rejects_incomplete_section_headers() {
    use ParseErrorKind::*;
    for keyword in ["frontend", "backend", "listen"] {
        assert_eq!(error(keyword), (1, MissingSectionName));
    }
    assert_eq!(error("defaults a from"), (1, MissingFromName));
    assert_eq!(error("global\nfrontend x from"), (2, MissingFromName));
}

// Regression: not recognising a section keyword appends its lines to the frontend or
// backend above it, so the mapping pass would apply them to the wrong proxy.
#[test]
fn parse_other_sections_never_attribute_to_the_previous_section() {
    for keyword in [
        "userlist",
        "resolvers",
        "peers",
        "mailers",
        "cache",
        "http-errors",
        "program",
        "ring",
        "log-forward",
        "fcgi-app",
        "crt-store",
        "traces",
        "log-profile",
        "acme",
        "namespace_list",
    ] {
        let config = ok(&format!("frontend f\n bind :80\n{keyword} n\n inner v\n"));
        assert_eq!(config.sections.len(), 2, "{keyword}");
        assert_eq!(names(&config.sections[0]), ["bind"], "{keyword}");
        assert_eq!(
            config.sections[1].kind,
            SectionKind::Other(keyword.to_string())
        );
        assert_eq!(config.sections[1].name.as_deref(), Some("n"));
        assert_eq!(names(&config.sections[1]), ["inner"]);
    }
    assert_eq!(ok("traces\n x").sections[0].name, None);
}

#[test]
fn parse_section_keyword_only_counts_as_first_word() {
    let config = ok("frontend f\n http-request deny if backend\n use_backend global\n");
    assert_eq!(config.sections.len(), 1);
}

#[test]
fn parse_keeps_directive_source_line() {
    let mut text = String::from("global\n");
    for _ in 0..40 {
        text.push_str("# filler\r\n");
    }
    text.push_str("maxconn 1\n\nuser \\\n nobody\ndaemon");
    let config = ok(&text);
    assert_eq!(find(&config, "maxconn").line, 42);
    assert_eq!(find(&config, "user").line, 44);
    assert_eq!(find(&config, "daemon").line, 46);
}

// Regression: not marking joined lines lets a later pass translate `acl x path /a`
// as if the swallowed `http-request deny` line had never been written.
#[test]
fn parse_marks_continued_directives() {
    let config = ok("\
frontend f
 acl x path /a \\
 http-request deny if x
 mode http
");
    let directives = &config.sections[0].directives;
    assert_eq!(names(&config.sections[0]), ["acl", "mode"]);
    assert!(directives[0].continued);
    assert!(!directives[1].continued);
    assert!(!config.sections[0].continued);
    assert_eq!(config.continuation_lines, [2]);
}

// Regression: as above, for a swallowed section header: `bind` lands in the
// preceding section and only the mark shows why.
#[test]
fn parse_marks_a_swallowed_section_header() {
    let config = ok("\
defaults
 option httplog \\
backend admin
 mode http
");
    assert_eq!(config.sections.len(), 1);
    assert!(config.sections[0].directives[0].continued);
    assert_eq!(
        config.sections[0].directives[0].args,
        ["httplog", "backend", "admin"]
    );
    assert_eq!(config.continuation_lines, [2]);
}

#[test]
fn parse_marks_continued_section_headers() {
    let config = ok("global\nbackend \\\n admin\n mode http\n");
    assert!(!config.sections[0].continued);
    assert!(config.sections[1].continued);
    assert_eq!(config.sections[1].line, 2);
    assert!(!config.sections[1].directives[0].continued);
    assert_eq!(config.continuation_lines, [2]);
}

// Regression: a swallowed `.if` and `.endif` pair leaves the lines between them
// looking unconditional, with no error.
#[test]
fn parse_marks_swallowed_and_continued_preprocessor_lines() {
    let config = ok("\
global
 a \\
.if x
 b
 c \\
.endif
.notice \\
 hello
\\

 \\
 # only a comment
");
    assert!(config.conditional_blocks.is_empty());
    let got: Vec<_> = config.sections[0]
        .directives
        .iter()
        .map(|d| (d.name.as_str(), d.continued))
        .collect();
    assert_eq!(got, [("a", true), ("b", false), ("c", true)]);
    assert!(config.preprocessor[0].continued);
    // Joined lines without any word are listed too.
    assert_eq!(config.continuation_lines, [2, 5, 7, 9, 11]);
}

// Swallowing only one half of a conditional block is already refused.
#[test]
fn parse_rejects_a_half_swallowed_conditional() {
    use ParseErrorKind::*;
    assert_eq!(
        error("global\n a \\\n.if x\n b\n.endif\n"),
        (5, StrayConditional)
    );
    assert_eq!(
        error("global\n.if x\n b \\\n.endif\n"),
        (2, UnterminatedConditional)
    );
}

#[test]
fn parse_collects_crt_list_on_default_bind() {
    let config = ok("global\n default-bind crt-list certs/d.txt\n");
    assert_eq!(
        config.referenced_files,
        [file(FileKind::CrtList, "certs/d.txt", 2)]
    );
}

#[test]
fn parse_rejects_directive_without_section() {
    use ParseErrorKind::DirectiveOutsideSection;
    assert_eq!(error("# c\n maxconn 1\n"), (2, DirectiveOutsideSection));
    assert_eq!(error("\"\"\n"), (1, DirectiveOutsideSection));
    assert_eq!(
        error(".if x\n bind :80\n.endif"),
        (2, DirectiveOutsideSection)
    );
}

#[test]
fn parse_conditional_block_marks_contents_not_evaluated() {
    let config = ok("\
global
 before
.if defined(NOPE) && streq(\"$X\",1)
 one
.elif false
 two
 .if true
  nested
 .endif
.else
 three
.endif
 after
");
    let section = &config.sections[0];
    // Every branch is kept, whatever its condition says.
    let got: Vec<_> = section
        .directives
        .iter()
        .map(|d| (d.name.as_str(), d.inside_conditional))
        .collect();
    assert_eq!(
        got,
        [
            ("before", false),
            ("one", true),
            ("two", true),
            ("nested", true),
            ("three", true),
            ("after", false)
        ]
    );
    assert_eq!(
        config.conditional_blocks,
        [
            ConditionalBlock {
                line: 3,
                end_line: 12
            },
            ConditionalBlock {
                line: 7,
                end_line: 9
            }
        ]
    );
    let pre: Vec<_> = config
        .preprocessor
        .iter()
        .map(|d| (d.name.as_str(), d.line, d.inside_conditional))
        .collect();
    assert_eq!(
        pre,
        [
            (".if", 3, false),
            (".elif", 5, false),
            (".if", 7, true),
            (".endif", 9, true),
            (".else", 10, false),
            (".endif", 12, false)
        ]
    );
    assert_eq!(
        config.preprocessor[0].args,
        ["defined(NOPE)", "&&", "streq($X,1)"]
    );
    assert!(config.preprocessor[0].env_expansion);
}

// Regression: judging "conditional" only by the current .if depth lets the lines after
// .endif look unconditional, although they land in the preceding section when the
// condition is false.
#[test]
fn parse_section_opened_in_conditional_stays_conditional_after_endif() {
    let config = ok("\
frontend a
 bind :80
.if x
backend b
 inside
.endif
 after
backend c
 clean
");
    let b = &config.sections[1];
    assert!(b.inside_conditional);
    assert_eq!(names(b), ["inside", "after"]);
    assert!(b.directives.iter().all(|d| d.inside_conditional));
    assert!(!config.sections[0].inside_conditional);
    assert!(!find(&config, "bind").inside_conditional);
    assert!(!config.sections[2].inside_conditional);
    assert!(!find(&config, "clean").inside_conditional);
}

#[test]
fn parse_records_status_directives_and_include_without_a_section() {
    let config = ok("\
.notice \"hello world\"
.warning w
.alert a
.diag d
.include other.cfg
global
 .notice inside
 x
");
    assert_eq!(config.preprocessor.len(), 6);
    assert_eq!(config.preprocessor[0].args, ["hello world"]);
    assert_eq!(names(&config.sections[0]), ["x"]);
    assert_eq!(
        config.referenced_files,
        [file(FileKind::Include, "other.cfg", 5)]
    );
}

// Regression: ignoring an unbalanced block would leave later lines marked (or not
// marked) conditional by guesswork.
#[test]
fn parse_rejects_unbalanced_conditionals() {
    use ParseErrorKind::*;
    assert_eq!(error("global\n.if a\n x\n"), (2, UnterminatedConditional));
    assert_eq!(
        error(".if a\n.if b\n.endif\n"),
        (1, UnterminatedConditional)
    );
    assert_eq!(error(".if a\n.if b\n"), (2, UnterminatedConditional));
    assert_eq!(error(".endif"), (1, StrayConditional));
    assert_eq!(error(".else"), (1, StrayConditional));
    assert_eq!(error(".elif a"), (1, StrayConditional));
    assert_eq!(error(".if a\n.else\n.else\n.endif"), (3, StrayConditional));
    assert_eq!(
        error(".if a\n.else\n.elif b\n.endif"),
        (3, StrayConditional)
    );
    assert_eq!(error(".if"), (1, MalformedConditional));
    assert_eq!(error(".if a\n.elif\n.endif"), (2, MalformedConditional));
    assert_eq!(error(".if a\n.else b\n.endif"), (2, MalformedConditional));
    assert_eq!(error(".if a\n.endif b"), (2, MalformedConditional));
    assert_eq!(error(".iff a"), (1, UnknownPreprocessor));
    assert_eq!(error(".include"), (1, MissingIncludePath));
}

#[test]
fn parse_bounds_conditional_depth() {
    let nested = |n: usize| ".if a\n".repeat(n) + &".endif\n".repeat(n);
    assert_eq!(
        ok(&nested(MAX_CONDITIONAL_DEPTH)).conditional_blocks.len(),
        MAX_CONDITIONAL_DEPTH
    );
    assert_eq!(
        error(&nested(MAX_CONDITIONAL_DEPTH + 1)),
        (
            MAX_CONDITIONAL_DEPTH + 1,
            ParseErrorKind::ConditionalTooDeep
        )
    );
}

#[test]
fn parse_collects_referenced_map_and_list_files() {
    use FileKind::*;
    let config = ok("\
frontend web
 bind :443 ssl crt-list certs/list.txt alpn h2
 acl blocked src -i -f lists/ips.lst -f lists/more.lst
 acl kv hdr(host) -M -f maps/acl.map
 acl m path -m str -u 3 -f lists/m.lst
 acl h req.hdr(host),map_str(maps/hosts.map,none) -m found
 use_backend %[req.hdr(host),lower,map_dom(maps/be.map,app)]
 http-request deny if blocked || { path -i -f lists/paths.lst } !{ src -f lists/ok.lst }
 http-request set-header X \"%[path,map(maps/a.map)]-%[path,map_beg_str(maps/b.map)]\"
 http-request set-var(txn.x) \"path,lower, map( 'maps/c.map' , d)\"
.include conf.d/extra.cfg
");
    assert_eq!(
        config.referenced_files,
        [
            file(CrtList, "certs/list.txt", 2),
            file(ListFile, "lists/ips.lst", 3),
            file(ListFile, "lists/more.lst", 3),
            file(MapFile, "maps/acl.map", 4),
            file(ListFile, "lists/m.lst", 5),
            file(MapFile, "maps/hosts.map", 6),
            file(MapFile, "maps/be.map", 7),
            file(ListFile, "lists/paths.lst", 8),
            file(ListFile, "lists/ok.lst", 8),
            file(MapFile, "maps/a.map", 9),
            file(MapFile, "maps/b.map", 9),
            file(MapFile, "maps/c.map", 10),
            file(Include, "conf.d/extra.cfg", 11),
        ]
    );
}

#[test]
fn parse_handles_map_name_prefixes() {
    let config = ok("\
backend b
 acl a src -f file@l/a -f opt@l/b -f virt@c -f ref@d
 acl m path,map(opt@m/o.map),map(virt@v) -m found
");
    let optional = |kind, path, line| ReferencedFile {
        optional: true,
        ..file(kind, path, line)
    };
    assert_eq!(
        config.referenced_files,
        [
            file(FileKind::ListFile, "l/a", 2),
            optional(FileKind::ListFile, "l/b", 2),
            optional(FileKind::MapFile, "m/o.map", 3),
        ]
    );
}

#[test]
fn parse_does_not_collect_files_that_are_not_referenced() {
    let config = ok("\
frontend f
 acl a path value -f not-a-flag
 acl b path -- -f x
 acl c path -i -- -f x
 acl d path -f
 http-request deny if { path -- -f x } { path x -f y } { path -f }
 http-request set-map(m.map) %[src] x
 http-request add-acl(a.lst) %[src]
 server s 127.0.0.1:1 -f x crt-list y
 option bitmap(x) a,mapping(y) a,mapx
 http-request set-header X map(z)
 bind :80 crt-list
");
    assert_eq!(config.referenced_files, []);
}

#[test]
fn parse_rejects_unterminated_quote_with_line_number() {
    assert_eq!(
        error("global\n daemon\n user \"nobody\n group x\n"),
        (3, ParseErrorKind::UnterminatedQuote)
    );
}

#[test]
fn unsupported_directive_cites_line() {
    let config = ok("backend b\n\n fictitious-directive one \"two words\" # c\n");
    assert_eq!(
        config.sections[0].directives,
        [Directive {
            name: "fictitious-directive".to_string(),
            args: vec!["one".to_string(), "two words".to_string()],
            line: 3,
            inside_conditional: false,
            env_expansion: false,
            continued: false,
        }]
    );
}

#[test]
fn parse_flags_environment_references_on_headers_and_directives() {
    let config = ok("frontend \"$N\"\n bind \"fd@${FD}\"\n mode http\n");
    let section = &config.sections[0];
    assert!(section.env_expansion);
    assert_eq!(section.name.as_deref(), Some("$N"));
    assert!(section.directives[0].env_expansion);
    assert_eq!(section.directives[0].args, ["fd@${FD}"]);
    assert!(!section.directives[1].env_expansion);
}

#[test]
fn parse_accounts_for_every_logical_line_once() {
    let text = "\
.notice n

global
  # comment
  a
.if x
  b
frontend f
  c \\
    d
.endif
  e
userlist u
  user x
";
    let config = ok(text);
    let mut lines: Vec<usize> = config.preprocessor.iter().map(|d| d.line).collect();
    for section in &config.sections {
        lines.push(section.line);
        lines.extend(section.directives.iter().map(|d| d.line));
    }
    lines.sort_unstable();
    assert_eq!(lines, [1, 3, 5, 6, 7, 8, 9, 11, 12, 13, 14]);
}

// Regression: removing the size check lets an untrusted file of any size be expanded
// into many small allocations.
#[test]
fn parse_bounds_input_size() {
    let mut text = " ".repeat(MAX_INPUT_BYTES);
    assert!(parse(&text).is_ok());
    text.push(' ');
    assert_eq!(error(&text), (0, ParseErrorKind::InputTooLarge));
}

// Regression: letting one anonymous ACL's flag scan run on into the next `{` makes
// a long line cost the square of its length, which hangs here.
#[test]
fn parse_reads_a_long_condition_in_linear_time() {
    let text = format!("global\n x {}\n", "{ -i -m ".repeat(200_000));
    let started = std::time::Instant::now();
    ok(&text);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

// Regression: putting the offending line or word into an error message would print
// credentials from the configuration.
#[test]
fn parse_errors_do_not_echo_input() {
    let secret = "hunter2-secret";
    for text in [
        format!("userlist u\n user a password \"{secret}\n"),
        format!("userlist u\n user a password '{secret}"),
        format!("global\n stats auth a:{secret} \\"),
        format!("stats auth a:{secret}\n"),
        format!("global\n x {secret} \\xzz\n"),
        format!("global\n x {secret} \\xff\n"),
        format!("global\n x {secret} \0\n"),
        format!(".{secret}\n"),
        format!(".else {secret}\n"),
        format!(".if {secret}\n"),
        format!("listen x from # {secret}\n"),
    ] {
        let e = parse(&text).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.starts_with("line "), "{shown}");
    }
}

// Regression: an index, slice or unwrap on untrusted text that can be out of range or
// off a character boundary panics here.
#[test]
fn parse_never_panics_on_garbage() {
    const PIECES: &[&str] = &[
        " ",
        " ",
        " ",
        "\t",
        "\n",
        "\n",
        "\r",
        "\r\n",
        "\\",
        "\"",
        "'",
        "#",
        "$",
        "{",
        "}",
        "(",
        ")",
        ",",
        "x",
        "0",
        "f",
        "é",
        "\u{1F600}",
        "\0",
        "\u{b}",
        "-f",
        "-M",
        "-m",
        "-u",
        "--",
        "acl",
        "bind",
        "crt-list",
        "map(",
        ",map(",
        "map_",
        "opt@",
        "file@",
        "virt@",
        "global",
        "frontend",
        "defaults",
        "from",
        ".if",
        ".elif",
        ".else",
        ".endif",
        ".include",
        ".",
        "\\x",
        "%[",
        "]",
    ];
    for text in [
        "",
        "\\",
        "\"",
        "'",
        "\\x",
        "\\x4",
        "a\\",
        "é\\",
        "\\é",
        "\0",
        "\r",
        "\"\\",
        "$",
        "global\n a ,map(",
        "global\n a ,map(\"",
        "global\n a ,map('é",
        "global\n acl",
        "global\n acl a",
        "global\n acl a b -m",
        "global\n a {",
        "global\n a { x -u",
        "global\n bind crt-list",
    ] {
        let _ = parse(text);
    }
    // A fixed-seed xorshift generator, so a failure reproduces.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let mut parsed = 0;
    for round in 0..40_000 {
        // Half the rounds start inside a section, to reach the directive paths.
        let mut text = String::from(if round % 2 == 0 { "global\n a " } else { "" });
        for _ in 0..next(30) {
            text.push_str(PIECES[next(PIECES.len())]);
        }
        parsed += usize::from(parse(&text).is_ok());
    }
    assert!(parsed > 1_000, "generator reaches too little: {parsed}");
}
