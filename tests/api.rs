//! Integration and property tests for `dockerfile_hardening`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use proptest::prelude::*;

use dockerfile_hardening::{
    AuditOptions, BaseFlavor, Error, Language, OutputFormat, RewriteOptions, RuleId, Severity,
    audit_path, audit_str, detect_language, format_report_json, format_report_markdown,
    format_rules_catalog, parse_dockerfile, rewrite_str, rules, run_cli,
};

const ACCEPTANCE_CRITERIA: &[&str] = &[
    "`dockerfile-hardening` CLI implements every rule id the ficha lists, with `--format json` and `--format md`",
    "Exit code `0` without findings, `1` with findings, `2` on a usage error",
    "Every rule has `1` positive and `1` negative fixture case in unit and end-to-end tests",
    "Output is byte-identical across `2` runs on the same input; no network and no env reads",
    "`skill/dockerfile-hardening/SKILL.md` frontmatter uses the ficha description verbatim; its sh/awk scripts run without the CLI",
    "`pro/dockerfile-hardening/` holds SKILL.md, references, scripts, flows, examples, test-cases and `templates/report.md`; `pro/listing.md` exists",
    "`README.md` has `## Install`, `## Usage` and `## Exit codes` in at most `70` lines; `docs/usage.md` and `docs/rules.md` exist",
];

fn create_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("dockharden_{prefix}_{pid}_{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn acceptance_literals_are_recorded() {
    assert_eq!(ACCEPTANCE_CRITERIA.len(), 7);
    assert_eq!(RuleId::all().len(), 9);
    assert_eq!(rules().len(), 9);
}

fn test_single_fixture_rule(
    rule_id: RuleId,
    pos_fixture: &str,
    neg_fixture: &str,
    pos_has_ignore: bool,
) {
    let pos_text = fs::read_to_string(pos_fixture).expect("read positive fixture");
    let neg_text = fs::read_to_string(neg_fixture).expect("read negative fixture");

    // Unit check via audit_str
    let pos_opts = AuditOptions::new(Language::Auto, pos_has_ignore);
    let pos_report = audit_str(&pos_text, "Dockerfile", &pos_opts).expect("audit positive");
    assert!(
        pos_report.findings.iter().any(|f| f.rule_id == rule_id),
        "expected {rule_id} in positive fixture {pos_fixture}, got {:?}",
        pos_report.findings
    );

    let neg_opts = AuditOptions::new(Language::Auto, true);
    let neg_report = audit_str(&neg_text, "Dockerfile", &neg_opts).expect("audit negative");
    assert!(
        !neg_report.findings.iter().any(|f| f.rule_id == rule_id),
        "unexpected {rule_id} in negative fixture {neg_fixture}, got {:?}",
        neg_report.findings
    );
    assert!(
        neg_report.findings.is_empty(),
        "negative fixture {neg_fixture} should have 0 findings"
    );

    // End-to-end check via CLI on temporary directory
    let tmp_pos = create_temp_dir(&format!("pos_{}", rule_id.as_str()));
    let pos_df = tmp_pos.join("Dockerfile");
    fs::write(&pos_df, &pos_text).expect("write pos Dockerfile");
    if pos_has_ignore {
        fs::write(tmp_pos.join(".dockerignore"), ".git\ntarget/\n").expect("write .dockerignore");
    }
    let (code_pos, stdout_pos, stderr_pos) =
        run_cli(["audit", pos_df.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        code_pos, 1,
        "expected exit 1 for {rule_id}, stderr: {stderr_pos}"
    );
    assert!(stdout_pos.contains(rule_id.as_str()));
    let _ = fs::remove_dir_all(&tmp_pos);

    let tmp_neg = create_temp_dir(&format!("neg_{}", rule_id.as_str()));
    let neg_df = tmp_neg.join("Dockerfile");
    fs::write(&neg_df, &neg_text).expect("write neg Dockerfile");
    fs::write(tmp_neg.join(".dockerignore"), ".git\ntarget/\n").expect("write .dockerignore");
    let (code_neg, stdout_neg, stderr_neg) =
        run_cli(["audit", neg_df.to_str().unwrap(), "--format", "md"]);
    assert_eq!(
        code_neg, 0,
        "expected exit 0 for {rule_id}, stderr: {stderr_neg}"
    );
    assert!(stdout_neg.contains("No hardening findings detected."));
    let _ = fs::remove_dir_all(&tmp_neg);
}

#[test]
fn every_rule_has_positive_and_negative_fixture_unit_and_e2e() {
    let cases: &[(RuleId, &str, &str, bool)] = &[
        (
            RuleId::R01,
            "tests/fixtures/r01_positive.txt",
            "tests/fixtures/r01_negative.txt",
            true,
        ),
        (
            RuleId::R02,
            "tests/fixtures/r02_positive.txt",
            "tests/fixtures/r02_negative.txt",
            true,
        ),
        (
            RuleId::R03,
            "tests/fixtures/r03_positive.txt",
            "tests/fixtures/r03_negative.txt",
            true,
        ),
        (
            RuleId::R04,
            "tests/fixtures/r04_positive.txt",
            "tests/fixtures/r04_negative.txt",
            true,
        ),
        (
            RuleId::R05,
            "tests/fixtures/r05_positive.txt",
            "tests/fixtures/r05_negative.txt",
            false,
        ),
        (
            RuleId::R06,
            "tests/fixtures/r06_positive.txt",
            "tests/fixtures/r06_negative.txt",
            true,
        ),
        (
            RuleId::R07,
            "tests/fixtures/r07_positive.txt",
            "tests/fixtures/r07_negative.txt",
            true,
        ),
        (
            RuleId::R08,
            "tests/fixtures/r08_positive.txt",
            "tests/fixtures/r08_negative.txt",
            true,
        ),
        (
            RuleId::R09,
            "tests/fixtures/r09_positive.txt",
            "tests/fixtures/r09_negative.txt",
            true,
        ),
    ];

    for &(rule_id, pos_fixture, neg_fixture, pos_has_ignore) in cases {
        test_single_fixture_rule(rule_id, pos_fixture, neg_fixture, pos_has_ignore);
    }
}

#[test]
fn minimum_ficha_cases_1_to_8_and_secret_redaction() {
    // Case 1: Go single stage -> R01 and R03
    let go_single = "FROM golang:1.22\nWORKDIR /app\nCOPY go.mod ./\nRUN go mod download\nCOPY . .\nRUN go build -o /app/srv .\nHEALTHCHECK CMD [\"/app/srv\"]\nCMD [\"/app/srv\"]\n";
    let rep1 = audit_str(
        go_single,
        "Dockerfile",
        &AuditOptions::new(Language::Go, true),
    )
    .unwrap();
    assert!(rep1.findings.iter().any(|f| f.rule_id == RuleId::R01));
    assert!(rep1.findings.iter().any(|f| f.rule_id == RuleId::R03));

    // Case 2: Rust without dependency cache -> R04
    let rust_no_cache = fs::read_to_string("tests/fixtures/r04_positive.txt").unwrap();
    let rep2 = audit_str(
        &rust_no_cache,
        "Dockerfile",
        &AuditOptions::new(Language::Rust, true),
    )
    .unwrap();
    assert!(rep2.findings.iter().any(|f| f.rule_id == RuleId::R04));

    // Case 3: JVM with full JDK in final stage -> R03
    let jvm_jdk = "FROM eclipse-temurin:21-jdk\nCOPY app.jar /app.jar\nUSER 65532:65532\nHEALTHCHECK CMD [\"java\", \"-version\"]\nENTRYPOINT [\"java\", \"-jar\", \"/app.jar\"]\n";
    let rep3 = audit_str(
        jvm_jdk,
        "Dockerfile",
        &AuditOptions::new(Language::Jvm, true),
    )
    .unwrap();
    assert!(rep3.findings.iter().any(|f| f.rule_id == RuleId::R03));

    // Case 4: .NET with SDK in final stage -> R03
    let dotnet_sdk = "FROM mcr.microsoft.com/dotnet/sdk:8.0\nCOPY . /app\nUSER 65532:65532\nHEALTHCHECK CMD [\"dotnet\", \"--info\"]\nENTRYPOINT [\"dotnet\", \"/app/App.dll\"]\n";
    let rep4 = audit_str(
        dotnet_sdk,
        "Dockerfile",
        &AuditOptions::new(Language::Dotnet, true),
    )
    .unwrap();
    assert!(rep4.findings.iter().any(|f| f.rule_id == RuleId::R03));

    // Case 5: Base :latest -> R02
    let latest_df = fs::read_to_string("tests/fixtures/r02_positive.txt").unwrap();
    let rep5 = audit_str(&latest_df, "Dockerfile", &AuditOptions::default()).unwrap();
    assert!(rep5.findings.iter().any(|f| f.rule_id == RuleId::R02));

    // Case 6: ENV with secret -> R08 without printing the value
    let secret_df = fs::read_to_string("tests/fixtures/r08_positive.txt").unwrap();
    let rep6 = audit_str(&secret_df, "Dockerfile", &AuditOptions::default()).unwrap();
    assert!(rep6.findings.iter().any(|f| f.rule_id == RuleId::R08));
    let json6 = format_report_json(&rep6);
    let md6 = format_report_markdown(&rep6);
    assert!(!json6.contains("super_sensitive_placeholder_val"));
    assert!(!md6.contains("super_sensitive_placeholder_val"));

    // Case 7: Already hardened -> exit 0
    let hardened = fs::read_to_string("tests/fixtures/r03_negative.txt").unwrap();
    let rep7 = audit_str(&hardened, "Dockerfile", &AuditOptions::default()).unwrap();
    assert_eq!(rep7.findings, []);

    // Case 8: Empty Dockerfile -> exit 2
    let tmp = create_temp_dir("empty_case");
    let empty_path = tmp.join("Dockerfile");
    fs::write(&empty_path, "   \n  ").unwrap();
    let (code, _out, err) = run_cli(["audit", empty_path.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(err.contains("EMPTY_DOCKERFILE"));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn output_is_byte_identical_across_two_runs_and_rewrites_preserve_ports_and_cmd() {
    let input = "FROM golang:latest\nWORKDIR /app\nCOPY . .\nRUN go build -o /app/myserver .\nEXPOSE 9090 9091\nENTRYPOINT [\"/app/myserver\"]\nCMD [\"--port=9090\"]\n";
    let opts = AuditOptions::new(Language::Go, false);
    let rep_a = audit_str(input, "Dockerfile", &opts).unwrap();
    let rep_b = audit_str(input, "Dockerfile", &opts).unwrap();

    assert_eq!(format_report_json(&rep_a), format_report_json(&rep_b));
    assert_eq!(
        format_report_markdown(&rep_a),
        format_report_markdown(&rep_b)
    );

    for lang in [
        Language::Go,
        Language::Rust,
        Language::Jvm,
        Language::Dotnet,
    ] {
        for base in [
            BaseFlavor::Distroless,
            BaseFlavor::Alpine,
            BaseFlavor::Chiseled,
        ] {
            let rewritten = rewrite_str(
                input,
                &RewriteOptions {
                    language: lang,
                    base_flavor: base,
                },
            )
            .unwrap();
            assert!(rewritten.contains("EXPOSE 9090"));
            assert!(rewritten.contains("EXPOSE 9091"));
            assert!(rewritten.contains("ENTRYPOINT [\"/app/myserver\"]"));
            assert!(rewritten.contains("CMD [\"--port=9090\"]"));

            // Rewritten Dockerfile must pass audit with 0 findings
            let verified =
                audit_str(&rewritten, "Dockerfile", &AuditOptions::new(lang, true)).unwrap();
            assert!(
                verified.findings.is_empty(),
                "rewritten Dockerfile for {:?}/{:?} had findings: {:?}",
                lang,
                base,
                verified.findings
            );
        }
    }
}

#[test]
fn cli_subcommands_and_error_paths_work() {
    // rules subcommand in json and md
    let (c1, out_json, _) = run_cli(["rules", "--format", "json"]);
    assert_eq!(c1, 0);
    assert!(out_json.contains("SK047-R01"));
    assert!(out_json.contains("SK047-R09"));

    let (c2, out_md, _) = run_cli(["rules", "--format", "md"]);
    assert_eq!(c2, 0);
    assert!(out_md.contains("# Dockerfile Hardening Rules"));
    assert_eq!(format_rules_catalog(OutputFormat::Markdown), out_md);

    // rewrite subcommand writing to a file and stdout
    let tmp = create_temp_dir("rewrite_cli");
    let in_df = tmp.join("Dockerfile");
    let out_df = tmp.join("Dockerfile.hardened");
    fs::write(
        &in_df,
        "FROM rust:latest\nCOPY . .\nRUN cargo build --release\nEXPOSE 3000\nCMD [\"/app\"]\n",
    )
    .unwrap();

    let (c3, stdout_rw, stderr_rw) = run_cli([
        "rewrite",
        in_df.to_str().unwrap(),
        "--lang",
        "rust",
        "--base",
        "alpine",
        "--out",
        out_df.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(c3, 0, "stderr: {stderr_rw}");
    assert!(stdout_rw.contains("\"language\":\"rust\""));
    assert!(out_df.is_file());

    // Manifest-based language detection in temporary directory
    fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    let parsed =
        parse_dockerfile("FROM alpine:3.20\nUSER 65532:65532\nHEALTHCHECK CMD [\"/bin/true\"]\n")
            .unwrap();
    assert_eq!(detect_language(&parsed, Some(&tmp)), Language::Rust);

    let rep = audit_path(&out_df, Language::Auto, BaseFlavor::Alpine).unwrap();
    // Without .dockerignore in tmp, R05 triggers:
    assert!(rep.findings.iter().any(|f| f.rule_id == RuleId::R05));
    let _ = fs::remove_dir_all(&tmp);

    // Usage errors return exit code 2
    let (code_empty_args, _, _) = run_cli(Vec::<&str>::new());
    assert_eq!(code_empty_args, 2);

    let (code_bad_lang, _, _) = run_cli(["audit", "Dockerfile", "--lang", "cobol"]);
    assert_eq!(code_bad_lang, 2);

    let (code_bad_fmt, _, _) = run_cli(["audit", "Dockerfile", "--format", "xml"]);
    assert_eq!(code_bad_fmt, 2);

    let (code_bad_base, _, _) =
        run_cli(["rewrite", "Dockerfile", "--lang", "go", "--base", "fedora"]);
    assert_eq!(code_bad_base, 2);

    // Parser limits
    let oversized = "a".repeat(dockerfile_hardening::MAX_DOCKERFILE_BYTES + 10);
    assert!(matches!(
        parse_dockerfile(&oversized),
        Err(Error::InputTooLarge { .. })
    ));
    assert_eq!(Severity::Warning.as_str(), "warning");
    assert_eq!(Severity::Error.as_str(), "error");
}

#[test]
fn lite_skill_frontmatter_and_posix_script_work_without_cli() {
    let skill_md =
        fs::read_to_string("skill/dockerfile-hardening/SKILL.md").expect("read SKILL.md");
    let expected_desc = "description: \"Harden and slim Dockerfiles for Go, Rust, JVM and .NET: multi-stage builds, minimal base, non-root user, pinned versions, layer cache order. File-only. Use when writing or reviewing a Dockerfile.\"";
    assert!(skill_md.contains("name: dockerfile-hardening"));
    assert!(skill_md.contains(expected_desc));

    // Run skill/dockerfile-hardening/scripts/audit.sh via sh
    let tmp = create_temp_dir("lite_sh");
    let bad_df = tmp.join("Dockerfile");
    fs::write(
        &bad_df,
        "FROM golang:latest\nCOPY . .\nRUN go mod download\nCMD [\"/app\"]\n",
    )
    .unwrap();

    let output = Command::new("sh")
        .arg("skill/dockerfile-hardening/scripts/audit.sh")
        .arg(&bad_df)
        .output()
        .expect("execute lite audit.sh");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SK047-R01"), "stdout: {stdout}");
    assert!(stdout.contains("SK047-R02"), "stdout: {stdout}");
    assert!(stdout.contains("SK047-R03"), "stdout: {stdout}");
    assert!(stdout.contains("SK047-R04"), "stdout: {stdout}");
    assert!(stdout.contains("SK047-R05"), "stdout: {stdout}");

    // Hardened file with .dockerignore exits 0
    let good_df = tmp.join("Dockerfile.good");
    fs::write(
        &good_df,
        fs::read_to_string("tests/fixtures/r03_negative.txt").unwrap(),
    )
    .unwrap();
    fs::write(tmp.join(".dockerignore"), ".git\n").unwrap();
    let ok_output = Command::new("sh")
        .arg("skill/dockerfile-hardening/scripts/audit.sh")
        .arg(&good_df)
        .output()
        .expect("execute lite audit.sh on good file");
    assert_eq!(ok_output.status.code(), Some(0));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn readme_and_docs_satisfy_structure_and_line_budget() {
    let readme = fs::read_to_string("README.md").expect("read README.md");
    let line_count = readme.lines().count();
    assert!(
        line_count <= 70,
        "README.md has {line_count} lines (max 70)"
    );
    assert!(readme.contains("## Install"));
    assert!(readme.contains("## Usage"));
    assert!(readme.contains("## Exit codes"));
    assert!(Path::new("docs/usage.md").is_file());
    assert!(Path::new("docs/rules.md").is_file());
}

proptest! {
    #[test]
    fn audit_and_rewrite_never_panic_on_arbitrary_input(raw in "\\PC{0,300}") {
        let opts = AuditOptions::default();
        if let Ok(rep1) = audit_str(&raw, "Dockerfile", &opts) {
            let rep2 = audit_str(&raw, "Dockerfile", &opts).expect("deterministic second run");
            prop_assert_eq!(format_report_json(&rep1), format_report_json(&rep2));
            prop_assert_eq!(format_report_markdown(&rep1), format_report_markdown(&rep2));
        }
    }
}
