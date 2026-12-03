// The README is the crate documentation, so its usage example runs as a doc test.
#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

mod parser;
mod rewriter;
mod rules;

use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

pub use parser::{
    MAX_DOCKERFILE_BYTES, MAX_INSTRUCTIONS, ParsedDockerfile, Stage, parse_dockerfile,
};
pub use rewriter::{RewriteOptions, rewrite_dockerfile};
pub use rules::{RuleId, RuleMetadata, Severity, evaluate_rules, rules};

/// Stable machine-readable error codes returned by [`Error::code`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Input `Dockerfile` is empty or contains no instructions.
    EmptyDockerfile,
    /// Input exceeds [`MAX_DOCKERFILE_BYTES`].
    InputTooLarge {
        /// Actual size of the Dockerfile in bytes.
        actual: usize,
        /// Limit that was exceeded in bytes.
        limit: usize,
    },
    /// Input exceeds [`MAX_INSTRUCTIONS`].
    TooManyInstructions {
        /// Actual number of instructions parsed.
        actual: usize,
        /// Limit on instruction count that was exceeded.
        limit: usize,
    },
    /// No `FROM` instruction was found in the `Dockerfile`.
    MissingFromInstruction,
    /// Unknown or unsupported language identifier.
    InvalidLanguage(String),
    /// Unknown or unsupported base image flavor.
    InvalidBaseFlavor(String),
    /// Unknown output format identifier.
    InvalidFormat(String),
    /// Invalid command-line arguments.
    Usage(String),
    /// File I/O failure.
    Io(String),
}

impl Error {
    /// Returns a stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyDockerfile => "EMPTY_DOCKERFILE",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::TooManyInstructions { .. } => "TOO_MANY_INSTRUCTIONS",
            Self::MissingFromInstruction => "MISSING_FROM",
            Self::InvalidLanguage(_) => "INVALID_LANGUAGE",
            Self::InvalidBaseFlavor(_) => "INVALID_BASE_FLAVOR",
            Self::InvalidFormat(_) => "INVALID_FORMAT",
            Self::Usage(_) => "USAGE_ERROR",
            Self::Io(_) => "IO_ERROR",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDockerfile => f.write_str("Dockerfile is empty or contains no instructions"),
            Self::InputTooLarge { actual, limit } => {
                write!(
                    f,
                    "Dockerfile size {actual} bytes exceeds limit of {limit} bytes"
                )
            }
            Self::TooManyInstructions { actual, limit } => {
                write!(
                    f,
                    "Dockerfile instruction count {actual} exceeds limit of {limit}"
                )
            }
            Self::MissingFromInstruction => {
                f.write_str("Dockerfile does not contain a FROM instruction")
            }
            Self::InvalidLanguage(lang) => {
                let snippet = truncate_snippet(lang);
                write!(
                    f,
                    "unsupported language '{snippet}' (expected auto, go, rust, jvm, dotnet)"
                )
            }
            Self::InvalidBaseFlavor(base) => {
                let snippet = truncate_snippet(base);
                write!(
                    f,
                    "unsupported base flavor '{snippet}' (expected distroless, alpine, chiseled)"
                )
            }
            Self::InvalidFormat(fmt_name) => {
                let snippet = truncate_snippet(fmt_name);
                write!(
                    f,
                    "unsupported output format '{snippet}' (expected json or md)"
                )
            }
            Self::Usage(msg) | Self::Io(msg) => f.write_str(&truncate_snippet(msg)),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn truncate_snippet(input: &str) -> String {
    const LIMIT: usize = 160;
    if input.chars().count() <= LIMIT {
        input.to_string()
    } else {
        let head: String = input.chars().take(LIMIT).collect();
        format!("{head}...")
    }
}

/// Target ecosystem language for `Dockerfile` analysis and rewrite generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Language {
    /// Automatically infer the language from `Dockerfile` instructions or adjacent manifests.
    Auto,
    /// Go (`go.mod`, `go build`).
    Go,
    /// Rust (`Cargo.toml`, `cargo build`).
    Rust,
    /// JVM (`pom.xml`, `build.gradle`, `javac`, `jar`).
    Jvm,
    /// .NET (`*.csproj`, `dotnet publish`).
    Dotnet,
}

impl Language {
    /// Parses a language identifier (`auto`, `go`, `rust`, `jvm`, `dotnet`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLanguage`] when the identifier is not recognized.
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "go" | "golang" => Ok(Self::Go),
            "rust" | "rs" => Ok(Self::Rust),
            "jvm" | "java" | "kotlin" => Ok(Self::Jvm),
            "dotnet" | "csharp" | "net" => Ok(Self::Dotnet),
            other => Err(Error::InvalidLanguage(other.to_string())),
        }
    }

    /// Canonical lowercase name of the language.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Jvm => "jvm",
            Self::Dotnet => "dotnet",
        }
    }
}

/// Runtime base image family used when generating hardened multi-stage `Dockerfile`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BaseFlavor {
    /// Google Distroless runtime base image.
    Distroless,
    /// Minimal Alpine Linux runtime image.
    Alpine,
    /// Canonical Ubuntu Chiseled runtime image.
    Chiseled,
}

impl BaseFlavor {
    /// Parses a base flavor (`distroless`, `alpine`, `chiseled`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBaseFlavor`] when the value is not recognized.
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value.trim().to_ascii_lowercase().as_str() {
            "distroless" => Ok(Self::Distroless),
            "alpine" => Ok(Self::Alpine),
            "chiseled" => Ok(Self::Chiseled),
            other => Err(Error::InvalidBaseFlavor(other.to_string())),
        }
    }

    /// Canonical lowercase name of the base flavor.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Distroless => "distroless",
            Self::Alpine => "alpine",
            Self::Chiseled => "chiseled",
        }
    }
}

/// Output rendering format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Machine-readable JSON output.
    Json,
    /// Human-readable Markdown report.
    Markdown,
}

impl OutputFormat {
    /// Parses an output format (`json` or `md`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidFormat`] if the format is not `json` or `md`.
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "md" | "markdown" => Ok(Self::Markdown),
            other => Err(Error::InvalidFormat(other.to_string())),
        }
    }
}

/// Single finding produced by an audit rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule identifier (`SK047-R01` through `SK047-R09`).
    pub rule_id: RuleId,
    /// Severity level of the finding.
    pub severity: Severity,
    /// 1-based line number in the `Dockerfile`.
    pub line: usize,
    /// Path or display name of the audited `Dockerfile`.
    pub file: String,
    /// Actionable explanation of the issue.
    pub message: String,
    /// Suggested remediation step.
    pub remediation: String,
}

/// Options controlling `Dockerfile` auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOptions {
    /// Target or auto-detected language.
    pub language: Language,
    /// Whether a non-empty `.dockerignore` exists next to the `Dockerfile`.
    pub has_dockerignore: bool,
    /// Base image flavor to use for `suggested_dockerfile`.
    pub base_flavor: BaseFlavor,
}

impl AuditOptions {
    /// Creates a new [`AuditOptions`] with the default `distroless` base flavor.
    #[must_use]
    pub const fn new(language: Language, has_dockerignore: bool) -> Self {
        Self {
            language,
            has_dockerignore,
            base_flavor: BaseFlavor::Distroless,
        }
    }
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self::new(Language::Auto, true)
    }
}

/// Deterministic audit report containing ordered findings and a hardened rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    /// Path or label of the audited `Dockerfile`.
    pub file: String,
    /// Resolved language used for auditing and rewrite generation.
    pub language: Language,
    /// Ordered findings (`line` ascending, then `rule_id`).
    pub findings: Vec<Finding>,
    /// Suggested hardened multi-stage `Dockerfile`.
    pub suggested_dockerfile: String,
}

/// Infers the project [`Language`] from `Dockerfile` contents and optional directory manifests.
#[must_use]
pub fn detect_language(parsed: &ParsedDockerfile, dir: Option<&Path>) -> Language {
    if let Some(folder) = dir {
        if folder.join("go.mod").is_file() {
            return Language::Go;
        }
        if folder.join("Cargo.toml").is_file() {
            return Language::Rust;
        }
        if folder.join("pom.xml").is_file()
            || folder.join("build.gradle").is_file()
            || folder.join("build.gradle.kts").is_file()
        {
            return Language::Jvm;
        }
        if let Ok(entries) = fs::read_dir(folder) {
            for entry in entries.flatten() {
                if entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("csproj"))
                {
                    return Language::Dotnet;
                }
            }
        }
    }
    parser::infer_language_from_dockerfile(parsed)
}

/// Audits an in-memory `Dockerfile` string.
///
/// # Errors
///
/// Returns [`Error`] if the `Dockerfile` is empty, exceeds size limits, or lacks a `FROM` stage.
pub fn audit_str(
    content: &str,
    file_label: &str,
    options: &AuditOptions,
) -> Result<AuditReport, Error> {
    let parsed = parse_dockerfile(content)?;
    let resolved_lang = if options.language == Language::Auto {
        detect_language(&parsed, None)
    } else {
        options.language
    };
    let findings = evaluate_rules(&parsed, file_label, resolved_lang, options.has_dockerignore);
    let rewrite_opts = RewriteOptions {
        language: resolved_lang,
        base_flavor: options.base_flavor,
    };
    let suggested_dockerfile = rewrite_dockerfile(&parsed, &rewrite_opts);
    Ok(AuditReport {
        file: file_label.to_string(),
        language: resolved_lang,
        findings,
        suggested_dockerfile,
    })
}

/// Audits a `Dockerfile` on disk, automatically checking for an adjacent `.dockerignore`.
///
/// # Errors
///
/// Returns [`Error`] if the file cannot be read or is not a valid `Dockerfile`.
pub fn audit_path(
    path: &Path,
    language: Language,
    base_flavor: BaseFlavor,
) -> Result<AuditReport, Error> {
    let content =
        fs::read_to_string(path).map_err(|err| Error::Io(format!("{}: {err}", path.display())))?;
    let parsed = parse_dockerfile(&content)?;
    let parent = path.parent();
    let has_dockerignore = parent.is_some_and(|dir| {
        fs::read_to_string(dir.join(".dockerignore")).is_ok_and(|text| {
            text.lines()
                .any(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        })
    });
    let resolved_lang = if language == Language::Auto {
        detect_language(&parsed, parent)
    } else {
        language
    };
    let file_label = path.to_string_lossy().into_owned();
    let findings = evaluate_rules(&parsed, &file_label, resolved_lang, has_dockerignore);
    let suggested_dockerfile = rewrite_dockerfile(
        &parsed,
        &RewriteOptions {
            language: resolved_lang,
            base_flavor,
        },
    );
    Ok(AuditReport {
        file: file_label,
        language: resolved_lang,
        findings,
        suggested_dockerfile,
    })
}

/// Generates a hardened multi-stage `Dockerfile` from an in-memory `Dockerfile`.
///
/// # Errors
///
/// Returns [`Error`] if the input `Dockerfile` is invalid or empty.
pub fn rewrite_str(content: &str, options: &RewriteOptions) -> Result<String, Error> {
    let parsed = parse_dockerfile(content)?;
    let resolved = if options.language == Language::Auto {
        detect_language(&parsed, None)
    } else {
        options.language
    };
    Ok(rewrite_dockerfile(
        &parsed,
        &RewriteOptions {
            language: resolved,
            base_flavor: options.base_flavor,
        },
    ))
}

/// Formats an [`AuditReport`] as deterministic JSON.
#[must_use]
pub fn format_report_json(report: &AuditReport) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"file\": \"{}\",", escape_json(&report.file));
    let _ = writeln!(out, "  \"language\": \"{}\",", report.language.as_str());
    out.push_str("  \"findings\": [");
    if report.findings.is_empty() {
        out.push_str("],\n");
    } else {
        out.push('\n');
        for (idx, finding) in report.findings.iter().enumerate() {
            let comma = if idx + 1 == report.findings.len() {
                ""
            } else {
                ","
            };
            let _ = writeln!(
                out,
                "    {{\"rule_id\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\",\"remediation\":\"{}\"}}{comma}",
                finding.rule_id.as_str(),
                finding.severity.as_str(),
                escape_json(&finding.file),
                finding.line,
                escape_json(&finding.message),
                escape_json(&finding.remediation),
            );
        }
        out.push_str("  ],\n");
    }
    let _ = writeln!(
        out,
        "  \"suggested_dockerfile\": \"{}\"\n}}",
        escape_json(&report.suggested_dockerfile)
    );
    out
}

/// Formats an [`AuditReport`] as deterministic Markdown with findings and suggested rewrite.
#[must_use]
pub fn format_report_markdown(report: &AuditReport) -> String {
    let mut out = String::from("# Dockerfile Hardening Report\n\n");
    let _ = writeln!(out, "- File: `{}`", report.file);
    let _ = writeln!(out, "- Language: `{}`", report.language.as_str());
    let _ = writeln!(out, "- Findings: {}\n", report.findings.len());
    if report.findings.is_empty() {
        out.push_str("No hardening findings detected.\n");
    } else {
        out.push_str("| Line | Rule | Severity | Message |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for finding in &report.findings {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                finding.line,
                finding.rule_id.as_str(),
                finding.severity.as_str(),
                finding.message.replace('|', "\\|")
            );
        }
        out.push_str("\n## Suggested Dockerfile\n\n```dockerfile\n");
        out.push_str(&report.suggested_dockerfile);
        if !report.suggested_dockerfile.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n");
    }
    out
}

/// Formats the rule catalog as JSON or Markdown.
#[must_use]
pub fn format_rules_catalog(format: OutputFormat) -> String {
    let catalog = rules();
    match format {
        OutputFormat::Json => {
            let mut out = String::from("[\n");
            for (idx, item) in catalog.iter().enumerate() {
                let comma = if idx + 1 == catalog.len() { "" } else { "," };
                let _ = writeln!(
                    out,
                    "  {{\"id\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"lite\":{},\"description\":\"{}\"}}{comma}",
                    item.id.as_str(),
                    escape_json(item.title),
                    item.severity.as_str(),
                    item.included_in_lite,
                    escape_json(item.description),
                );
            }
            out.push_str("]\n");
            out
        }
        OutputFormat::Markdown => {
            let mut out = String::from("# Dockerfile Hardening Rules\n\n");
            out.push_str("| Rule | Severity | Lite | Title |\n| --- | --- | --- | --- |\n");
            for item in catalog {
                let tier = if item.included_in_lite { "yes" } else { "no" };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} |",
                    item.id.as_str(),
                    item.severity.as_str(),
                    tier,
                    item.title
                );
            }
            out
        }
    }
}

pub(crate) fn escape_json(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(escaped, "\\u{:04x}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
}

/// Runs the CLI with the provided arguments (excluding `argv[0]`), returning `(exit_code, stdout, stderr)`.
#[must_use]
pub fn run_cli<I, S>(args: I) -> (i32, String, String)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let collected: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    match execute_cli(&collected) {
        Ok((code, stdout)) => (code, stdout, String::new()),
        Err(err) => (2, String::new(), format!("error [{}]: {err}\n", err.code())),
    }
}

fn execute_cli(args: &[String]) -> Result<(i32, String), Error> {
    if args.is_empty() {
        return Err(Error::Usage(
            "missing command (expected 'audit <Dockerfile>', 'rewrite <Dockerfile>', or 'rules')"
                .to_string(),
        ));
    }
    let first = args[0].as_str();
    match first {
        "rules" => execute_rules_cmd(&args[1..]),
        "rewrite" => execute_rewrite_cmd(&args[1..]),
        "audit" => execute_audit_cmd(&args[1..]),
        "--help" | "-h" => Ok((
            0,
            "Usage: dockharden <audit|rewrite|rules> [options]\n".to_string(),
        )),
        other if !other.starts_with('-') => execute_audit_cmd(args),
        other => Err(Error::Usage(format!(
            "unknown subcommand or flag '{other}'"
        ))),
    }
}

fn execute_rules_cmd(args: &[String]) -> Result<(i32, String), Error> {
    let mut format = OutputFormat::Markdown;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--format" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --format".to_string()))?;
                format = OutputFormat::parse(val)?;
            }
            other => {
                return Err(Error::Usage(format!(
                    "unexpected argument '{other}' for rules"
                )));
            }
        }
        idx += 1;
    }
    Ok((0, format_rules_catalog(format)))
}

fn execute_audit_cmd(args: &[String]) -> Result<(i32, String), Error> {
    let mut path_arg: Option<String> = None;
    let mut lang = Language::Auto;
    let mut format = OutputFormat::Markdown;
    let mut base = BaseFlavor::Distroless;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--lang" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --lang".to_string()))?;
                lang = Language::parse(val)?;
            }
            "--format" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --format".to_string()))?;
                format = OutputFormat::parse(val)?;
            }
            "--base" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --base".to_string()))?;
                base = BaseFlavor::parse(val)?;
            }
            flag if flag.starts_with('-') => {
                return Err(Error::Usage(format!("unknown flag '{flag}'")));
            }
            positional => {
                if path_arg.is_some() {
                    return Err(Error::Usage(format!(
                        "unexpected positional argument '{positional}'"
                    )));
                }
                path_arg = Some(positional.to_string());
            }
        }
        idx += 1;
    }
    let target = path_arg.ok_or_else(|| Error::Usage("missing <Dockerfile> path".to_string()))?;
    let report = audit_path(Path::new(&target), lang, base)?;
    let exit_code = i32::from(!report.findings.is_empty());
    let rendered = match format {
        OutputFormat::Json => format_report_json(&report),
        OutputFormat::Markdown => format_report_markdown(&report),
    };
    Ok((exit_code, rendered))
}

fn execute_rewrite_cmd(args: &[String]) -> Result<(i32, String), Error> {
    let mut path_arg: Option<String> = None;
    let mut lang: Option<Language> = None;
    let mut base = BaseFlavor::Distroless;
    let mut out_target = String::from("-");
    let mut format: Option<OutputFormat> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--lang" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --lang".to_string()))?;
                lang = Some(Language::parse(val)?);
            }
            "--base" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --base".to_string()))?;
                base = BaseFlavor::parse(val)?;
            }
            "--out" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --out".to_string()))?;
                out_target.clone_from(val);
            }
            "--format" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| Error::Usage("missing value for --format".to_string()))?;
                format = Some(OutputFormat::parse(val)?);
            }
            flag if flag.starts_with('-') => {
                return Err(Error::Usage(format!("unknown flag '{flag}'")));
            }
            positional => {
                if path_arg.is_some() {
                    return Err(Error::Usage(format!(
                        "unexpected positional argument '{positional}'"
                    )));
                }
                path_arg = Some(positional.to_string());
            }
        }
        idx += 1;
    }
    let target = path_arg.ok_or_else(|| Error::Usage("missing <Dockerfile> path".to_string()))?;
    let selected_lang =
        lang.ok_or_else(|| Error::Usage("missing required --lang flag".to_string()))?;
    let content =
        fs::read_to_string(&target).map_err(|err| Error::Io(format!("{target}: {err}")))?;
    let rewritten = rewrite_str(
        &content,
        &RewriteOptions {
            language: selected_lang,
            base_flavor: base,
        },
    )?;
    let rendered = match format {
        Some(OutputFormat::Json) => format!(
            "{{\"language\":\"{}\",\"base\":\"{}\",\"suggested_dockerfile\":\"{}\"}}\n",
            selected_lang.as_str(),
            base.as_str(),
            escape_json(&rewritten)
        ),
        Some(OutputFormat::Markdown) => format!("```dockerfile\n{rewritten}```\n"),
        None => rewritten.clone(),
    };
    if out_target != "-" {
        fs::write(&out_target, &rewritten)
            .map_err(|err| Error::Io(format!("{out_target}: {err}")))?;
    }
    Ok((0, rendered))
}
