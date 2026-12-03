use std::collections::BTreeSet;
use std::fmt;

use crate::parser::{Instruction, InstructionKind, ParsedDockerfile, Stage};
use crate::{Finding, Language};

/// Stable identifier for each `dockerfile-hardening` rule (`SK047-R01` through `SK047-R09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleId {
    /// `SK047-R01`: Missing non-root `USER` in the final stage.
    R01,
    /// `SK047-R02`: Unpinned base image tag or digest.
    R02,
    /// `SK047-R03`: Final stage retains compiler or SDK.
    R03,
    /// `SK047-R04`: `COPY . .` before dependency resolution.
    R04,
    /// `SK047-R05`: Missing `.dockerignore` alongside the `Dockerfile`.
    R05,
    /// `SK047-R06`: `apt-get install` without `--no-install-recommends` or list cleanup.
    R06,
    /// `SK047-R07`: Missing `HEALTHCHECK` instruction in the final stage.
    R07,
    /// `SK047-R08`: Secret variable declared in `ARG` or `ENV`.
    R08,
    /// `SK047-R09`: Non-static Go or Rust binary copied into `scratch` base.
    R09,
}

impl RuleId {
    /// Returns the canonical string identifier (e.g. `"SK047-R01"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R01 => "SK047-R01",
            Self::R02 => "SK047-R02",
            Self::R03 => "SK047-R03",
            Self::R04 => "SK047-R04",
            Self::R05 => "SK047-R05",
            Self::R06 => "SK047-R06",
            Self::R07 => "SK047-R07",
            Self::R08 => "SK047-R08",
            Self::R09 => "SK047-R09",
        }
    }

    /// Returns all rule identifiers in ascending order.
    #[must_use]
    pub const fn all() -> &'static [Self; 9] {
        &[
            Self::R01,
            Self::R02,
            Self::R03,
            Self::R04,
            Self::R05,
            Self::R06,
            Self::R07,
            Self::R08,
            Self::R09,
        ]
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Severity of a rule finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Warning finding (still reported and exits 1 when findings are present).
    Warning,
    /// Error finding.
    Error,
}

impl Severity {
    /// Returns the lowercase string representation (`"warning"` or `"error"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

/// Static documentation metadata for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMetadata {
    /// Rule identifier.
    pub id: RuleId,
    /// Short human-readable title.
    pub title: &'static str,
    /// Default severity.
    pub severity: Severity,
    /// Whether the rule is included in the free Lite shell skill.
    pub included_in_lite: bool,
    /// Detailed explanation of what the rule checks.
    pub description: &'static str,
}

const RULE_CATALOG: [RuleMetadata; 9] = [
    RuleMetadata {
        id: RuleId::R01,
        title: "Missing non-root USER in final stage",
        severity: Severity::Error,
        included_in_lite: true,
        description: "Final stage must switch to a non-root USER (neither root nor UID 0).",
    },
    RuleMetadata {
        id: RuleId::R02,
        title: "Unpinned base image version or digest",
        severity: Severity::Error,
        included_in_lite: true,
        description: "Every external FROM image must pin an explicit version tag or @sha256 digest, never :latest.",
    },
    RuleMetadata {
        id: RuleId::R03,
        title: "Final image contains compiler or SDK",
        severity: Severity::Error,
        included_in_lite: true,
        description: "Final runtime stage must not use an SDK/compiler base image or install build toolchains.",
    },
    RuleMetadata {
        id: RuleId::R04,
        title: "Full context copied before dependency resolution",
        severity: Severity::Error,
        included_in_lite: true,
        description: "Copy manifest files and download dependencies before copying the full source tree (COPY . .).",
    },
    RuleMetadata {
        id: RuleId::R05,
        title: "Missing .dockerignore file",
        severity: Severity::Error,
        included_in_lite: true,
        description: "A non-empty .dockerignore file must exist next to the Dockerfile when copying context.",
    },
    RuleMetadata {
        id: RuleId::R06,
        title: "apt-get install without --no-install-recommends or cleanup",
        severity: Severity::Error,
        included_in_lite: false,
        description: "apt-get install layers must pass --no-install-recommends and clean /var/lib/apt/lists in the same RUN.",
    },
    RuleMetadata {
        id: RuleId::R07,
        title: "Missing HEALTHCHECK instruction",
        severity: Severity::Warning,
        included_in_lite: false,
        description: "Final runtime stage should define a HEALTHCHECK instruction for container orchestrators.",
    },
    RuleMetadata {
        id: RuleId::R08,
        title: "Secret exposed in ARG or ENV",
        severity: Severity::Error,
        included_in_lite: false,
        description: "Credentials, passwords, tokens, and private keys must never be baked into ARG or ENV instructions.",
    },
    RuleMetadata {
        id: RuleId::R09,
        title: "Non-static Go or Rust binary in scratch stage",
        severity: Severity::Error,
        included_in_lite: false,
        description: "Binaries copied into a scratch final stage must be statically linked (CGO_ENABLED=0 or musl/+crt-static).",
    },
];

/// Returns the static catalog of all 9 hardening rules.
#[must_use]
pub const fn rules() -> &'static [RuleMetadata; 9] {
    &RULE_CATALOG
}

/// Evaluates all 9 hardening rules (`SK047-R01` through `SK047-R09`) in deterministic order.
#[must_use]
pub fn evaluate_rules(
    parsed: &ParsedDockerfile,
    file_label: &str,
    language: Language,
    has_dockerignore: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_r01_user(parsed, file_label, &mut findings);
    check_r02_pinned_base(parsed, file_label, &mut findings);
    check_r03_sdk_in_final(parsed, file_label, &mut findings);
    check_r04_cache_order(parsed, file_label, &mut findings);
    check_r05_dockerignore(parsed, file_label, has_dockerignore, &mut findings);
    check_r06_apt_hygiene(parsed, file_label, &mut findings);
    check_r07_healthcheck(parsed, file_label, &mut findings);
    check_r08_secrets(parsed, file_label, &mut findings);
    check_r09_static_scratch(parsed, file_label, language, &mut findings);

    findings.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.rule_id.cmp(&b.rule_id)));
    findings
}

fn check_r01_user(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    let Some(final_stage) = parsed.stages.last() else {
        return;
    };
    let last_user = final_stage
        .instructions
        .iter()
        .rev()
        .find(|inst| inst.kind == InstructionKind::User);

    match last_user {
        None => findings.push(Finding {
            rule_id: RuleId::R01,
            severity: Severity::Error,
            line: final_stage.from_line,
            file: file_label.to_string(),
            message: "Final stage is missing a non-root USER instruction.".to_string(),
            remediation:
                "Add 'USER 65532:65532' (or a dedicated non-root user) before ENTRYPOINT/CMD."
                    .to_string(),
        }),
        Some(inst) if is_root_user(&inst.arguments) => findings.push(Finding {
            rule_id: RuleId::R01,
            severity: Severity::Error,
            line: inst.line,
            file: file_label.to_string(),
            message: format!(
                "Final stage runs as privileged user '{}'.",
                inst.arguments.trim()
            ),
            remediation:
                "Switch the final USER instruction to a non-root UID/GID such as 65532:65532."
                    .to_string(),
        }),
        Some(_) => {}
    }
}

fn is_root_user(arg: &str) -> bool {
    let trimmed = arg.trim().to_ascii_lowercase();
    let primary = trimmed.split(':').next().unwrap_or("").trim();
    primary.is_empty() || primary == "root" || primary == "0"
}

fn check_r02_pinned_base(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    let mut known_aliases = BTreeSet::new();
    for stage in &parsed.stages {
        let image = stage.base_image.trim();
        let lower = image.to_ascii_lowercase();
        if lower != "scratch" && !known_aliases.contains(&lower) && !is_pinned_image(image) {
            findings.push(Finding {
                rule_id: RuleId::R02,
                severity: Severity::Error,
                line: stage.from_line,
                file: file_label.to_string(),
                message: format!("Base image '{image}' uses an unpinned or ':latest' tag."),
                remediation: "Pin the base image to an explicit version tag or @sha256 digest."
                    .to_string(),
            });
        }
        if let Some(alias) = &stage.alias {
            known_aliases.insert(alias.to_ascii_lowercase());
        }
    }
}

fn is_pinned_image(image: &str) -> bool {
    if let Some((_, digest)) = image.split_once('@') {
        return digest.starts_with("sha256:") && digest.len() > 10;
    }
    let last_segment = image.rsplit('/').next().unwrap_or(image);
    let Some((_, tag)) = last_segment.split_once(':') else {
        return false;
    };
    let clean_tag = tag.trim().to_ascii_lowercase();
    !clean_tag.is_empty() && clean_tag != "latest"
}

fn check_r03_sdk_in_final(
    parsed: &ParsedDockerfile,
    file_label: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(final_stage) = parsed.stages.last() else {
        return;
    };
    if is_sdk_or_compiler_image(&final_stage.base_image) {
        findings.push(Finding {
            rule_id: RuleId::R03,
            severity: Severity::Error,
            line: final_stage.from_line,
            file: file_label.to_string(),
            message: format!(
                "Final stage image '{}' includes a compiler or SDK.",
                final_stage.base_image
            ),
            remediation: "Use a multi-stage build and copy only compiled artifacts into a minimal runtime base.".to_string(),
        });
        return;
    }
    for inst in &final_stage.instructions {
        if inst.kind == InstructionKind::Run && installs_compiler_toolchain(&inst.arguments) {
            findings.push(Finding {
                rule_id: RuleId::R03,
                severity: Severity::Error,
                line: inst.line,
                file: file_label.to_string(),
                message: "Final stage installs compiler or SDK packages in a RUN layer.".to_string(),
                remediation: "Move compilation packages to a builder stage and keep the runtime image minimal.".to_string(),
            });
        }
    }
}

fn is_sdk_or_compiler_image(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    let name_part = lower.split('@').next().unwrap_or(&lower);
    if name_part.starts_with("golang")
        || name_part.contains("/golang")
        || name_part.starts_with("rust")
        || name_part.contains("/rust")
        || name_part.starts_with("maven")
        || name_part.contains("/maven")
        || name_part.starts_with("gradle")
        || name_part.contains("/gradle")
        || name_part.contains("dotnet/sdk")
    {
        return true;
    }
    if (name_part.contains("temurin")
        || name_part.contains("openjdk")
        || name_part.contains("corretto"))
        && name_part.contains("jdk")
        && !name_part.contains("jre")
    {
        return true;
    }
    false
}

fn installs_compiler_toolchain(run_args: &str) -> bool {
    let lower = run_args.to_ascii_lowercase();
    let watches = [
        "build-essential",
        "gcc",
        "g++",
        "clang",
        "rustc",
        "cargo",
        "golang-go",
        "dotnet-sdk",
        "default-jdk",
        "openjdk-21-jdk",
        "openjdk-17-jdk",
    ];
    watches.iter().any(|pkg| contains_token(&lower, pkg))
}

fn contains_token(haystack: &str, token: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '+')
        .any(|part| part == token)
}

fn check_r04_cache_order(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    for stage in &parsed.stages {
        if let Some(offending_line) = detect_cache_breaking_copy(stage) {
            findings.push(Finding {
                rule_id: RuleId::R04,
                severity: Severity::Error,
                line: offending_line,
                file: file_label.to_string(),
                message: "Full build context is copied ('COPY . .') before resolving dependencies.".to_string(),
                remediation: "Copy manifest files (go.mod, Cargo.toml, pom.xml, *.csproj) and fetch dependencies before 'COPY . .'.".to_string(),
            });
        }
    }
}

fn detect_cache_breaking_copy(stage: &Stage) -> Option<usize> {
    let mut saw_manifest_copy = false;
    let mut saw_dep_fetch = false;
    let mut full_copy_line: Option<usize> = None;

    for inst in &stage.instructions {
        match inst.kind {
            InstructionKind::Copy | InstructionKind::Add => {
                if is_copy_from_stage(&inst.arguments) {
                    continue;
                }
                if is_full_context_copy(&inst.arguments) {
                    if full_copy_line.is_none() && !saw_dep_fetch {
                        full_copy_line = Some(inst.line);
                    }
                } else if is_manifest_copy(&inst.arguments) {
                    saw_manifest_copy = true;
                }
            }
            InstructionKind::Run => {
                if is_dependency_fetch_command(&inst.arguments) {
                    if let Some(copy_line) = full_copy_line {
                        return Some(copy_line);
                    }
                    saw_dep_fetch = true;
                } else if is_compile_command(&inst.arguments)
                    && !saw_manifest_copy
                    && !saw_dep_fetch
                    && full_copy_line.is_some()
                {
                    return full_copy_line;
                }
            }
            _ => {}
        }
    }
    None
}

fn is_copy_from_stage(args: &str) -> bool {
    args.split_whitespace()
        .any(|tok| tok.to_ascii_lowercase().starts_with("--from="))
}

fn is_full_context_copy(args: &str) -> bool {
    let tokens: Vec<&str> = args
        .split_whitespace()
        .filter(|tok| !tok.starts_with("--"))
        .collect();
    let Some(&first) = tokens.first() else {
        return false;
    };
    first == "." || first == "./"
}

fn is_manifest_copy(args: &str) -> bool {
    let lower = args.to_ascii_lowercase();
    lower.contains("go.mod")
        || lower.contains("cargo.toml")
        || lower.contains("pom.xml")
        || lower.contains("build.gradle")
        || lower.contains(".csproj")
        || lower.contains("directory.packages.props")
        || lower.contains("package.json")
}

fn is_dependency_fetch_command(args: &str) -> bool {
    let lower = args.to_ascii_lowercase();
    lower.contains("go mod download")
        || lower.contains("cargo fetch")
        || lower.contains("cargo chef cook")
        || lower.contains("dependency:go-offline")
        || lower.contains("gradle dependencies")
        || lower.contains("dotnet restore")
}

fn is_compile_command(args: &str) -> bool {
    let lower = args.to_ascii_lowercase();
    lower.contains("go build")
        || lower.contains("cargo build")
        || lower.contains("mvn package")
        || lower.contains("./mvnw package")
        || lower.contains("gradle build")
        || lower.contains("./gradlew build")
        || lower.contains("dotnet publish")
        || lower.contains("dotnet build")
}

fn check_r05_dockerignore(
    parsed: &ParsedDockerfile,
    file_label: &str,
    has_dockerignore: bool,
    findings: &mut Vec<Finding>,
) {
    if has_dockerignore {
        return;
    }
    let mut context_copy_line: Option<usize> = None;
    for stage in &parsed.stages {
        for inst in &stage.instructions {
            if matches!(inst.kind, InstructionKind::Copy | InstructionKind::Add)
                && !is_copy_from_stage(&inst.arguments)
            {
                context_copy_line = Some(inst.line);
                break;
            }
        }
        if context_copy_line.is_some() {
            break;
        }
    }
    if let Some(line) = context_copy_line {
        findings.push(Finding {
            rule_id: RuleId::R05,
            severity: Severity::Error,
            line,
            file: file_label.to_string(),
            message: "Build context is copied without an accompanying .dockerignore file.".to_string(),
            remediation: "Create a .dockerignore excluding .git, target/, bin/, obj/, node_modules/, and local secrets.".to_string(),
        });
    }
}

fn check_r06_apt_hygiene(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    for stage in &parsed.stages {
        for inst in &stage.instructions {
            if inst.kind == InstructionKind::Run && violates_apt_hygiene(&inst.arguments) {
                findings.push(Finding {
                    rule_id: RuleId::R06,
                    severity: Severity::Error,
                    line: inst.line,
                    file: file_label.to_string(),
                    message: "apt-get install is missing '--no-install-recommends' or '/var/lib/apt/lists' cleanup.".to_string(),
                    remediation: "Use 'apt-get update && apt-get install -y --no-install-recommends <pkgs> && rm -rf /var/lib/apt/lists/*'.".to_string(),
                });
            }
        }
    }
}

fn violates_apt_hygiene(run_args: &str) -> bool {
    let lower = run_args.to_ascii_lowercase();
    if !lower.contains("apt-get") || !contains_token(&lower, "install") {
        return false;
    }
    let has_no_recommends = lower.contains("--no-install-recommends");
    let has_list_cleanup = lower.contains("/var/lib/apt/lists") && lower.contains("rm ");
    !(has_no_recommends && has_list_cleanup)
}

fn check_r07_healthcheck(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    let Some(final_stage) = parsed.stages.last() else {
        return;
    };
    let has_healthcheck = final_stage.instructions.iter().any(|inst| {
        inst.kind == InstructionKind::Healthcheck
            && !inst.arguments.trim().eq_ignore_ascii_case("none")
    });
    if !has_healthcheck {
        findings.push(Finding {
            rule_id: RuleId::R07,
            severity: Severity::Warning,
            line: final_stage.from_line,
            file: file_label.to_string(),
            message: "Final stage does not define a HEALTHCHECK instruction.".to_string(),
            remediation: "Add a HEALTHCHECK instruction probing the application readiness endpoint or binary.".to_string(),
        });
    }
}

fn check_r08_secrets(parsed: &ParsedDockerfile, file_label: &str, findings: &mut Vec<Finding>) {
    for inst in &parsed.global_instructions {
        inspect_secret_instruction(inst, file_label, findings);
    }
    for stage in &parsed.stages {
        for inst in &stage.instructions {
            inspect_secret_instruction(inst, file_label, findings);
        }
    }
}

fn inspect_secret_instruction(inst: &Instruction, file_label: &str, findings: &mut Vec<Finding>) {
    if !matches!(inst.kind, InstructionKind::Arg | InstructionKind::Env) {
        return;
    }
    for var_name in extract_declared_var_names(&inst.arguments) {
        if is_secret_var_name(&var_name) {
            findings.push(Finding {
                rule_id: RuleId::R08,
                severity: Severity::Error,
                line: inst.line,
                file: file_label.to_string(),
                message: format!(
                    "Potential secret variable '{var_name}' declared in {:?} instruction (value omitted).",
                    inst.kind
                ),
                remediation: "Remove secrets from ARG/ENV and mount them at runtime or via BuildKit '--mount=type=secret'.".to_string(),
            });
        }
    }
}

fn extract_declared_var_names(args: &str) -> Vec<String> {
    let mut names = Vec::new();
    let trimmed = args.trim();
    if trimmed.contains('=') {
        for token in trimmed.split_whitespace() {
            if let Some((key, _val)) = token.split_once('=') {
                let clean = key.trim();
                if !clean.is_empty() {
                    names.push(clean.to_string());
                }
            }
        }
    } else if let Some(first) = trimmed.split_whitespace().next() {
        names.push(first.to_string());
    }
    names
}

fn is_secret_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let indicators = [
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTH_KEY",
        "CREDENTIALS",
    ];
    indicators.iter().any(|marker| upper.contains(marker))
}

fn check_r09_static_scratch(
    parsed: &ParsedDockerfile,
    file_label: &str,
    language: Language,
    findings: &mut Vec<Finding>,
) {
    let Some(final_stage) = parsed.stages.last() else {
        return;
    };
    if !final_stage.base_image.eq_ignore_ascii_case("scratch") {
        return;
    }
    let copies_from_builder = final_stage.instructions.iter().any(|inst| {
        matches!(inst.kind, InstructionKind::Copy | InstructionKind::Add)
            && is_copy_from_stage(&inst.arguments)
    });
    if !copies_from_builder {
        return;
    }

    let builder_stages = &parsed.stages[..parsed.stages.len().saturating_sub(1)];
    let has_go_build = builder_stages.iter().any(|st| {
        st.instructions.iter().any(|i| {
            i.kind == InstructionKind::Run && i.arguments.to_ascii_lowercase().contains("go build")
        })
    });
    let has_rust_build = builder_stages.iter().any(|st| {
        st.instructions.iter().any(|i| {
            i.kind == InstructionKind::Run
                && i.arguments.to_ascii_lowercase().contains("cargo build")
        })
    });

    if (has_go_build || language == Language::Go) && !has_static_go_build(builder_stages) {
        findings.push(Finding {
            rule_id: RuleId::R09,
            severity: Severity::Error,
            line: final_stage.from_line,
            file: file_label.to_string(),
            message: "Go binary copied into 'scratch' without static linking (CGO_ENABLED=0).".to_string(),
            remediation: "Build the Go binary with 'CGO_ENABLED=0' or switch the final stage to distroless/static-debian12.".to_string(),
        });
    } else if (has_rust_build || language == Language::Rust)
        && !has_static_rust_build(builder_stages)
    {
        findings.push(Finding {
            rule_id: RuleId::R09,
            severity: Severity::Error,
            line: final_stage.from_line,
            file: file_label.to_string(),
            message: "Rust binary copied into 'scratch' without static linking (-musl target or +crt-static).".to_string(),
            remediation: "Compile with a musl target or 'RUSTFLAGS=\"-C target-feature=+crt-static\"' before copying into scratch.".to_string(),
        });
    }
}

fn has_static_go_build(builder_stages: &[Stage]) -> bool {
    for stage in builder_stages {
        let env_cgo_zero = stage.instructions.iter().any(|inst| {
            inst.kind == InstructionKind::Env
                && inst
                    .arguments
                    .replace(' ', "")
                    .to_ascii_uppercase()
                    .contains("CGO_ENABLED=0")
        });
        for inst in &stage.instructions {
            if inst.kind == InstructionKind::Run {
                let lower = inst.arguments.to_ascii_lowercase();
                if lower.contains("go build")
                    && (env_cgo_zero
                        || lower.contains("cgo_enabled=0")
                        || lower.contains("extldflags"))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_static_rust_build(builder_stages: &[Stage]) -> bool {
    for stage in builder_stages {
        let base_is_alpine = stage.base_image.to_ascii_lowercase().contains("alpine")
            || stage.base_image.to_ascii_lowercase().contains("musl");
        let env_static = stage.instructions.iter().any(|inst| {
            inst.kind == InstructionKind::Env
                && inst.arguments.to_ascii_lowercase().contains("crt-static")
        });
        for inst in &stage.instructions {
            if inst.kind == InstructionKind::Run {
                let lower = inst.arguments.to_ascii_lowercase();
                if lower.contains("cargo build")
                    && (base_is_alpine
                        || env_static
                        || lower.contains("musl")
                        || lower.contains("crt-static"))
                {
                    return true;
                }
            }
        }
    }
    false
}
