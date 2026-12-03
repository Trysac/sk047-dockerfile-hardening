use crate::{Error, Language};

/// Maximum allowed size of an untrusted `Dockerfile` in bytes (512 KiB).
pub const MAX_DOCKERFILE_BYTES: usize = 512 * 1024;

/// Maximum number of parsed instructions allowed in a single `Dockerfile`.
pub const MAX_INSTRUCTIONS: usize = 4096;

/// High-level `Dockerfile` instruction keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionKind {
    /// `FROM` instruction starting a build stage.
    From,
    /// `RUN` instruction executing a command in a layer.
    Run,
    /// `COPY` instruction copying files into the image.
    Copy,
    /// `ADD` instruction adding files or archives into the image.
    Add,
    /// `USER` instruction switching the active UID/GID.
    User,
    /// `ENV` instruction setting environment variables.
    Env,
    /// `ARG` instruction declaring build arguments.
    Arg,
    /// `EXPOSE` instruction documenting listening ports.
    Expose,
    /// `HEALTHCHECK` instruction configuring container health probes.
    Healthcheck,
    /// `ENTRYPOINT` instruction defining the container executable.
    Entrypoint,
    /// `CMD` instruction defining default arguments or command.
    Cmd,
    /// `WORKDIR` instruction changing the working directory.
    Workdir,
    /// Any other `Dockerfile` instruction.
    Other(String),
}

/// A single logical `Dockerfile` instruction after joining line continuations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// 1-based starting line number in the source `Dockerfile`.
    pub line: usize,
    /// Normalized uppercase instruction kind.
    pub kind: InstructionKind,
    /// Instruction arguments after the keyword.
    pub arguments: String,
}

/// A single build stage initiated by a `FROM` instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// 1-based line number of the `FROM` instruction.
    pub from_line: usize,
    /// Image reference in the `FROM` instruction (excluding `--platform=...` and `AS ...`).
    pub base_image: String,
    /// Optional stage alias defined via `AS <alias>`.
    pub alias: Option<String>,
    /// Ordered instructions belonging to this stage (including the leading `FROM`).
    pub instructions: Vec<Instruction>,
}

/// Parsed multi-stage `Dockerfile` representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDockerfile {
    /// Global instructions (such as `ARG`) appearing before the first `FROM`.
    pub global_instructions: Vec<Instruction>,
    /// Ordered build stages (`stages.last()` is the final stage).
    pub stages: Vec<Stage>,
}

/// Parses a `Dockerfile` string into stages and logical instructions.
///
/// # Errors
///
/// Returns [`Error::InputTooLarge`], [`Error::EmptyDockerfile`], [`Error::TooManyInstructions`],
/// or [`Error::MissingFromInstruction`] when the input violates structural constraints.
pub fn parse_dockerfile(input: &str) -> Result<ParsedDockerfile, Error> {
    if input.len() > MAX_DOCKERFILE_BYTES {
        return Err(Error::InputTooLarge {
            actual: input.len(),
            limit: MAX_DOCKERFILE_BYTES,
        });
    }
    if input.trim().is_empty() {
        return Err(Error::EmptyDockerfile);
    }

    let logical_lines = join_continuation_lines(input);
    if logical_lines.is_empty() {
        return Err(Error::EmptyDockerfile);
    }
    if logical_lines.len() > MAX_INSTRUCTIONS {
        return Err(Error::TooManyInstructions {
            actual: logical_lines.len(),
            limit: MAX_INSTRUCTIONS,
        });
    }

    let mut global_instructions = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();

    for (line_num, raw_text) in logical_lines {
        let inst = parse_instruction(line_num, &raw_text);
        if inst.kind == InstructionKind::From {
            let (base_image, alias) = parse_from_arguments(&inst.arguments);
            stages.push(Stage {
                from_line: line_num,
                base_image,
                alias,
                instructions: vec![inst],
            });
        } else if let Some(current) = stages.last_mut() {
            current.instructions.push(inst);
        } else {
            global_instructions.push(inst);
        }
    }

    if stages.is_empty() {
        return Err(Error::MissingFromInstruction);
    }

    Ok(ParsedDockerfile {
        global_instructions,
        stages,
    })
}

fn join_continuation_lines(input: &str) -> Vec<(usize, String)> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut start_line = 1usize;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if current.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_no;
        } else if trimmed.starts_with('#') {
            continue;
        }

        if let Some(stripped) = trimmed.strip_suffix('\\') {
            current.push_str(stripped.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            let completed = current.trim().to_string();
            if !completed.is_empty() {
                result.push((start_line, completed));
            }
            current.clear();
        }
    }

    if !current.trim().is_empty() {
        result.push((start_line, current.trim().to_string()));
    }

    result
}

fn parse_instruction(line: usize, text: &str) -> Instruction {
    let mut parts = text.splitn(2, char::is_whitespace);
    let keyword = parts.next().unwrap_or("").to_ascii_uppercase();
    let arguments = parts.next().unwrap_or("").trim().to_string();
    let kind = match keyword.as_str() {
        "FROM" => InstructionKind::From,
        "RUN" => InstructionKind::Run,
        "COPY" => InstructionKind::Copy,
        "ADD" => InstructionKind::Add,
        "USER" => InstructionKind::User,
        "ENV" => InstructionKind::Env,
        "ARG" => InstructionKind::Arg,
        "EXPOSE" => InstructionKind::Expose,
        "HEALTHCHECK" => InstructionKind::Healthcheck,
        "ENTRYPOINT" => InstructionKind::Entrypoint,
        "CMD" => InstructionKind::Cmd,
        "WORKDIR" => InstructionKind::Workdir,
        other => InstructionKind::Other(other.to_string()),
    };
    Instruction {
        line,
        kind,
        arguments,
    }
}

fn parse_from_arguments(args: &str) -> (String, Option<String>) {
    let tokens: Vec<&str> = args
        .split_whitespace()
        .filter(|tok| !tok.starts_with("--"))
        .collect();
    let base_image = tokens.first().copied().unwrap_or("").to_string();
    let alias = if tokens.len() >= 3 && tokens[1].eq_ignore_ascii_case("as") {
        Some(tokens[2].to_string())
    } else {
        None
    };
    (base_image, alias)
}

pub(crate) fn infer_language_from_dockerfile(parsed: &ParsedDockerfile) -> Language {
    for stage in &parsed.stages {
        let lower_base = stage.base_image.to_ascii_lowercase();
        if lower_base.contains("golang") || lower_base.starts_with("go:") {
            return Language::Go;
        }
        if lower_base.contains("rust") {
            return Language::Rust;
        }
        if lower_base.contains("dotnet") {
            return Language::Dotnet;
        }
        if lower_base.contains("temurin")
            || lower_base.contains("openjdk")
            || lower_base.contains("maven")
            || lower_base.contains("gradle")
            || lower_base.contains("java")
        {
            return Language::Jvm;
        }
        for inst in &stage.instructions {
            let lower_args = inst.arguments.to_ascii_lowercase();
            if lower_args.contains("go build") || lower_args.contains("go.mod") {
                return Language::Go;
            }
            if lower_args.contains("cargo ") || lower_args.contains("cargo.toml") {
                return Language::Rust;
            }
            if lower_args.contains("dotnet ") || lower_args.contains(".csproj") {
                return Language::Dotnet;
            }
            if lower_args.contains("mvn ")
                || lower_args.contains("gradle")
                || lower_args.contains(".jar")
                || lower_args.contains("jlink")
            {
                return Language::Jvm;
            }
        }
    }
    Language::Go
}
