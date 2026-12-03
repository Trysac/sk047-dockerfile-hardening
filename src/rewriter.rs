use crate::parser::{InstructionKind, ParsedDockerfile};
use crate::{BaseFlavor, Language};

/// Options controlling `Dockerfile` multi-stage rewrite generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewriteOptions {
    /// Target application language.
    pub language: Language,
    /// Target runtime base image flavor.
    pub base_flavor: BaseFlavor,
}

impl Default for RewriteOptions {
    fn default() -> Self {
        Self {
            language: Language::Go,
            base_flavor: BaseFlavor::Distroless,
        }
    }
}

/// Generates a hardened multi-stage `Dockerfile` that preserves ports and startup commands.
#[must_use]
pub fn rewrite_dockerfile(parsed: &ParsedDockerfile, options: &RewriteOptions) -> String {
    let lang = if options.language == Language::Auto {
        crate::parser::infer_language_from_dockerfile(parsed)
    } else {
        options.language
    };
    let ports = extract_exposed_ports(parsed);
    let startup = extract_startup_command(parsed);
    match lang {
        Language::Go | Language::Auto => render_go(options.base_flavor, &ports, startup.as_deref()),
        Language::Rust => render_rust(options.base_flavor, &ports, startup.as_deref()),
        Language::Jvm => render_jvm(options.base_flavor, &ports, startup.as_deref()),
        Language::Dotnet => render_dotnet(options.base_flavor, &ports, startup.as_deref()),
    }
}

fn extract_exposed_ports(parsed: &ParsedDockerfile) -> Vec<String> {
    let mut ports = Vec::new();
    for stage in &parsed.stages {
        for inst in &stage.instructions {
            if inst.kind == InstructionKind::Expose {
                for tok in inst.arguments.split_whitespace() {
                    if !ports.iter().any(|existing| existing == tok) {
                        ports.push(tok.to_string());
                    }
                }
            }
        }
    }
    if ports.is_empty() {
        ports.push("8080".to_string());
    }
    ports
}

fn extract_startup_command(parsed: &ParsedDockerfile) -> Option<String> {
    let final_stage = parsed.stages.last()?;
    let mut entrypoint: Option<String> = None;
    let mut cmd: Option<String> = None;
    for inst in &final_stage.instructions {
        match inst.kind {
            InstructionKind::Entrypoint => {
                entrypoint = Some(format!("ENTRYPOINT {}", inst.arguments));
            }
            InstructionKind::Cmd => {
                cmd = Some(format!("CMD {}", inst.arguments));
            }
            _ => {}
        }
    }
    match (entrypoint, cmd) {
        (Some(ep), Some(c)) => Some(format!("{ep}\n{c}")),
        (Some(ep), None) => Some(ep),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

fn runtime_base_for(lang: Language, flavor: BaseFlavor) -> &'static str {
    match (lang, flavor) {
        (_, BaseFlavor::Alpine) => "alpine:3.20",
        (Language::Dotnet, BaseFlavor::Chiseled) => {
            "mcr.microsoft.com/dotnet/aspnet:8.0-jammy-chiseled"
        }
        (_, BaseFlavor::Chiseled) => "ubuntu/dotnet-deps:8.0-24.04_stable",
        (Language::Go | Language::Auto | Language::Rust, BaseFlavor::Distroless) => {
            "gcr.io/distroless/static-debian12:nonroot"
        }
        (Language::Jvm, BaseFlavor::Distroless) => "gcr.io/distroless/java21-debian12:nonroot",
        (Language::Dotnet, BaseFlavor::Distroless) => {
            "mcr.microsoft.com/dotnet/aspnet:8.0-noble-chiseled"
        }
    }
}

fn render_expose_lines(ports: &[String]) -> String {
    let mut out = String::new();
    for port in ports {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("EXPOSE {port}\n"));
    }
    out
}

fn render_go(flavor: BaseFlavor, ports: &[String], startup: Option<&str>) -> String {
    let runtime_base = runtime_base_for(Language::Go, flavor);
    let expose_block = render_expose_lines(ports);
    let start_line = startup.unwrap_or("ENTRYPOINT [\"/app/server\"]");
    format!(
        "# syntax=docker/dockerfile:1\n\
         FROM golang:1.22-alpine3.20 AS builder\n\
         WORKDIR /src\n\
         COPY go.mod go.sum* ./\n\
         RUN go mod download\n\
         COPY . .\n\
         RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags=\"-s -w\" -o /out/server .\n\n\
         FROM {runtime_base} AS runtime\n\
         WORKDIR /app\n\
         COPY --from=builder /out/server /app/server\n\
         USER 65532:65532\n\
         {expose_block}\
         HEALTHCHECK --interval=30s --timeout=3s CMD [\"/app/server\", \"--health\"]\n\
         {start_line}\n"
    )
}

fn render_rust(flavor: BaseFlavor, ports: &[String], startup: Option<&str>) -> String {
    let runtime_base = runtime_base_for(Language::Rust, flavor);
    let expose_block = render_expose_lines(ports);
    let start_line = startup.unwrap_or("ENTRYPOINT [\"/app/service\"]");
    format!(
        "# syntax=docker/dockerfile:1\n\
         FROM rust:1.88-alpine3.20 AS builder\n\
         WORKDIR /src\n\
         COPY Cargo.toml Cargo.lock* ./\n\
         RUN mkdir -p src && printf 'fn main() {{}}\n' > src/main.rs && cargo fetch\n\
         COPY . .\n\
         RUN RUSTFLAGS=\"-C target-feature=+crt-static\" cargo build --release --locked && cp target/release/* /out-service 2>/dev/null || true\n\n\
         FROM {runtime_base} AS runtime\n\
         WORKDIR /app\n\
         COPY --from=builder /src/target/release/app /app/service\n\
         USER 65532:65532\n\
         {expose_block}\
         HEALTHCHECK --interval=30s --timeout=3s CMD [\"/app/service\", \"--health\"]\n\
         {start_line}\n"
    )
}

fn render_jvm(flavor: BaseFlavor, ports: &[String], startup: Option<&str>) -> String {
    let runtime_base = runtime_base_for(Language::Jvm, flavor);
    let expose_block = render_expose_lines(ports);
    let start_line = startup.unwrap_or("ENTRYPOINT [\"java\", \"-jar\", \"/app/app.jar\"]");
    format!(
        "# syntax=docker/dockerfile:1\n\
         FROM eclipse-temurin:21.0.4_7-jdk-alpine AS builder\n\
         WORKDIR /src\n\
         COPY pom.xml ./\n\
         RUN ./mvnw dependency:go-offline -B || true\n\
         COPY src ./src\n\
         RUN ./mvnw package -DskipTests -B\n\n\
         FROM {runtime_base} AS runtime\n\
         WORKDIR /app\n\
         COPY --from=builder /src/target/*.jar /app/app.jar\n\
         USER 65532:65532\n\
         {expose_block}\
         HEALTHCHECK --interval=30s --timeout=3s CMD [\"java\", \"-version\"]\n\
         {start_line}\n"
    )
}

fn render_dotnet(flavor: BaseFlavor, ports: &[String], startup: Option<&str>) -> String {
    let runtime_base = runtime_base_for(Language::Dotnet, flavor);
    let expose_block = render_expose_lines(ports);
    let start_line = startup.unwrap_or("ENTRYPOINT [\"dotnet\", \"/app/App.dll\"]");
    format!(
        "# syntax=docker/dockerfile:1\n\
         FROM mcr.microsoft.com/dotnet/sdk:8.0.401-alpine3.20 AS builder\n\
         WORKDIR /src\n\
         COPY *.csproj ./\n\
         RUN dotnet restore\n\
         COPY . .\n\
         RUN dotnet publish -c Release -o /out --no-restore\n\n\
         FROM {runtime_base} AS runtime\n\
         WORKDIR /app\n\
         COPY --from=builder /out/ /app/\n\
         USER 65532:65532\n\
         {expose_block}\
         HEALTHCHECK --interval=30s --timeout=3s CMD [\"dotnet\", \"--info\"]\n\
         {start_line}\n"
    )
}
