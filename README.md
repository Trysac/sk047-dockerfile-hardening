# dockerfile-hardening

Harden and slim Dockerfiles for Go, Rust, JVM and .NET: multi-stage builds, minimal base, non-root user, pinned versions, layer cache order. Rewrites with explanations. File-only.

## Install

```sh
cargo install --path .
```

## Use it in an agent

The skill is the folder `skill/dockerfile-hardening/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk047-dockerfile-hardening.git
mkdir -p ~/.claude/skills
cp -r sk047-dockerfile-hardening/skill/dockerfile-hardening ~/.claude/skills/
```

Start a new session and ask for the task ("Harden this Dockerfile.") or call it by name: `/dockerfile-hardening`.

## Usage

Audit and rewrite a `Dockerfile` from Rust or the CLI:

```rust
use dockerfile_hardening::{AuditOptions, Language, audit_str};

let dockerfile = "FROM golang:latest\nCOPY . .\nRUN go build -o /app/srv .\nCMD [\"/app/srv\"]\n";
let options = AuditOptions::new(Language::Go, true);
let report = audit_str(dockerfile, "Dockerfile", &options).unwrap();
assert!(!report.findings.is_empty());
assert!(report.suggested_dockerfile.contains("USER 65532:65532"));
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings were detected (`audit`), or `rewrite` / `rules` completed. |
| `1` | One or more hardening findings were detected. |
| `2` | Usage error, invalid flag, unreadable file, or empty `Dockerfile`. |

## Why not Hadolint?

Hadolint performs generic Dockerfile linting. `dockerfile-hardening` specializes in language-aware multi-stage build generation, cache optimization, and hardened runtime base selection (Distroless, Alpine, Chiseled) specific to application runtimes.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model.