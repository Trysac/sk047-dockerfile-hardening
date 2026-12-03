# Architecture

## Overview

`dockerfile-hardening` is organized as a pure, deterministic Rust library (`src/lib.rs`) paired with a thin CLI entry point (`src/main.rs`) and a POSIX shell skill (`skill/dockerfile-hardening/`).

## Components

1. **Parser (`src/parser.rs`)**: Enforces size (`MAX_DOCKERFILE_BYTES`) and instruction count (`MAX_INSTRUCTIONS`) bounds, joins backslash-continued lines while preserving 1-based line numbers, and groups instructions into `Stage` values.
2. **Rule Engine (`src/rules.rs`)**: Evaluates `SK047-R01` through `SK047-R09` over `ParsedDockerfile`. Findings are sorted deterministically by `(line, rule_id)`.
3. **Rewriter (`src/rewriter.rs`)**: Generates multi-stage hardened `Dockerfile` templates for Go, Rust, JVM, and .NET across `distroless`, `alpine`, and `chiseled` bases while preserving `EXPOSE`, `ENTRYPOINT`, and `CMD`.
4. **Lite Skill (`skill/dockerfile-hardening/`)**: Zero-build POSIX `sh`/`awk` auditor implementing rules `SK047-R01` through `SK047-R05`.
