# Pure Standard-Library Multi-Stage Parser, 9-Rule Engine, and Language Rewriter

Status: accepted (generated, pending human review)

## Context

Teams running Go, Rust, JVM, and .NET containers frequently ship single-stage SDK images running as root with broken dependency cache layers and unpinned tags. The tool must run deterministically offline without a Docker daemon or external crates, while also providing a zero-build POSIX shell skill.

## Decision

Implement a bounded line-joining Dockerfile parser, a 9-rule static analyzer (SK047-R01 through SK047-R09), and a language-aware multi-stage template rewriter using only the Rust standard library, paired with POSIX awk scripts for the Lite and Pro skill packs.

## Consequences

Zero runtime dependencies, byte-identical JSON and Markdown output across runs, automatic redaction of secret values in SK047-R08, and full compatibility with offline CI and coding agents.
