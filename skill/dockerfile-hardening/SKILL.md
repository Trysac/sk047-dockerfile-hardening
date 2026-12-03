---
name: dockerfile-hardening
description: "Harden and slim Dockerfiles for Go, Rust, JVM and .NET: multi-stage builds, minimal base, non-root user, pinned versions, layer cache order. Rewrites with explanations. File-only."
---

# Dockerfile Hardening (Lite)

Audit and harden `Dockerfile` definitions for Go, Rust, JVM, and .NET projects using local file analysis only.

## When to Activate

- "Make this Dockerfile multi-stage."
- "The container image is too large."
- "This container runs as root, fix it."
- "Optimize the Docker layer cache order."
- Auditing a `Dockerfile` in a Go, Rust, Java/Kotlin, or .NET repository.

## Agent Workflow

1. Detect the project language from repository manifests (`go.mod`, `Cargo.toml`, `pom.xml`/`build.gradle`, `*.csproj`).
2. Run the POSIX audit script `sh skill/dockerfile-hardening/scripts/audit.sh <Dockerfile>` (or `dockharden audit <Dockerfile>` when the CLI is installed).
3. Review each `SK047-R01` through `SK047-R05` finding with the user.
4. Rewrite the `Dockerfile` into a builder stage and a minimal runtime stage using `references/checklist.md`.
5. Compare layer order before and after to verify manifests are copied and dependencies fetched before `COPY . .`.
6. Ask the user to build and test the image locally.
7. Document any intentional exceptions.

## Running the Lite Script Without Compiling

```sh
sh skill/dockerfile-hardening/scripts/audit.sh Dockerfile
```

- Prints findings as `file:line: RULE message`.
- Exits `0` when no findings are present, `1` when findings are detected, and `2` on usage or file errors.
