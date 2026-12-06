---
name: dockerfile-hardening
description: "Harden and slim Dockerfiles for Go, Rust, JVM and .NET: multi-stage builds, minimal base, non-root user, pinned versions, layer cache order. Rewrites with explanations. File-only."
metadata:
  version: "1.0.0"
---

# Dockerfile Hardening (Lite)

Audit and harden `Dockerfile` definitions for Go, Rust, JVM, and .NET projects using local file analysis only.

## When to Activate

- "Make this Dockerfile multi-stage."
- "The container image is too large."
- "This container runs as root, fix it."
- "Optimize the Docker layer cache order."
- Auditing a `Dockerfile` in a Go, Rust, Java/Kotlin, or .NET repository.

## When NOT to use

- Scanning built images for CVEs: use an image scanner such as Trivy or Grype.
- Kubernetes securityContext and resources: use k8s-manifest-review.
- Stacks other than Go, Rust, JVM and .NET: the base image and stage advice targets those.
- Sandboxing an agent: use agent-sandbox-policy to pick the isolation level.
- CI build pipeline speed: use gitlab-azure-pipelines-optimizer.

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
