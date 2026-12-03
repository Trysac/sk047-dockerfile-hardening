# Project record

## Objective

Harden and slim Dockerfiles for Go, Rust, JVM and .NET: multi-stage builds, minimal base, non-root user, pinned versions, layer cache order. Rewrites with explanations. File-only.

## Scope

- Parsing and validation of `Dockerfile` (size and instruction count constraints).
- Rule engine evaluating nine hardening rules (SK047-R01 to SK047-R09).
- Automated generation of multi-stage `Dockerfile` rewrites.
- CLI and library APIs for auditing and rewriting.

## Out of Scope

- Building container images or executing docker commands.
- Scanning for vulnerabilities (CVEs) or dependency auditing (e.g., Trivy).
- Docker Compose orchestration.

## Factory run sk047 (measured from API usage)

| Date (UTC) | Phase | Model | Batch | Input | Output | Cache write | Cache read | Cost (USD) |
|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | generation | google/gemini-4-argon | yes | 7089 | 43831 | 0 | 0 | 0.9050 |
| 2026-12-03 | fix-1 | google/gemini-3.8-flash | no | 104248 | 3245 | 0 | 394164 | 0.1199 |
| 2026-12-03 | fix-2 | google/gemini-3.8-flash | no | 38086 | 2864 | 0 | 60816 | 0.0439 |
| 2026-12-03 | audit | google/gemini-3.8-flash | no | 116409 | 709 | 0 | 445965 | 0.1234 |
| 2026-12-03 | docs | google/gemini-3.1-flash-lite | no | 24327 | 1114 | 0 | 0 | 0.0078 |

Total: $1.1999. Prices: vertex line, as measured by its adapter. Providers serve the current version of each model id, so the date tells which version answered; versions, launch stages and price sources per line are in the factory's model register (docs/MODELS.md).
