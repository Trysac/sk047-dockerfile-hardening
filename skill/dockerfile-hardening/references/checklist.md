# Lite Hardening Checklist (SK047-R01 to SK047-R05)

## SK047-R01: Non-root USER in Final Stage
- Ensure the final `FROM` stage declares a non-root `USER` (such as `USER 65532:65532`).
- Never leave `USER root` or `USER 0` active at container startup.

## SK047-R02: Pinned Base Images
- Pin every external `FROM` image to an explicit version tag (e.g. `golang:1.22-alpine3.20`) or `@sha256:...` digest.
- Replace floating `:latest` tags.

## SK047-R03: No Compiler or SDK in Final Stage
- Use a multi-stage build (`FROM ... AS builder` followed by a slim runtime `FROM`).
- Do not use `golang`, `rust`, `maven`, `gradle`, `dotnet/sdk`, or `*-jdk` as the final stage image.

## SK047-R04: Layer Cache Order
- Copy manifest files (`go.mod`, `Cargo.toml`, `pom.xml`, `*.csproj`) and download dependencies before running `COPY . .`.

## SK047-R05: Companion .dockerignore
- Place a non-empty `.dockerignore` next to the `Dockerfile` excluding `.git`, build outputs (`target/`, `bin/`, `obj/`), and local credential files.
