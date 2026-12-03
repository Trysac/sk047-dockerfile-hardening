# Hardening Rule Catalog

Every rule in `dockerfile-hardening` reports a 1-based line number, a deterministic rule ID, a severity, and a remediation hint.

## SK047-R01

- **What**: Detects when the final stage in a `Dockerfile` has no `USER` instruction or sets `USER root` / `USER 0`.
- **Why**: Processes running as UID 0 inside a container share root capabilities with the container namespace and increase the blast radius of container breakout vulnerabilities.
- **Fix**: Add `USER 65532:65532` (or a dedicated non-root user/group) in the final runtime stage before `ENTRYPOINT` or `CMD`.
- **Heuristic caveat**: Base images that already set a non-root `USER` in their upstream metadata still trigger this rule unless the `Dockerfile` explicitly documents the `USER` instruction.

## SK047-R02

- **What**: Detects `FROM` instructions that omit a tag, use `:latest`, or fail to pin a version or `@sha256:` digest.
- **Why**: Floating tags cause non-reproducible builds and unexpected runtime regressions when upstream images update.
- **Fix**: Pin an explicit version tag (such as `golang:1.22-alpine3.20`) or immutable digest (`@sha256:...`).
- **Heuristic caveat**: Stage aliases defined via `AS <name>` and `FROM scratch` are exempt.

## SK047-R03

- **What**: Detects when the final stage uses a compiler or SDK base image (`golang`, `rust`, `maven`, `gradle`, `dotnet/sdk`, `*-jdk`) or installs compiler packages (`gcc`, `build-essential`, `cargo`, `dotnet-sdk`).
- **Why**: Shipping compilers and SDKs in production inflates image size and provides attackers with build tools inside the container.
- **Fix**: Split the build into a `builder` stage and copy only compiled artifacts into a minimal runtime stage (`distroless`, `alpine`, or `chiseled`).
- **Heuristic caveat**: Images with custom internal names that do not match known SDK patterns are checked via `RUN` package installation commands.

## SK047-R04

- **What**: Detects `COPY . .` or `ADD . .` appearing before dependency resolution (`go mod download`, `cargo fetch`, `mvn dependency:go-offline`, `dotnet restore`) or compilation without a prior manifest copy.
- **Why**: Copying the entire source tree before downloading dependencies invalidates the dependency cache layer on every code edit.
- **Fix**: Copy only manifest and lockfiles first, download dependencies in a dedicated `RUN` layer, and then copy source files.
- **Heuristic caveat**: Projects using vendored dependencies committed to the repository may intentionally skip network fetch steps.

## SK047-R05

- **What**: Detects when a `Dockerfile` copies files from the build context (`COPY` or `ADD` without `--from=`) while no non-empty `.dockerignore` exists alongside the `Dockerfile`.
- **Why**: Without `.dockerignore`, `.git` history, local build artifacts, and local `.env` files are sent to the build context and can leak into layers.
- **Fix**: Create a `.dockerignore` file excluding `.git`, `target/`, `bin/`, `obj/`, and local environment files.
- **Heuristic caveat**: When auditing in-memory strings via the library API, callers supply `has_dockerignore` explicitly in `AuditOptions`.

## SK047-R06

- **What**: Detects `RUN` instructions executing `apt-get install` without `--no-install-recommends` or without removing `/var/lib/apt/lists/*` in the same layer.
- **Why**: Optional recommended packages and leftover apt package indexes add tens of megabytes to image layers.
- **Fix**: Combine `apt-get update && apt-get install -y --no-install-recommends <pkg> && rm -rf /var/lib/apt/lists/*` in a single `RUN` instruction.
- **Heuristic caveat**: Applies only to Debian/Ubuntu `apt-get` commands, not `apk` or `microdnf`.

## SK047-R07

- **What**: Detects when the final stage omits a `HEALTHCHECK` instruction (or sets `HEALTHCHECK NONE`).
- **Why**: Container runtimes rely on health probes to detect wedged processes and route traffic safely.
- **Fix**: Add a `HEALTHCHECK` instruction invoking a lightweight subcommand or readiness check.
- **Heuristic caveat**: Kubernetes environments that define pod probes in cluster manifests may treat container-level `HEALTHCHECK` as defence-in-depth.

## SK047-R08

- **What**: Detects `ARG` or `ENV` instructions declaring secret-named variables (`SECRET`, `PASSWORD`, `PASSWD`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `CREDENTIALS`).
- **Why**: `ARG` and `ENV` values persist in image history and `docker inspect` metadata.
- **Fix**: Inject secrets at runtime or mount build-time credentials with BuildKit `RUN --mount=type=secret`.
- **Heuristic caveat**: Detection matches variable names and never echoes the variable value in reports.

## SK047-R09

- **What**: Detects Go or Rust binaries copied into a `FROM scratch` final stage when the builder stage does not enable static linking (`CGO_ENABLED=0` for Go, `-musl` or `+crt-static` for Rust).
- **Why**: Dynamically linked binaries fail to start in `scratch` because `/lib/ld-linux.so` and `libc` are absent.
- **Fix**: Set `CGO_ENABLED=0` for Go builds, target `*-unknown-linux-musl` or `+crt-static` for Rust, or use `gcr.io/distroless/cc-debian12:nonroot`.
- **Heuristic caveat**: Assumes standard `go build` or `cargo build` invocations in earlier stages.
