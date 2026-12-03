# CLI and Library Usage

`dockerfile-hardening` (`dockharden`) audits and rewrites `Dockerfile` definitions for Go, Rust, JVM, and .NET projects without network access, environment reads, or a running Docker daemon.

## Subcommands

### `audit`

```sh
dockharden audit <Dockerfile> [--lang auto|go|rust|jvm|dotnet] [--base distroless|alpine|chiseled] [--format json|md]
```

Audits `<Dockerfile>` against rules `SK047-R01` through `SK047-R09` and checks whether a non-empty `.dockerignore` file exists in the same directory.

- `--lang`: Target ecosystem (`auto`, `go`, `rust`, `jvm`, `dotnet`). Defaults to `auto`.
- `--base`: Runtime base family for the suggested rewrite (`distroless`, `alpine`, `chiseled`). Defaults to `distroless`.
- `--format`: Output format (`json` or `md`). Defaults to `md`.

### `rewrite`

```sh
dockharden rewrite <Dockerfile> --lang <go|rust|jvm|dotnet> [--base distroless|alpine|chiseled] [--out -|<path>] [--format json|md]
```

Generates a hardened multi-stage `Dockerfile` tailored to `--lang`, preserving `EXPOSE`, `ENTRYPOINT`, and `CMD` instructions from the original `Dockerfile`.

- `--lang`: Required language (`go`, `rust`, `jvm`, `dotnet`, or `auto`).
- `--base`: Runtime base image family (`distroless`, `alpine`, `chiseled`). Defaults to `distroless`.
- `--out`: Output path, or `-` for standard output (default `-`).
- `--format`: Optional wrapper (`json` or `md`). When omitted, prints the raw `Dockerfile`.

### `rules`

```sh
dockharden rules [--format json|md]
```

Prints the catalog of all 9 rules (`SK047-R01` through `SK047-R09`), their severities, and Lite tier inclusion.

## Exit codes

| Exit code | Condition |
| --- | --- |
| `0` | `audit` found 0 issues, or `rewrite` / `rules` completed cleanly. |
| `1` | `audit` found one or more rule violations. |
| `2` | Invalid arguments, unreadable file, empty `Dockerfile`, or missing `FROM` instruction. |
