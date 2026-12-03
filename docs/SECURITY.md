# Security & Threat Model

## Threat Model

`dockerfile-hardening` processes untrusted `Dockerfile` files in local or CI environments.

- **Defended**: 
    - **No execution**: Analysed `Dockerfile` instructions are parsed as plain text and never executed.
    - **No network/daemon**: Neither the Rust CLI nor the scripts contact registries, networks, or the Docker daemon.
    - **Bounded resources**: Input is capped at `MAX_DOCKERFILE_BYTES` (512 KiB) and `MAX_INSTRUCTIONS` (4096).
    - **Secret redaction**: SK047-R08 reports variable names only; secret values are never echoed.

- **Not defended**:
    - File system access: The tool performs standard I/O for reading input and writing output files provided by the user.