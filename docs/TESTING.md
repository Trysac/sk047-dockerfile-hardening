# Testing

## Test Suite

Tests are located in `tests/` for integration and `src/` for unit tests. Fixtures are kept in `tests/fixtures/`.

- **Unit Tests**: `src/parser.rs` and `src/rules.rs` contain tests for basic logic like line continuation, instruction parsing, and individual rule checkers.
- **Integration Tests**: `tests/integration.rs` runs the public API against full `Dockerfile` files, asserting the output report and suggested rewrite content.
- **Rule Validation**: Every rule (SK047-R01 through SK047-R09) has at least one positive test case (triggering the finding) and one negative test case (clean) in `tests/rules.rs`.
- **Cli Tests**: `tests/cli.rs` verifies that the `audit`, `rewrite`, and `rules` commands return the correct exit codes (0, 1, 2) and formats (JSON, Markdown).