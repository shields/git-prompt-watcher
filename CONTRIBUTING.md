# Contributing to Git Prompt Watcher

Contributions are welcome! This document provides details on the development and testing environment to help you get started.

## Development Workflow

The project uses `just` as a command runner. Here are the primary commands:

- `just ci`: Run all tests with aggressive linting (recommended before submitting a PR).
- `just test`: Run the Rust test suite.
- `just fmt`: Format the codebase.
- `just lint`: Run the linter.
- `just bench`: Run all benchmarks; `just bench-worktree` and `just bench-startup` run one. See the [benchmark documentation](benchmarks/README.md).

## Testing

The project includes a comprehensive test suite that validates the `zsh` plugin's functionality in a real shell environment.

### Rust Test Suite

The main test suite is implemented in **Rust** using the `cargo test` framework. It provides a robust and reliable way to test the shell script's behavior.

- **Comprehensive tests** covering shell behavior and worktree-aware ignore discovery.
- **Real shell interaction** using `expectrl` (a Rust equivalent of `pexpect`).
- **Git operations** with the `git2` crate for repository management.
- **Process management** using the `sysinfo` crate for `fswatch` monitoring.
- **Process control** with the `nix` crate, for killing shells and watchers the way terminals and users do.
- **Security testing**, including malicious `.gitignore` pattern validation.
- **Starship integration** with custom configuration for prompt testing.
- **Isolated environments** with temporary directories and automatic cleanup.

**Key test categories:**

- Plugin loading and `fswatch` lifecycle management.
- File change detection and monitoring.
- Git operations (staging, commits, branch switches, `.gitignore` changes).
- Repository navigation and watcher persistence.
- Shell job management and process cleanup.
- Prompt update delivery, focus deferral, and the public unload interface.
- Security resilience against command injection attacks.
- The archived repository lookup, against a stub `gh` that answers without network access.

To run the Rust tests:

```bash
just test
```

### Docker CI

The project includes a fully reproducible Docker CI setup to ensure consistency.

- **Reproducible builds**: Uses Debian snapshot archives with specific timestamps.
- **Pinned tools**: `just`, `starship`, and `uv` are installed at exact versions.
- **Complete toolchain**: Includes Rust, cargo, `just`, `starship`, and all testing dependencies.

When updating the base image in `tests/Dockerfile`, refresh the Debian and
Debian security snapshot timestamps to at least the image's build date. An older
snapshot can lack development packages matching libraries already installed in
the image, causing conflicts between OpenSSL development and runtime packages.
Keep both snapshot timestamps pinned and verify the updated combination with
`just docker-ci`.

To run the full CI suite inside Docker:

```bash
just docker-ci
```
