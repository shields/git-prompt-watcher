# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# Testing and Quality Requirements

Always run all tests and all linters after making changes. Ensure 100% pass rate before considering any task complete.

Test command:

- `just ci`

All tests and lints must pass without exception.

# Project Overview

Git Prompt Watcher is a **zsh plugin** (oh-my-zsh compatible) that provides real-time git status monitoring for shell prompts. The project uses **Rust for comprehensive testing infrastructure** while the core plugin is implemented in **zsh**.

Key characteristics:

- Core functionality: `git-prompt-watcher.plugin.zsh`
- Test suite: `tests/git_prompt_watcher_tests.rs`
- Uses `fswatch` for file system monitoring; the reader asks the shell for redraws over a pipe watched with `zle -F`, and the shell also accepts POSIX signals (`SIGUSR1`, `SIGUSR2`) from outside
- Production-quality security testing including command injection prevention

# Development Commands

## Primary Workflow

```bash
just ci              # Full CI pipeline (lint + check + test-verbose)
just test            # Run the Rust test suite
just test-one <name> # Run specific test by name
just fix             # Auto-fix formatting and clippy issues
```

## Testing Commands

```bash
just test            # Basic test run
just test-verbose    # Tests with full output
```

## Code Quality

```bash
just lint            # Aggressive linting with clippy
just lint-aggressive # Even more strict linting (may be too restrictive)
just fmt             # Format code
just check           # Check code compilation
```

## Build and Clean

```bash
just build           # Debug build
just build-release   # Release build
just clean           # Clean build artifacts (cargo clean)
```

# Architecture and Code Structure

## Core Plugin Logic (`git-prompt-watcher.plugin.zsh`)

- **Watcher lifecycle**: `_start_git_watcher()`, `_stop_git_watcher()`, `_check_git_repo_change()` (restarts the watcher on directory/repo changes)
- **Signal handling**: `SIGUSR1` for prompt updates, `SIGUSR2` for watcher restarts (`TRAPUSR1`/`TRAPUSR2`). The plugin never sends the shell a signal that can arrive while zle draws: zsh runs a trap as soon as its signal arrives whenever it is not queueing signals, and a `reset-prompt` from inside a redraw loses output or crashes the shell. The reader writes to a non-blocking FIFO opened with the shell's first watcher (`_gpw_notify_fd`), and `TRAPUSR1`/`TRAPUSR2` only write a request there (`TRAPUSR2` also sets `_gpw_restart_pending`); where there is no FIFO, before the first watcher and without zle, they act directly. The FIFO's `zle -F` handler restarts the watcher if asked and redraws through `_gpw_redraw`, which signals the shell synchronously so that `TRAPUSR1` sees `WIDGET`; the plugin signals the shell only from code that runs while zle waits for input. The `precmd` hook `_gpw_notify_drain` discards the requests made while a command ran, which the prompt about to be drawn satisfies, and leaves a pending restart to the handler. It also gives the watcher a new pipe when the descriptor was closed: on macOS zle watches descriptors with `select`, which fails for a closed one, and then calls no handler until the next key. zsh 5.9 also crashes when a trap runs while a line-init or line-finish hook makes a nested `zle` call, as `add-zle-hook-widget` does, and the plugin installs such hooks for focus reporting. Test shells do not inherit `TERM_PROGRAM`, `TMUX` or `STY`, so focus reporting is on only in the tests that set them
- **Git detection**: Monitors `.git/index`, `.git/HEAD`, `.git/refs`, `.git/info/exclude`, working directory
- **Gitignore integration**: Respects ignore patterns, restarts watcher when `.gitignore` changes
- **Process management**: Clean job control (`&!`) and cleanup via `zshexit_functions`; after a terminating signal, the reader subprocess reaps fswatch. A subshell that calls `exit` runs the shell's exit hooks, so background subshells clear them or never call `exit`. zsh does not restart a write that a signal interrupts, so a child exiting while zle draws the prompt loses it: the plugin reaps what it kills before returning (`_gpw_reap`), and the archived lookup job outlives its answer until the handler acknowledges it with `SIGUSR1`
- **Archived remote lookup** (opt-in via `zstyle ':git-prompt-watcher:archived' enabled yes`): a `precmd` hook (`_gpw_archived_poll`) compares a fork-free signature of HEAD and the Git configuration files' metadata, and on a change runs `_gpw_archived_job` in a process substitution watched with `zle -F`. The job resolves the branch's remote and runs `gh api`; the handler exports `GIT_PROMPT_WATCHER_ARCHIVED` and redraws through `_gpw_redraw`. Fd handlers are never added or removed from signal traps; zsh documents removing one from a trap as unpredictable

## Test Infrastructure (`tests/git_prompt_watcher_tests.rs`)

Uses modern Rust testing with these key dependencies:

- **expectrl**: Shell interaction testing (Rust pexpect equivalent)
- **git2**: Git repository manipulation
- **sysinfo**: Process monitoring and management
- **nix**: POSIX signal handling
- **tempfile**: Isolated test environments

## Test Categories

1. **Plugin lifecycle**: Loading, fswatch management, process cleanup
2. **File monitoring**: Change detection, gitignore respect, watcher restarts
3. **Git operations**: Staging, commits, branch switches, repository changes
4. **Security**: Command injection prevention, malicious gitignore handling, malicious remote URLs and remote names
5. **Signal delivery**: Prompt update mechanisms, signal handling safety
6. **Archived remote lookup**: A stub `gh` on `PATH` answers by repository name, so no test reaches the network

# Security Considerations

The codebase includes extensive security testing:

- Command injection prevention in gitignore pattern processing
- Safe signal handling to prevent shell interference
- Malicious input validation (particularly in gitignore files)
- Process isolation and cleanup to prevent resource leaks

When modifying the plugin, always test security scenarios with malicious input patterns.

# Dependencies and External Tools

## Runtime Dependencies

- **fswatch**: File system monitoring (install via `brew install fswatch`)
- **zsh/oh-my-zsh**: Shell framework
- **git**: Version control system
- **Starship** (optional): Modern shell prompt
- **gh** (optional): GitHub CLI, for the archived remote lookup

## Development Dependencies (Rust)

All managed via Cargo:

- Testing: `expectrl`, `tempfile`
- Git operations: `git2`
- System interaction: `sysinfo`, `nix`, `tokio`
- Utilities: `anyhow`, `log`, `env_logger`

# Important Notes

- Tests run in **parallel** (via `#[tokio::test]`); each spawns its own isolated zsh child process and signals only that child
- The project has **no main Rust application code** - only comprehensive test infrastructure
- Plugin is designed for **oh-my-zsh compatibility** but may work with other zsh frameworks
- File system monitoring focuses on **git metadata** and **working directory changes** while respecting gitignore
- All prompt updates are **event-driven** to avoid polling and minimize system impact
