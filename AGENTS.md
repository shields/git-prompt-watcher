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
- Uses `fswatch` for file system monitoring, run by a per-repository helper process that the shell reads through a `zle -F` handler; nothing signals the shell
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

## Environment and CI

- On Linux the test binary links Homebrew's libgit2, which is outside the loader's default path; the justfile adds Homebrew's `lib` to `LD_LIBRARY_PATH`. Run tests through `just` or `make`; a bare `cargo test` there needs `LD_LIBRARY_PATH="$HOMEBREW_PREFIX/lib"`
- Linux CI runs `make docker-ci`, which builds `tests/Dockerfile` with Debian's fswatch 1.14 (Homebrew's is newer) and copies in only the files it lists: a new file or directory the plugin loads needs a `COPY` line there. Reproduce a Linux-only CI failure with `make docker-ci`
- fswatch versions differ in which events they report and under which names, so tests wait for an effect (a redraw, a prompt) and never assert an exact number or order of events

## Build and Clean

```bash
just build           # Debug build
just build-release   # Release build
just clean           # Clean build artifacts (cargo clean)
```

# Architecture and Code Structure

## Core Plugin Logic (`git-prompt-watcher.plugin.zsh`, `libexec/git-prompt-watcher-helper.zsh`)

- **Public interface**: `git-prompt-watcher_plugin_unload` (Zsh Plugin Standard), re-sourcing (which unloads the loaded copy first), the `':git-prompt-watcher:archived' enabled` zstyle and the exported `GIT_PROMPT_WATCHER_ARCHIVED`, all described in the README. Everything named `_gpw_*` is private: only the plugin, its tests and its benchmarks use it. Anything another project needs from the plugin becomes a documented public interface with a name that has no `_` prefix
- **No signals, no traps**: the plugin defines no traps and nothing signals the shell. zsh runs a trap as soon as its signal arrives whenever it is not queueing signals, including while zle draws the prompt, and a `reset-prompt` from there loses output or crashes zsh 5.9; zsh 5.9 also crashes when a trap runs while a line-init or line-finish hook makes a nested `zle` call, as `add-zle-hook-widget` does for focus reporting. Work that must happen while the shell is idle goes through the `zle -F -w` handler `_gpw_on_output`, which runs only while zle waits for input and, being a widget, can redraw. After its first run `$LASTWIDGET` names the handler itself, so it keeps the last widget before it in `_gpw_last_widget` to avoid redrawing over a completion list or search; each run of the handler still breaks a widget that continues from the previous one, such as `up-line-or-beginning-search`
- **Helper process**: only an interactive shell with zle starts one, for each repository it enters, from the chpwd hook `_gpw_chpwd` (and from `precmd` when the archived zstyle has changed): `sysopen -r -o cloexec -u fd <(exec zsh -f -- helper $$ FLAG)`, reading the `pid PID` line synchronously with `sysread`, which unlike `read -t` a signal the user traps does not cut short. Opening the pipe through its `/dev/fd` name makes it close-on-exec, which `exec {fd}<` does not, so a program the shell execs (keeping its PID) does not inherit it. The shell records the pipe's device and inode (`zstat -f`) and never reads, closes or drops the handler of a descriptor that no longer matches them, since code outside the plugin can close it and its number can then name another file. Being a fresh `zsh -f`, the helper inherits none of the user's options, traps, functions or hooks. With the shell's `MONITOR` option off it shares the shell's process group, so it ignores SIGINT, SIGQUIT and SIGTSTP, with `POSIX_TRAPS` so that its command substitutions do too (setting `MONITOR` in the shell to give it a group of its own would overwrite zsh's record of the terminal's original process group). fswatch handles SIGINT even when it is ignored, and on macOS its handler can deadlock with fswatch's own start (both take the monitor's mutex), leaving it running but reporting nothing, so the helper starts fswatch in a process group of its own, through `setsid` where it is installed (Linux) or else `perl`'s `setpgrp` (macOS has no setsid); both exec it in place, keeping its PID, and with neither installed the helper reports an error and stops. fswatch ends with status 0 only when a signal asks it to, and the helper then starts it again, at most once a second; it does the same when fswatch's standard error, read under `LC_ALL=C`, says inotify's queue overflowed, as a large checkout makes it do, since a start rescans the tree. Any other exit is an error, reported with fswatch's last line before its status code, and a missing fswatch is reported as such. The helper catches SIGPIPE rather than ignoring it, since an ignored signal would stay ignored in fswatch, which must die when the helper does. It owns fswatch (its child), run with `-r`, without which inotify sees only the top directory, and with a filter of anchored, escaped extended regular expressions (`-e ^…(/|$)` lines; fswatch skips a line without the `-`/`+` prefix and exits on an expression it cannot compile, and libstdc++ rejects an escaped `}`) that excludes what Git ignores and the objects, logs, Git LFS store, other worktrees and FSMonitor daemon cookies (one per `git status`, which a redraw would repeat) of Git directories, with inclusions, which win, for ignore files inside ignored directories (a linked worktree's own Git directory, inside the shared one's `worktrees`, is let through by leaving `worktrees` out of the shared directory's exclusion, since an inclusion would also let in its own noise). After each batch it asks `git check-ignore` about the work-tree paths, outside Git directories and submodules: a batch only of ignored paths redraws nothing, and an ignored directory among them restarts fswatch so that the filter excludes it, as a build or package manager creates; every restart redraws, since nothing is watched meanwhile and the queued batches are discarded. After `read -t` wakes it, the helper takes what else fswatch has written in one `sysread` and splits it, because zsh's `read` takes a byte at a time from a FIFO, too slow for a checkout's burst of lines; a restart discards the rest of what the old fswatch wrote. `ere_quote` turns a newline in a path into `[^/]`, as fswatch reads one expression per line. It rebuilds the filter and restarts fswatch when an ignore file's metadata changes (fswatch 1.14, as in Debian, reports events on one watched file under another's name), discarding the batches the old one had queued (fswatch can write the batches of one change back to back, and each would restart it again), ignores batches that only touch Git's `*.lock` files (a prompt's `git status` creates one, and a redraw for it would loop), asks fswatch only for change events (fswatch 1.14 reports opening a file, which the helper does after every batch), runs the archived lookup, and writes `fswatch PID`, `redraw`, `archived STATUS GENERATION [REMOTE]` and `error MESSAGE` lines. It contains no process substitutions: one started from the helper stops on SIGTTOU or SIGTTIN when the shell runs the helper from its terminal. It runs from the top of the work tree, so a directory the shell was in cannot disappear from under it. It waits with `read -t`, which a trapped signal interrupts (`zselect` and `sysread -t` run out their timeout), and polls every 0.1 s while a lookup runs, because gh's exit does not wake it. Its slow git calls run as background jobs that it waits for, so that SIGTERM ends the wait at once, which a command substitution would delay until git returned
- **Process lifetime**: the shell's only child from the plugin is the helper. zsh does not restart a write that a signal interrupts, so a child exiting while zle draws the prompt loses it to SIGCHLD: `_gpw_stop` sends SIGTERM, reads the pipe to end of file and spins on `kill -0` until zsh has reaped the helper before it returns. The helper kills fswatch and gh and removes its temporary directory on SIGTERM, when fswatch fails, and when it finds the shell gone or its end of the pipe closed (checked once a second: the write end of a pipe selects as readable once no reader is left, on Linux and macOS alike), which covers a shell killed by a signal, where no exit hook runs, and one that execs another program. An error line is printed above the prompt after `zle -I`, because a redraw erases a `zle -M` message. `precmd` reads output that arrived during a command without redrawing, splitting it in one step because a long command leaves thousands of lines and cutting them off one at a time is quadratic; a closed or failed descriptor tears the helper down, which on macOS (where zle uses `select`, and a closed descriptor stops every handler until the next key) happens at the next prompt
- **Plugin functions**: the entry points that do real work (`_gpw_chpwd`, `_gpw_precmd`, `_gpw_on_output`, `_gpw_start`, `_gpw_stop` and the unload function) start with `emulate -L zsh; trap - ZERR`, so the user's options and ZERR trap do not apply inside them or what they call; `LOCAL_TRAPS` restores the trap on return. The top level of the plugin runs under the user's options, so it avoids syntax they change, such as `$+functions[name]` under `KSH_ARRAYS`. zsh runs chpwd and zshexit hooks in subshells too, so those hooks check `ZSH_SUBSHELL`
- **Git detection**: Monitors `.git/index`, `.git/HEAD`, `.git/refs`, `info/exclude` (of the shared Git directory in a linked worktree), the global excludes file (`core.excludesFile` from any configuration scope, a configured file created later being seen at the next batch; when that is unset, `$XDG_CONFIG_HOME/git/ignore`, or its directory until it exists), the whole work tree (which includes the rest of `.git` in an ordinary repository), and with the archived lookup on, the Git configuration files. A Git directory outside the work tree (a linked worktree's, a submodule's, a separate one) is watched whole, which covers the state of a merge, rebase or cherry-pick; a linked worktree also watches the shared directory's `refs`, `packed-refs` and `reftable`, which fetch, push and pack-refs change
- **Archived remote lookup** (opt-in via `zstyle ':git-prompt-watcher:archived' enabled yes`): after each batch the helper compares a signature of HEAD and the Git configuration files' metadata, and on a change resolves the branch's remote and runs `gh api` in the background, caching answers for the visit. The handler exports `GIT_PROMPT_WATCHER_ARCHIVED` and redraws when it changes
- Test shells do not inherit `TERM_PROGRAM`, `TMUX` or `STY`, so focus reporting is on only in the tests that set them

## Test Infrastructure (`tests/git_prompt_watcher_tests.rs`)

Uses modern Rust testing with these key dependencies:

- **expectrl**: Shell interaction testing (Rust pexpect equivalent)
- **git2**: Git repository manipulation
- **sysinfo**: Process monitoring and management
- **nix**: POSIX signals for process control in tests
- **tempfile**: Isolated test environments

## Test Categories

1. **Plugin lifecycle**: Loading, fswatch management, process cleanup
2. **File monitoring**: Change detection, gitignore respect, watcher restarts
3. **Git operations**: Staging, commits, branch switches, repository changes
4. **Security**: Command injection prevention, malicious gitignore handling, malicious remote URLs and remote names
5. **Prompt updates**: Redraw delivery, focus deferral, the plugin's public interface
6. **Archived remote lookup**: A stub `gh` on `PATH` answers by repository name, so no test reaches the network

# Security Considerations

The codebase includes extensive security testing:

- Command injection prevention in gitignore pattern processing
- No signals or traps that could interfere with the shell
- Malicious input validation (particularly in gitignore files)
- Process isolation and cleanup to prevent resource leaks

When modifying the plugin, always test security scenarios with malicious input patterns.

# Dependencies and External Tools

## Runtime Dependencies

- **fswatch**: File system monitoring (install via `brew install fswatch`)
- **setsid** or **perl**: gives fswatch a process group of its own (usually util-linux's `setsid` on Linux, `/usr/bin/perl` on macOS); the helper does not start without one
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

- Tests run in **parallel** (via `#[tokio::test]`); each spawns its own isolated zsh child process and signals only processes it started
- The project has **no main Rust application code** - only comprehensive test infrastructure
- Plugin is designed for **oh-my-zsh compatibility** but may work with other zsh frameworks
- File system monitoring focuses on **git metadata** and **working directory changes** while respecting gitignore
- All prompt updates are **event-driven** to avoid polling and minimize system impact
