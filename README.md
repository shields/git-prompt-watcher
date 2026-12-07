# Git Prompt Watcher

[![CI](https://github.com/shields/git-prompt-watcher/actions/workflows/test.yaml/badge.svg)](https://github.com/shields/git-prompt-watcher/actions/workflows/test.yaml)

An oh-my-zsh plugin that automatically updates your prompt when git status changes, using `fswatch` to monitor repository files in real-time.

It solves the problem of slow shell prompts in large Git repositories by avoiding shell-based file system scanning. Instead, it uses a dedicated, high-performance file system watcher (`fswatch`) to instantly detect changes and refresh the prompt on demand.

## Features

- **Real-time Prompt Updates**: Your prompt refreshes instantly when you change branches, commit, or modify files.
- **Focus-Aware Updates**: In iTerm2 and Ghostty, changes while the prompt is unfocused queue a single redraw for when you return.
- **Efficient**: Uses `fswatch` for low-latency monitoring, avoiding slow shell commands in your prompt.
- **Git-Aware**: Respects your `.gitignore` files and automatically re-indexes when they change.
- **Stable**: Won't clutter your `jobs` output or leave orphaned processes behind.
- **Archived Repository Indicator** (opt-in): Tells your prompt when the GitHub repository your current branch tracks has been archived.
- **Heavily Tested**: A comprehensive test suite validates functionality in a real shell environment to guarantee reliability.

## Requirements

- **oh-my-zsh**
- **fswatch** (e.g., `brew install fswatch`)
- **setsid** or **perl** (Linux distributions usually include `setsid`, and macOS includes `perl`)
- A prompt that supports `zle reset-prompt` (like Starship, Powerlevel10k, etc.)
- macOS or Linux
- **gh**, the GitHub CLI, signed in (optional, for the archived repository indicator)

## Installation

1.  **Clone the repository:**

    ```bash
    git clone https://github.com/shields/git-prompt-watcher.git ~/.oh-my-zsh/custom/plugins/git-prompt-watcher
    ```

2.  **Add the plugin to your `.zshrc`:**

    ```zsh
    plugins=(... git-prompt-watcher)
    ```

3.  **Restart your shell.**

## How It Works

In an interactive shell, entering a repository starts a small helper process (`libexec/git-prompt-watcher-helper.zsh`, run with `zsh -f`) for that repository. The helper runs `fswatch` on key Git files (`.git/index`, `.git/HEAD`, `.git/refs`, and the refs of the Git directory that a linked worktree or submodule shares), your `.gitignore` files and global excludes file, and the whole working tree, and writes a line to a pipe for each batch of changes. ZLE watches that pipe and redraws the prompt with `zle reset-prompt` once it is waiting for input. Leaving the repository, exiting the shell, or replacing it with `exec`, stops the helper. Non-interactive shells start nothing.

The plugin never signals the shell and defines no traps. If `fswatch` fails, the helper prints the error once above the prompt and stops; the next repository you enter starts a new one. With job control off (`unsetopt monitor`), Ctrl-C reaches the helper too, which carries on.

In direct iTerm2 and Ghostty sessions, the plugin enables focus reporting while Zsh is editing a command. After a focus-out event, watcher updates wait until focus returns, then redraw once without changing the command being typed. This prevents background prompt updates from triggering iTerm2's new-output indicator. Focus reporting is disabled before running commands, during incremental history search, and on shell exit. Other terminals and sessions inside tmux or GNU Screen retain immediate updates.

Focus reporting supplies changes, not the initial focus state. The plugin initially assumes the terminal is focused, and focus changes while a foreground command is running are not tracked.

For each repository, Git discovers the relevant `.gitignore` files in the checkout and its initialized submodules, including nested submodules. Ignored directories and unrelated nested repositories are skipped, keeping watcher startup from scanning dependency installations and other worktrees stored inside the checkout. `fswatch` does not watch what Git ignores, or Git's object store and logs, and a change only to ignored files does not redraw the prompt. An ignored directory that appears while you work, such as a first `node_modules` or `target`, is excluded by restarting `fswatch`, as is everything when an ignore file changes.

On Linux, `fswatch` uses inotify, which needs a watch for each directory in the working tree that Git does not ignore. A very large checkout can exceed the limit `fs.inotify.max_user_watches` sets for all of a user's programs together.

## Interface

These are the plugin's supported interfaces. Every function and variable named `_gpw_*` is private and may change in any release.

- `git-prompt-watcher_plugin_unload`, following the [Zsh Plugin Standard](https://wiki.zshell.dev/community/zsh_plugin_standard#unload-function): stops the helper and undoes everything loading the plugin did, removing its hooks, widgets, key bindings, functions and variables, and unsetting `GIT_PROMPT_WATCHER_ARCHIVED`.
- Sourcing the plugin again, for example from a `.zshrc` that is sourced twice, unloads the copy already loaded first, so it never runs twice.
- `zstyle ':git-prompt-watcher:archived' enabled yes` and the exported `GIT_PROMPT_WATCHER_ARCHIVED`, described below. A change to the zstyle takes effect at the next prompt.

Earlier versions redrew the prompt on `SIGUSR1` and restarted the watcher on `SIGUSR2`. The plugin handles neither any more, so a shell that receives one is terminated, as it would be without the plugin.

## Archived Repository Indicator

The plugin can tell your prompt when the current branch's GitHub remote is archived, before a push fails to tell you. It is off by default; turn it on in your `.zshrc`:

```zsh
zstyle ':git-prompt-watcher:archived' enabled yes
```

The remote checked is the one the current branch tracks (`branch.<name>.remote`), or `origin` for a detached HEAD or a branch without an upstream. When that remote is a repository on github.com, the plugin asks GitHub through `gh api` whether it is archived. While it is, the plugin exports `GIT_PROMPT_WATCHER_ARCHIVED` set to the remote's name and redraws the prompt; otherwise the variable is unset.

Your prompt decides how to show it. With Starship, add `${env_var.GIT_PROMPT_WATCHER_ARCHIVED}` to `format` in `~/.config/starship.toml`, and:

```toml
[env_var.GIT_PROMPT_WATCHER_ARCHIVED]
format = "[archived ($env_value)]($style) "
style = "bold yellow"
```

With a plain Zsh prompt, `setopt prompt_subst` and include `${GIT_PROMPT_WATCHER_ARCHIVED:+archived }` in `PROMPT`.

The helper runs the lookup, so it never delays a prompt. GitHub is asked once each time you enter a repository, not again as you move between its subdirectories; a branch switch or an upstream change, including one made outside the shell, looks up the newly selected remote, reusing answers already fetched during the visit. Leave the repository and come back to check again.

Limitations:

- Only github.com is checked. GitHub Enterprise hosts and SSH host aliases (such as `github-work:owner/repo`) are not.
- The remote checked is the one the branch tracks, not necessarily the one a push goes to. A push redirected by `branch.<name>.pushRemote`, `remote.pushDefault` or `remote.<name>.pushurl`, as in a fork workflow, is not checked.
- Without `gh` on `PATH`, the feature does nothing. When a lookup fails (offline, not signed in, rate-limited, or not found), nothing is shown and nothing is printed. To diagnose, run `gh api repos/OWNER/REPO --jq .archived`.

## Contributing

Contributions are welcome! The plugin is rigorously tested using a custom-built test suite in Rust. For more details on testing and development, please see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
