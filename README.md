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

The plugin runs `fswatch` in the background to monitor key Git files (`.git/index`, `.git/HEAD`, `.git/refs`), your `.gitignore` files, and the working directory. When a change is detected, it notifies the parent Zsh process over a pipe that ZLE watches, which triggers `zle reset-prompt` to redraw your prompt once ZLE is waiting for input. Sending the shell `SIGUSR1` also redraws the prompt, and `SIGUSR2` restarts the watcher.

In direct iTerm2 and Ghostty sessions, the plugin enables focus reporting while Zsh is editing a command. After a focus-out event, watcher updates wait until focus returns, then redraw once without changing the command being typed. This prevents background prompt updates from triggering iTerm2's new-output indicator. Focus reporting is disabled before running commands, during incremental history search, and on shell exit. Other terminals and sessions inside tmux or GNU Screen retain immediate updates.

Focus reporting supplies changes, not the initial focus state. The plugin initially assumes the terminal is focused, and focus changes while a foreground command is running are not tracked.

On repository or worktree changes, Git discovers the relevant `.gitignore` files in the checkout and its initialized submodules, including nested submodules. Ignored directories and unrelated nested repositories are skipped, keeping watcher startup from scanning dependency installations and other worktrees stored inside the checkout.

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

The lookup runs in the background, so it never delays a prompt. GitHub is asked once each time you enter a repository, not again as you move between its subdirectories; a branch switch or an upstream change looks up the newly selected remote, reusing answers already fetched during the visit. Leave the repository and come back to check again.

Limitations:

- Only github.com is checked. GitHub Enterprise hosts and SSH host aliases (such as `github-work:owner/repo`) are not.
- The remote checked is the one the branch tracks, not necessarily the one a push goes to. A push redirected by `branch.<name>.pushRemote`, `remote.pushDefault` or `remote.<name>.pushurl`, as in a fork workflow, is not checked.
- Without `gh` on `PATH`, the feature does nothing. When a lookup fails (offline, not signed in, rate-limited, or not found), nothing is shown and nothing is printed; `$_gpw_archived_status` holds `unknown`. To diagnose, run `gh api repos/OWNER/REPO --jq .archived`.
- A branch switch made outside the shell, such as from an editor, is picked up at the next prompt.

## Contributing

Contributions are welcome! The plugin is rigorously tested using a custom-built test suite in Rust. For more details on testing and development, please see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
