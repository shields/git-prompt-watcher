# Benchmarks

Run from the project root with Python 3, Zsh, Git, and fswatch on `PATH`;
`just bench` runs both benchmarks with default settings. Both are
warm-filesystem measurements of the plugin's synchronous overhead, timed with
Zsh's `EPOCHREALTIME`; they exclude prompt rendering, user shell configuration,
and other plugins. They are diagnostic benchmarks without timing pass/fail
thresholds: run again to check variability, avoid concurrent builds or tests
while benchmarking, and keep output JSON outside version control.

The plugin starts a watcher only in an interactive shell with zle, so each
sample runs in `zsh -f -i -c` attached to a pseudo-terminal (`ptyshell.py`),
which sources a benchmark script. The shell has no prompt and reads no
configuration files. In a repository the synchronous cost is repository
detection plus starting the helper process and reading its first line (`pid
PID`). Everything after that line, including fswatch, the ignore filter, and any
archived-remote lookup, happens asynchronously in the helper and is not
measured. Samples that would hide a failure are rejected: whenever a repository
applies, the helper must be running and, outside the timer, must report that it
started fswatch without an error; none may run otherwise, the plugin must print
no message on the terminal, and no `gpw.*` directory may remain in `TMPDIR`
after the shell exits. The driver sets `TMPDIR` to the fixture
directory, where the helper creates its `gpw.*` directory, so a leftover is
detected and removed with the fixture.

## Worktree switching

```sh
just bench-worktree
python3 benchmarks/worktree-switch.py --ignored-files 0 1000 10000 50000 --profile --output /tmp/gpw-synthetic.json
python3 benchmarks/worktree-switch.py --worktrees /path/to/main /path/to/linked-worktree --profile --output /tmp/gpw-existing.json
```

The default creates two temporary linked worktrees for each of three sizes:
0, 1,000, and 10,000 ignored dependency files per worktree. Each package has ten
files and one additional `.gitignore`. Existing worktrees are read without
changing their files or Git metadata; their normal Git configuration applies.
Synthetic fixtures use isolated Git configuration. Fixtures, helper and
fswatch processes, and helper temporary files are cleaned up after each run.

Each mode runs in a fresh interactive `zsh -f -i`, changes to the first worktree, and then
alternates between the two destinations. The default is two warmup round trips
and ten measured round trips (20 individual `cd` samples). Timing uses Zsh's
`EPOCHREALTIME` around `builtin cd`, including synchronous `chpwd` hooks: the
repository check, stopping the previous helper and waiting for it to exit, and
starting the new one. Shell startup, plugin sourcing, validation, and final
cleanup are outside the timer. After each change the benchmark checks that the
helper has a live PID and was replaced only when expected, and waits for a new
helper to report that fswatch started, so the next change finds a settled helper.

| Mode | What it measures |
| --- | --- |
| `off` | Plain `cd` without the plugin. |
| `on` | Worktree switches with the unmodified plugin and real helper and fswatch processes. |
| `same-worktree` | Repeated `cd` to the first directory with the plugin loaded, exercising repository detection without a helper restart. |
| `profile` | Optional separate instrumented run, reporting `chpwd` (the whole hook), `start`, and `stop`. |

The report shows the median, nearest-rank p95, and maximum in milliseconds per
`cd`. Existing-worktree runs also show medians by destination, since entering a
main checkout containing other worktrees can cost more than entering a linked
worktree. `--output` saves environment metadata, the SHA-256 of the plugin and
of its helper, all samples, destination summaries, and optional profiling traces
as JSON. It writes after
each mode so completed measurements survive a later timeout. Use `--plugin` to
compare another plugin file (its `libexec/` helper is found next to it), and
`--iterations`, `--warmup`, or `--timeout` to adjust the run.

For a before/after comparison, check out the original revision in a separate
directory, for example with `git worktree add`, and run once with `--plugin
/path/to/original/git-prompt-watcher.plugin.zsh`, then run the same arguments
with the current plugin. Both need the helper process, so a revision from before
it existed cannot be measured.

Profile timings are separate from the uninstrumented `on` measurements.
`chpwd` includes `start`, which includes `stop`; the components are nested and
must not be added together. `chpwd` minus `start` is repository detection,
including its one `git rev-parse`, which cannot be timed on its own because the
plugin calls it as `command git`. Commands with the same label are summed
within each switch before calculating their median.

The measurements exclude worktree creation or checkout. The modes run
sequentially in the listed order.

## Shell startup

```sh
just bench-startup
python3 benchmarks/startup.py --ignored-files 0 10000 --profile --output /tmp/gpw-startup.json
python3 benchmarks/startup.py --repos /path/to/repo /path/to/another --profile
```

This measures what the plugin adds to shell startup: the repository check that
runs when the plugin is sourced and, inside a repository, the synchronous helper
start. Every sample is a fresh interactive `zsh -f -i` that changes to the start directory,
sources the plugin once, and exits. The timer wraps only `source`; shell startup,
validation, and exit cleanup are outside it. The first two scenarios start in an
empty temporary directory outside any repository, once plainly and once with
`GIT_DIR` pointing at a repository, which makes Git find that repository even
though no `.git` exists above the start directory. The default synthetic
scenarios then start in the root of a repository with 0, 1,000, or 10,000
ignored dependency files laid out like the worktree fixtures, with isolated Git
configuration; for the smallest size they also start four directories below the
root and in a linked worktree, whose `.git` is a file rather than a directory.
`--repos` starts in existing repositories instead, without changing their files
or Git metadata; their normal Git configuration applies, and `GIT_DIR` points at
the first of them. After each sample the benchmark checks that a helper is
running whenever a repository applies, has reported that fswatch started, and
that none was started otherwise, so a detection regression fails the run rather
than looking fast. The default is 3
warmup and 30 measured shells per scenario.

| Mode | What it measures |
| --- | --- |
| `on` | Sourcing the unmodified plugin, with a real helper start inside repositories. |
| `profile` | Optional separate run that also times the one `git rev-parse --absolute-git-dir` the plugin runs at startup, reported as `git-rev-parse` with its call count. |

The report shows the median, nearest-rank p95, and maximum in milliseconds per
startup. The profile component is measured by running that command in the same
directory just before sourcing, because the plugin calls git as `command git`
and its functions first run while it is being sourced, so neither can be
wrapped; it is not part of the uninstrumented `on` total. The helper's own
commands run in its separate shell and are not instrumented; starting it is most
of the gap between the total and the component. Use `--plugin` to
compare another plugin file (its `libexec/` helper is found next to it), and
`--iterations`, `--warmup`, or `--timeout` to adjust the run. `--output` saves
environment metadata, the SHA-256 of the plugin and of its helper, all samples
with their components, and the summaries as JSON, written after each mode.
