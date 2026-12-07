# Sourced by startup.py into an interactive `zsh -f -i -c` running on a pty, once
# per sample; only an interactive shell with zle starts a watcher. The timer
# covers only sourcing the plugin, so shell startup and exit are excluded.
# Copyright 2026 Michael Shields. Licensed under the Apache License, Version 2.0.
emulate -R zsh
zmodload zsh/datetime
setopt NO_MONITOR

plugin=$1
mode=$2
directory=$3
expect_watcher=$4
trace_file=$5
result_file=$6

builtin cd -- "$directory" || exit 1

# Waits for the helper to report that fswatch started, the last of its startup
# work, and fails on an error or when the helper ends first.
_bench_await_fswatch() {
    # Starting the helper can already have read further than its first line.
    local line pending=$_gpw_buffer
    while :; do
        if [[ $pending == *$'\n'* ]]; then
            line=${pending%%$'\n'*} pending=${pending#*$'\n'}
        else
            IFS= read -r -t 10 -u $_gpw_helper_fd line || break
            line=$pending$line pending=""
        fi
        case $line in
            fswatch\ *) return 0 ;;
            error\ *)
                print -u2 -- "benchmark: helper reported: ${line#error }"
                return 1
                ;;
        esac
    done
    print -u2 -- 'benchmark: helper did not report that fswatch started'
    return 1
}

if [[ $mode == profile ]]; then
    _bench_timed() {
        local label=$1
        shift
        local -F 9 bench_started=$EPOCHREALTIME
        "$@"
        local bench_rc=$?
        local -F 9 bench_elapsed=$(( EPOCHREALTIME - bench_started ))
        printf '%s\t%.9f\n' "$label" "$bench_elapsed" >> "$trace_file"
        return $bench_rc
    }
    # The plugin's functions first run while it is being sourced, and it calls
    # git as `command git`, so neither can be wrapped. The one git command it
    # runs at startup is timed separately here, before sourcing, in the same
    # directory. The helper runs its own commands in its own shell and is not
    # instrumented; starting it is most of the gap between the total and this
    # component.
    if (( expect_watcher )); then
        _bench_timed git-rev-parse command git rev-parse --absolute-git-dir >/dev/null
    fi
fi

typeset -F 9 started=$EPOCHREALTIME
source "$plugin" || exit 1
typeset -F 9 elapsed=$(( EPOCHREALTIME - started ))

# Check outside the timer: a failed start must not look fast.
if (( expect_watcher )); then
    if [[ -z $_gpw_helper_pid ]] || ! kill -0 "$_gpw_helper_pid" 2>/dev/null; then
        print -u2 -- 'benchmark: helper failed to start'
        exit 1
    fi
    _bench_await_fswatch || exit 1
elif [[ -n $_gpw_helper_pid ]]; then
    print -u2 -- 'benchmark: helper started outside a repository'
    exit 1
fi

printf '%.9f\n' "$elapsed" >> "$result_file"

# Normal shell exit runs the plugin's cleanup hook, which stops the helper and
# removes its temporary directory; it is outside the timer.
