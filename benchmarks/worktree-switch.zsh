# Sourced by worktree-switch.py into an interactive `zsh -f -i -c` running on a
# pty, since only an interactive shell with zle starts a watcher. Timings
# exclude shell startup.
# Copyright 2026 Michael Shields. Licensed under the Apache License, Version 2.0.
emulate -R zsh
zmodload zsh/datetime
setopt NO_MONITOR

plugin=$1
mode=$2
first=$3
second=$4
iterations=$5
warmup=$6
trace_file=$7
result_file=$8
integer sample_index=0
integer recorded_index=0

builtin cd -- "$first" || exit 1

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

if [[ $mode != off ]]; then
    source "$plugin" || exit 1
    _bench_await_fswatch || exit 1
fi

if [[ $mode == profile ]]; then
    _bench_timed() {
        local label=$1
        shift
        local -F 9 bench_started=$EPOCHREALTIME
        "$@"
        local bench_rc=$?
        local -F 9 bench_elapsed=$(( EPOCHREALTIME - bench_started ))
        # Subshells inherit these functions; only the shell's own start and
        # stop count as foreground work.
        if (( sample_index > 0 && ZSH_SUBSHELL == 0 )); then
            printf '%d\t%s\t%.9f\n' "$sample_index" "$label" "$bench_elapsed" >> "$trace_file"
        fi
        return $bench_rc
    }
    # The plugin calls git as `command git`, which cannot be wrapped; chpwd
    # minus start is repository detection, including that git command.
    functions[_bench_original_chpwd]=$functions[_gpw_chpwd]
    functions[_bench_original_start]=$functions[_gpw_start]
    functions[_bench_original_stop]=$functions[_gpw_stop]
    _gpw_chpwd() { _bench_timed chpwd _bench_original_chpwd "$@"; }
    _gpw_start() { _bench_timed start _bench_original_start "$@"; }
    _gpw_stop() { _bench_timed stop _bench_original_stop "$@"; }
fi

if [[ $mode == same-worktree ]]; then
    second=$first
fi

# Each round measures both directions separately. Warmups also exercise real
# helper shutdown/restart, so the first recorded cd does not get a free stop.
for (( round = 1; round <= warmup + iterations; round++ )); do
    for destination in "$second" "$first"; do
        if (( round > warmup )); then
            sample_index=$(( ++recorded_index ))
        fi
        previous_pid=${_gpw_helper_pid:-}
        typeset -F 9 started=$EPOCHREALTIME
        builtin cd -- "$destination" || exit 1
        typeset -F 9 elapsed=$(( EPOCHREALTIME - started ))
        if [[ $mode != off ]]; then
            # Check outside the timer: a failed start must not look fast.
            if [[ -z $_gpw_helper_pid ]] || ! kill -0 "$_gpw_helper_pid" 2>/dev/null; then
                print -u2 -- 'benchmark: helper failed to start'
                exit 1
            fi
            if [[ $mode == same-worktree ]]; then
                [[ $_gpw_helper_pid == "$previous_pid" ]] || exit 1
            else
                [[ $_gpw_helper_pid != "$previous_pid" ]] || exit 1
                _bench_await_fswatch || exit 1
            fi
        fi
        if (( sample_index > 0 )); then
            printf '%d\t%.9f\n' "$sample_index" "$elapsed" >> "$result_file"
        fi
        sample_index=0
    done
done

# Normal shell exit runs the plugin's cleanup hook, which stops the helper and
# removes its temporary directory; it is outside the timer.
