# Git status monitoring for prompt updates
#
# Copyright 2025-2026 Michael Shields
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

_git_prompt_watcher_pid=""
_git_prompt_reader_pid=""
_git_prompt_pipe_dir=""
_git_prompt_filter_file=""
_git_prompt_current_git_dir=""
_git_prompt_focused=1
_git_prompt_redraw_pending=0
_git_prompt_focus_reporting=0
# A copy of the plugin loaded again keeps the pipe of the first. A value from the
# environment, which ALL_EXPORT creates, names a descriptor of another shell.
if (( $+functions[_gpw_notify_handler] )); then
    typeset -g _gpw_notify_fd=${_gpw_notify_fd-} _gpw_idle_fd=${_gpw_idle_fd-}
else
    typeset -g _gpw_notify_fd="" _gpw_idle_fd=""
fi
typeset -gi _gpw_redraw_now=0 _gpw_restart_pending=0
# Sourcing the plugin again must not orphan a lookup started by the last copy.
(( $+functions[_gpw_archived_cancel] )) && _gpw_archived_cancel
typeset -g _gpw_archived_fd="" _gpw_archived_pid="" _gpw_archived_status=""
typeset -g _gpw_archived_sig=""
typeset -gi _gpw_archived_generation=0
typeset -ga _gpw_archived_lines=() _gpw_archived_files=()
typeset -gA _gpw_archived_cache=()
# A shell started from one whose repository was archived inherits the export.
unset GIT_PROMPT_WATCHER_ARCHIVED

# Print the parent PID of pid, or nothing if it cannot be determined. Reads from
# /proc on Linux (no fork, and works without procps) and falls back to ps
# elsewhere (e.g. macOS, which has no /proc).
_gpw_ppid_of() {
    local pid=$1 ppid=""
    if [[ -r /proc/$pid/stat ]]; then
        # /proc/<pid>/stat is "pid (comm) state ppid ..."; comm may contain
        # spaces or ')', so split after the last ')' to find ppid.
        local stat_line
        if IFS= read -r stat_line < /proc/$pid/stat 2>/dev/null; then
            stat_line="${stat_line##*\) }"
            ppid="${${(s: :)stat_line}[2]}"
        fi
    elif (( $+commands[ps] )); then
        ppid="$(ps -p "$pid" -o ppid= 2>/dev/null)"
    fi
    print -r -- "${ppid//[[:space:]]/}"
}

# Send a signal (default KILL) to pid, but only if it is still a direct child of
# this shell. The PID may have already exited and been recycled, and we must not
# signal an unrelated process. If the parent PID cannot be determined, signal
# anyway, as the recycle window is tiny.
_gpw_kill_if_child() {
    local pid=$1 sig=${2:-KILL}
    [[ -n "$pid" ]] || return 0
    local ppid="$(_gpw_ppid_of "$pid")"
    # A process that has already exited is not an error, and a failing
    # statement would run the user's ZERR trap.
    if [[ -z "$ppid" || "$ppid" == "$$" ]] && kill -"$sig" "$pid" 2>/dev/null; then
        _gpw_reap "$pid"
    fi
    return 0
}

# Wait briefly for a child the plugin has just signalled to be reaped. zsh's
# signal handlers do not restart system calls, so a SIGCHLD that arrives while
# zle writes the prompt interrupts the write and the prompt is lost; reaping
# the child here, before the hook returns, takes that signal first. kill -0
# fails once the child is reaped, though it still succeeds for a zombie. Each
# wait is a read with a timeout from a FIFO that nobody writes, which unlike
# zselect's can be shorter than a hundredth of a second. Without zle there is
# no prompt to lose.
_gpw_reap() {
    local pid=$1 i data
    [[ $pid == <-> && -n $_gpw_idle_fd ]] || return 0
    for i in {1..200}; do
        kill -0 "$pid" 2>/dev/null || return 0
        sysread -t 0.001 -i $_gpw_idle_fd data 2>/dev/null || :
    done
    return 0
}

_start_git_watcher() {
    # Stop any existing watcher first. A plain `kill` (SIGTERM) here would leak
    # the old process on every restart because fswatch ignores SIGTERM;
    # _stop_git_watcher sends SIGKILL, which reliably reaps it.
    _stop_git_watcher

    # One fork answers both questions. --show-toplevel fails where there is no
    # work tree, as in a bare repository or inside .git, which leaves the git
    # directory on its own line and the root empty, just as separate calls did.
    local -a repo_paths=("${(@f)$(git rev-parse --git-dir --show-toplevel 2>/dev/null)}")
    # The second line is absent without a work tree, so default it rather than
    # let NO_UNSET abort the function there.
    local git_dir=${repo_paths[1]} repo_root=${repo_paths[2]-}

    # A path containing a newline splits across lines and would leave both
    # answers truncated, so verify them and ask again separately when they do
    # not hold up, since command substitution keeps each answer whole.
    if [[ -n "$git_dir" ]] && ! [[ -d "$git_dir" && ( -z "$repo_root" || -d "$repo_root" ) ]]; then
        git_dir=$(git rev-parse --git-dir 2>/dev/null)
        repo_root=$(git rev-parse --show-toplevel 2>/dev/null)
    fi

    # Only start a watcher inside a git repository.
    [[ -n "$git_dir" ]] || return 0

    # Create temporary filter file for fswatch exclude patterns. The assignment
    # follows the declaration because local's own status would hide a failed
    # mktemp from the || here and for pipe_dir.
    local filter_file
    filter_file=$(mktemp -t gpw-filter.XXXXXX) || return 1

    # Add basic exclude patterns to filter file
    {
        echo '.git/objects/.*'
        echo '.git/logs/.*'
        git ls-files --others --ignored --exclude-standard --directory 2>/dev/null | sed 's|/$|/.*|'
    } > "$filter_file"

    # Nested .gitignore files need explicit watches on Linux/inotify.
    # Let Git enumerate them without scanning ignored build directories,
    # unrelated nested repositories, or .git on every worktree switch.
    # An ignored .gitignore can still contain active rules, so include
    # those files while retaining Git's pruning of ignored parents.
    local -aU gitignore_files=()
    local gitignore_file

    if [[ -n "$repo_root" ]]; then
        local -aU watch_roots=("$repo_root")
        local watch_root
        # Registered submodules contribute to the parent repo's status.
        # foreach visits only checked-out submodules (including nested
        # ones); NUL delimiters preserve spaces and newlines in paths.
        if [[ -f "$repo_root/.gitmodules" ]]; then
            while IFS= read -r -d '' watch_root; do
                watch_roots+=("$watch_root")
            done < <(git -C "$repo_root" submodule foreach --quiet --recursive \
                'printf "%s\0" "$toplevel/$sm_path"' 2>/dev/null)
        fi
        for watch_root in "${watch_roots[@]}"; do
            while IFS= read -r -d '' gitignore_file; do
                gitignore_file="$watch_root/$gitignore_file"
                [[ -f "$gitignore_file" ]] && gitignore_files+=("$gitignore_file")
            done < <(git -C "$watch_root" ls-files --cached --others \
                --exclude-standard --exclude='!.gitignore' -z \
                -- ':(glob)**/.gitignore' 2>/dev/null)
        done
    fi

    # Add global gitignore if it exists. --path makes git expand a
    # leading ~ so the -f test below does not silently fail on a path
    # like ~/.gitignore_global.
    local global_gitignore=$(git config --global --path core.excludesfile 2>/dev/null)
    [[ -n "$global_gitignore" && -f "$global_gitignore" ]] && gitignore_files+=("$global_gitignore")

    # Watch git files, working directory, and gitignore files.
    # Create the named pipe inside a private mktemp directory rather than
    # via `mktemp -u`, whose predictable name allows a symlink/TOCTOU
    # attack in the shared temp dir.
    local pipe_dir
    pipe_dir=$(mktemp -d -t gpw-pipe.XXXXXX) || { rm -f "$filter_file"; return 1; }
    local pipe_file="$pipe_dir/pipe"
    local -a notify_files=()
    # zsh documents adding an fd handler from a trap as unpredictable.
    if [[ -z $_gpw_notify_fd && -o zle && $ZSH_EVAL_CONTEXT != *trap* ]] &&
        (( ! ${funcstack[(I)TRAP[A-Z]*]} )) &&
        zmodload -F zsh/system b:sysopen b:sysread 2>/dev/null; then
        notify_files=("$pipe_dir/notify" "$pipe_dir/idle")
    fi
    mkfifo "$pipe_file" "${notify_files[@]}" || { rm -rf "$pipe_dir"; rm -f "$filter_file"; return 1; }
    (( $#notify_files )) && _gpw_notify_open "${notify_files[@]}"

    # Start fswatch in background and get its PID.
    # --batch-marker makes fswatch print a "NoOp" line after each batch
    # of events, letting the reader collapse a multi-file change into a
    # single prompt redraw instead of emitting one signal per file.
    # Some targets (e.g. .git/index before the first commit) may not
    # exist yet; fswatch tolerates missing paths and keeps running, so
    # they are passed unconditionally and start firing once created.
    fswatch \
            --batch-marker \
            --filter-from="$filter_file" \
            --latency=0.1 \
            -- \
            "$git_dir/index" \
            "$git_dir/HEAD" \
            "$git_dir/refs" \
            "$git_dir/info/exclude" \
            "${gitignore_files[@]}" \
            "${repo_root:-$PWD}" \
            </dev/null 2>/dev/null > "$pipe_file" &!
    local fswatch_pid=$!

    # Start the reader process. fswatch prints the changed paths of a
    # batch followed by a "NoOp" marker line; the reader asks for exactly
    # one prompt redraw per batch.
    #
    # The FIFO is opened read-write (3<>) so the open never blocks: a
    # read-only open would hang forever if fswatch failed to start (e.g.
    # an unsupported flag). Because the reader then also holds a write
    # end, EOF never arrives, so the loop instead runs while the fswatch
    # process is alive and uses a timed read to poll for its exit.
    local shell_pid=$$
    {
        # Clean up temp files when the reader ends, and exit promptly
        # when signalled. SIGTERM comes from _stop_git_watcher, which removes
        # the files itself and waits for the reader to exit.
        # An exit from a subshell runs the zshexit hooks there too, and the
        # shell's hooks would then act on its state from the reader.
        zshexit_functions=()
        (( $+functions[zshexit] )) && unfunction zshexit
        trap 'rm -rf "$pipe_dir"; rm -f "$filter_file"' EXIT
        trap 'exit' INT HUP
        trap 'trap - EXIT; exit' TERM

        while kill -0 "$fswatch_pid" 2>/dev/null; do
            # Stop if the shell we serve has exited (portable liveness
            # check; needs no external tools).
            if ! kill -0 "$shell_pid" 2>/dev/null; then
                kill -9 "$fswatch_pid" 2>/dev/null
                break
            fi
            # Also stop if that PID was exec'd into a non-zsh process, so
            # we never signal an unrelated program. Read the command name
            # from /proc on Linux (no fork, and works without procps) and
            # fall back to ps elsewhere (e.g. macOS, which has no /proc).
            # If neither can tell us, skip this refinement rather than
            # guess and kill a live watcher.
            local shell_comm=""
            if [[ -r /proc/$shell_pid/comm ]]; then
                IFS= read -r shell_comm < /proc/$shell_pid/comm 2>/dev/null
            elif (( $+commands[ps] )); then
                shell_comm="$(ps -p "$shell_pid" -o comm= 2>/dev/null)"
            fi
            if [[ -n "$shell_comm" && "$shell_comm" != *zsh* ]]; then
                kill -9 "$fswatch_pid" 2>/dev/null
                break
            fi

            IFS= read -r -t 1 line <&3 || continue

            # One redraw per batch: act only on the end-of-batch marker
            # and ignore the individual path lines that precede it.
            if [[ "$line" == "NoOp" ]]; then
                # A full pipe already holds a redraw request, so a write that
                # would block is dropped.
                if [[ -n $_gpw_notify_fd ]]; then
                    print -nu $_gpw_notify_fd . 2>/dev/null || :
                else
                    kill -USR1 "$shell_pid" 2>/dev/null
                fi
            fi
        done 3<> "$pipe_file"
    } &!
    local reader_pid=$!

    # Track both processes so _stop_git_watcher can reap the reader too;
    # _git_prompt_watcher_pid is the fswatch PID the tests inspect. Also
    # record the temp paths so _stop_git_watcher can remove them even if
    # the reader is killed before its cleanup trap is installed.
    _git_prompt_watcher_pid=$fswatch_pid
    _git_prompt_reader_pid=$reader_pid
    _git_prompt_pipe_dir=$pipe_dir
    _git_prompt_filter_file=$filter_file
}

_stop_git_watcher() {
    # SIGKILL fswatch, which ignores SIGTERM, before the reader. A shell killed
    # between the two, as a closing terminal's escalating signals can do during
    # the exit hook, then leaves a reader that sees fswatch gone and cleans up;
    # killed the other way round, it leaves fswatch with nothing to reap it.
    # Then SIGTERM the reader so it exits and stops holding the terminal open.
    # Killing the reader explicitly (rather than letting it notice fswatch's
    # exit by polling) avoids a delay of up to one poll interval, which
    # otherwise leaves the watcher holding the tty after the shell exits.
    _gpw_kill_if_child "$_git_prompt_watcher_pid" KILL
    # Remove the temp files here rather than relying solely on the reader's EXIT
    # trap: the reader may be signalled before that trap is installed (a restart
    # that stops it immediately after starting it), which would orphan them. A
    # reader that is terminated skips the trap, so this comes first, leaving a
    # shell that dies after the signal nothing to leak.
    [[ -n "$_git_prompt_pipe_dir" ]] && rm -rf "$_git_prompt_pipe_dir" 2>/dev/null
    [[ -n "$_git_prompt_filter_file" ]] && rm -f "$_git_prompt_filter_file" 2>/dev/null
    _gpw_kill_if_child "$_git_prompt_reader_pid" TERM
    _git_prompt_reader_pid=""
    _git_prompt_watcher_pid=""
    _git_prompt_pipe_dir=""
    _git_prompt_filter_file=""
}

# The reader and the signal traps request redraws on this pipe, which is opened
# with the first watcher; before then, and without zle, the traps act directly.
# Whenever zsh is not queueing signals, as while zle draws the prompt, it runs a
# trap as soon as its signal arrives; a reset-prompt from there frees the prompt
# zle is drawing, which loses output or crashes the shell. A zle -F handler runs
# only while zle waits for input. The FIFO is opened read-write so that it never
# reports end of file, and non-blocking so that the reader never waits on it.
_gpw_notify_open() {
    local fd idle
    sysopen -rw -o cloexec,nonblock -u fd "$1" 2>/dev/null || return 0
    if ! zle -F $fd _gpw_notify_handler 2>/dev/null; then
        exec {fd}<&-
        return 0
    fi
    _gpw_notify_fd=$fd
    sysopen -rw -o cloexec,nonblock -u idle "$2" 2>/dev/null && _gpw_idle_fd=$idle
    return 0
}

_gpw_notify_reopen() {
    local fd=$1
    zle -F $fd 2>/dev/null
    # Whichever descriptor was closed makes exec complain about closing it again.
    { exec {fd}<&- } 2>/dev/null
    [[ -n $_gpw_idle_fd ]] && { exec {_gpw_idle_fd}<&- } 2>/dev/null
    _gpw_notify_fd="" _gpw_idle_fd="" _gpw_restart_pending=0
    _start_git_watcher || :
}

_gpw_notify_handler() {
    local data
    if [[ -n ${2-} ]]; then
        # zle calls a handler again at once for as long as its descriptor reports
        # an error, which spins the shell.
        _gpw_notify_reopen $1
        return 0
    fi
    # Every request asks for the same redraw, so one read takes the whole
    # backlog, which a pipe holds up to 64 KiB of.
    sysread -i $1 -s 65536 data 2>/dev/null || :
    if (( _gpw_restart_pending )); then
        _gpw_restart_pending=0
        # The user's ZERR trap runs for each failing statement of a restart, in
        # the reader too, unless the call is a non-final element of an || list.
        _start_git_watcher || :
    fi
    _gpw_redraw
}

# A request made while a command ran is satisfied by the prompt about to be
# drawn. A pending restart goes back into the pipe for the handler to carry out.
_gpw_notify_drain() {
    [[ -n $_gpw_notify_fd ]] || return 0
    # Where zle watches descriptors with select, as on macOS, a closed one makes
    # it stop calling every handler until the next key, so the handler never
    # learns of it. The probe runs true because under POSIX_BUILTINS a failed
    # redirection of a special builtin, such as :, abandons the whole hook.
    if ! { true <&$_gpw_notify_fd } 2>/dev/null; then
        _gpw_notify_reopen $_gpw_notify_fd
        return 0
    fi
    local data
    sysread -i $_gpw_notify_fd -s 65536 data 2>/dev/null || :
    # A SIGUSR2 that arrives before the read leaves its request in the pipe,
    # which the read takes with the rest, so the pending restart asks again.
    (( ! _gpw_restart_pending )) || print -nu $_gpw_notify_fd . 2>/dev/null || :
}

# Redraw from code that runs while zle waits for input, through TRAPUSR1, which
# unlike a zle -F handler sees the widget zle is running, so that the redraw
# keeps _safe_reset_prompt's completion and search guard.
_gpw_redraw() {
    _gpw_redraw_now=1
    kill -USR1 $$
    _gpw_redraw_now=0
}

# Decide cheaply whether git could find a repository from the current directory,
# so that the common case of no repository anywhere above skips forking git. Any
# candidate defers to git, which has the final say.
_gpw_repo_possible() {
    # With GIT_DIR set, git uses it without searching the directory tree.
    [[ -n ${GIT_DIR-} ]] && return 0
    # Git searches from the physical directory, so a symlink in $PWD must
    # neither hide the real ancestors nor invent others. If the physical path
    # cannot be determined, let git decide.
    local dir=${PWD:A}
    [[ $dir == /* ]] || return 0
    while :; do
        # A .git directory, or a .git file in linked worktrees and submodules.
        [[ -e $dir/.git ]] && return 0
        # The directory itself is a git directory, as in a bare repository.
        # Git accepts a symlinked HEAD by its link text alone, so -L must
        # cover one whose target is an unborn ref, which -e would reject.
        [[ ( -e $dir/HEAD || -L $dir/HEAD ) && -d $dir/refs &&
           ( -d $dir/objects || -n ${GIT_OBJECT_DIRECTORY-} ) ]] && return 0
        [[ $dir == / ]] && return 1
        dir=${dir:h}
    done
}

_check_git_repo_change() {
    # zsh runs chpwd hooks for a cd in a subshell too, where $$ is still the
    # shell's PID, so the hook would stop the shell's own watcher and lookup.
    (( ZSH_SUBSHELL )) && return 0
    local current_git_dir=""
    if _gpw_repo_possible; then
        current_git_dir=$(git rev-parse --absolute-git-dir 2>/dev/null)
    fi

    # Only restart watcher if git directory changed
    if [[ "$current_git_dir" != "$_git_prompt_current_git_dir" ]]; then
        _git_prompt_current_git_dir="$current_git_dir"
        # Before the watcher starts, so that its processes do not inherit the
        # lookup's pipe.
        _gpw_archived_reset
        local result=0
        if [[ -n "$current_git_dir" ]]; then
            _start_git_watcher || result=$?
        else
            _stop_git_watcher || result=$?
        fi
        # No precmd follows a cd from a widget, or loading from a zle task.
        if [[ -o zle ]] && zle; then
            _gpw_archived_poll
        fi
        return $result
    fi
}

# Archived-remote lookup. The check runs in a process substitution watched with
# zle -F, so it never delays a prompt, and closing the pipe makes a superseded
# result undeliverable.

# The final character checks are what keep anything but a plain owner/repo out
# of the gh API path.
_gpw_github_slug() {
    emulate -L zsh -o extended_glob
    local url=$1 owner repo
    if [[ $url == (#b)(#i)(https|http|ssh|git+ssh|ssh+git|git)://([^/@#?]#@|)(ssh.|)github.com(:<->|)/([^/]##)/([^/]##)(/|) ]]; then
        owner=$match[5] repo=$match[6]
    elif [[ $url == (#b)([^/@#?:]#@|)(#i)github.com(#I):(/|)([^/]##)/([^/]##)(/|) ]]; then
        owner=$match[3] repo=$match[4]
    else
        return 1
    fi
    repo=${repo%.git}
    [[ $owner == [A-Za-z0-9_.-]## && $repo == [A-Za-z0-9_.-]## &&
       $owner != (.|..) && $repo != (.|..) ]] || return 1
    REPLY=$owner/$repo
}

# Runs in the subshell. It prints its PID, then "remote owner/repo" or "-" when
# there is nothing to look up, then the answer. It must not call exit, which in
# a subshell runs the shell's exit hooks; every path returns.
#
# It closes the pipe and then waits for the handler to acknowledge the end of
# the answer, so that it exits while the handler reaps it. zsh does not restart
# a write that a signal interrupts, so its SIGCHLD arriving while zle draws the
# prompt would lose the prompt.
_gpw_archived_job() {
    emulate -L zsh -o extended_glob
    local -i acked=0 cancelled=0 i
    # Without MONITOR the job leads no process group, so a TERM that reaches
    # only the job has to end gh too.
    local gh=""
    trap 'acked=1' USR1
    trap 'cancelled=1; [[ -n $gh ]] && kill -TERM $gh 2>/dev/null; :' TERM
    # $! is not set for a process substitution, so the job reports its own PID.
    if ! zmodload zsh/system 2>/dev/null; then
        print
        _gpw_archived_query || :
        return 0
    fi
    print -r -- $sysparams[pid]
    _gpw_archived_query || :
    acked=0
    exec >&-
    zmodload -F zsh/zselect b:zselect 2>/dev/null || return 0
    for i in {1..3000}; do
        (( acked || cancelled )) && return 0
        # In a subshell, $$ is still the shell's PID.
        kill -0 $$ 2>/dev/null || return 0
        zselect -t 1 2>/dev/null || :
    done
    return 0
}

_gpw_archived_query() {
    emulate -L zsh -o extended_glob
    local ref remote="" url
    # command, so that git and gh functions in the user's shell are not run here.
    ref=$(command git symbolic-ref -q HEAD 2>/dev/null)
    if [[ $ref == refs/heads/* ]]; then
        remote=$(command git config --get "branch.${ref#refs/heads/}.remote" 2>/dev/null)
    fi
    [[ -z $remote || $remote == . ]] && remote=origin
    if [[ $remote != [A-Za-z0-9][A-Za-z0-9._/-]# ]] ||
        ! url=$(command git remote get-url "$remote" 2>/dev/null) ||
        ! _gpw_github_slug "$url"; then
        print -r -- -
        return 0
    fi
    # The lowercase form only keys the cache: ${(L)} follows the locale, and in a
    # Turkish one an I becomes a dotless i that GitHub does not resolve.
    local name=$REPLY slug=${(L)REPLY}
    print -r -- "$remote $slug"
    if (( $+_gpw_archived_cache[$slug] )); then
        print -r -- $_gpw_archived_cache[$slug]
        return 0
    fi
    export GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 GH_SPINNER_DISABLED=1
    unset GH_FORCE_TTY CLICOLOR_FORCE GH_DEBUG DEBUG
    (( cancelled )) && return 0
    # A signal meant for the shell, as one broadcast to every zsh is, must not
    # interrupt the wait for gh, or a TERM that follows could not reach gh.
    trap '' USR1 USR2
    command gh api --hostname github.com "repos/$name" --jq .archived &
    gh=$!
    # A TERM that arrives before $gh is set has nothing to pass on to.
    (( cancelled )) && kill -TERM $gh 2>/dev/null
    wait $gh || :
    # The PID may be recycled by the time a TERM arrives.
    gh=""
    return 0
}

# Without MONITOR the job leads no process group, hence the fallback; the child
# check guards against a recycled PID.
_gpw_archived_kill() {
    local pid=$_gpw_archived_pid
    [[ $pid == <-> && "$(_gpw_ppid_of "$pid")" == "$$" ]] || return 0
    # The job can exit between the check and the kill, and a failing statement
    # would run the user's ZERR trap.
    kill -TERM -- -$pid 2>/dev/null || kill -TERM $pid 2>/dev/null || :
    _gpw_reap $pid
}

# The handler reads the job's PID only while zle waits for input, so take it
# from the pipe, without blocking, when stopping the job before then.
_gpw_archived_take_pid() {
    emulate -L zsh
    local line
    [[ -n $_gpw_archived_fd && -z $_gpw_archived_pid ]] && (( ! $#_gpw_archived_lines )) ||
        return 0
    if IFS= read -t 0 -r -u $_gpw_archived_fd line; then
        _gpw_archived_lines+=("$line")
        [[ $line == <-> ]] && _gpw_archived_pid=$line
    fi
    return 0
}

_gpw_archived_cancel() {
    emulate -L zsh
    local fd=$_gpw_archived_fd
    _gpw_archived_take_pid
    if [[ -n $fd ]]; then
        zle -F $fd 2>/dev/null
        exec {fd}<&-
    fi
    _gpw_archived_kill
    _gpw_archived_fd="" _gpw_archived_pid=""
    _gpw_archived_lines=()
}

_gpw_archived_spawn() {
    emulate -L zsh
    _gpw_archived_cancel
    (( ++_gpw_archived_generation ))
    _gpw_archived_status=pending
    if ! exec {_gpw_archived_fd}< <(_gpw_archived_job </dev/null 2>/dev/null); then
        _gpw_archived_fd="" _gpw_archived_status=unknown
        unset GIT_PROMPT_WATCHER_ARCHIVED
        return 0
    fi
    zle -F $_gpw_archived_fd _gpw_archived_handler
}

_gpw_archived_handler() {
    emulate -L zsh
    local fd=$1 line="" pid
    if [[ $fd != "$_gpw_archived_fd" ]]; then
        zle -F $fd
        exec {fd}<&-
        return 0
    fi
    if IFS= read -r line <&$fd || [[ -n $line ]]; then
        if (( ! $#_gpw_archived_lines )) && [[ $line == <-> ]]; then
            _gpw_archived_pid=$line
        fi
        _gpw_archived_lines+=("$line")
        # The second line names the remote and repository the job asks about. The
        # marker stays only if their cached answer reproduces it; otherwise it is
        # stale, however long gh takes.
        if (( $#_gpw_archived_lines == 2 )) && [[ -n ${GIT_PROMPT_WATCHER_ARCHIVED-} ]] &&
            ! [[ ${line%% *} == "$GIT_PROMPT_WATCHER_ARCHIVED" &&
                 ${_gpw_archived_cache[${line#* }]-} == true ]]; then
            unset GIT_PROMPT_WATCHER_ARCHIVED
            _gpw_redraw
        fi
        return 0
    fi
    zle -F $fd
    exec {fd}<&-
    # The job closed the pipe and waits for this acknowledgement to exit, so its
    # SIGCHLD arrives while it is reaped here rather than during a redraw.
    pid=$_gpw_archived_pid
    if [[ $pid == <-> && "$(_gpw_ppid_of $pid)" == "$$" ]] && kill -USR1 $pid 2>/dev/null; then
        _gpw_reap $pid
    fi
    _gpw_archived_fd="" _gpw_archived_pid=""
    _gpw_archived_finish
}

_gpw_archived_finish() {
    emulate -L zsh
    local target=${_gpw_archived_lines[2]-} answer=${_gpw_archived_lines[3]-}
    local remote=${target%% *} slug=${target#* }
    local old=${GIT_PROMPT_WATCHER_ARCHIVED-}
    _gpw_archived_lines=()
    if [[ -z $target ]]; then
        _gpw_archived_status=unknown
    elif [[ $target == - ]]; then
        _gpw_archived_status=none
    elif [[ $answer == (true|false) ]]; then
        _gpw_archived_cache[$slug]=$answer
        if [[ $answer == true ]]; then
            _gpw_archived_status=archived
        else
            _gpw_archived_status=active
        fi
    else
        _gpw_archived_status=unknown
    fi
    if [[ $_gpw_archived_status == archived ]]; then
        export GIT_PROMPT_WATCHER_ARCHIVED=$remote
    else
        unset GIT_PROMPT_WATCHER_ARCHIVED
    fi
    [[ ${GIT_PROMPT_WATCHER_ARCHIVED-} != "$old" ]] && _gpw_redraw
    return 0
}

_gpw_archived_reset() {
    emulate -L zsh
    _gpw_archived_cancel
    _gpw_archived_cache=()
    _gpw_archived_files=()
    _gpw_archived_sig="" _gpw_archived_status=""
    unset GIT_PROMPT_WATCHER_ARCHIVED
    local git_dir=$_git_prompt_current_git_dir common=""
    [[ -n $git_dir ]] || return 0
    # Only a linked worktree has a commondir, and a failing statement would run
    # the user's ZERR trap.
    [[ -r $git_dir/commondir ]] && { common=$(<$git_dir/commondir) } 2>/dev/null
    if [[ -z $common ]]; then
        common=$git_dir
    elif [[ $common != /* ]]; then
        common=$git_dir/$common
    fi
    _gpw_archived_files=("$common/config" "$git_dir/config.worktree" "$git_dir/reftable/tables.list")
}

# The signature holds the configuration files' metadata, never their contents,
# which can include credentials that would then show in `set` output.
_gpw_archived_poll() {
    emulate -L zsh
    local git_dir=$_git_prompt_current_git_dir
    [[ -n $git_dir && -o zle ]] || return 0
    if ! zstyle -t ':git-prompt-watcher:archived' enabled || (( ! $+commands[gh] )) ||
        ! { (( $+builtins[zstat] )) || zmodload -F zsh/stat b:zstat 2>/dev/null }; then
        [[ -n $_gpw_archived_fd ]] && _gpw_archived_cancel
        unset GIT_PROMPT_WATCHER_ARCHIVED
        _gpw_archived_sig="" _gpw_archived_status=off
        return 0
    fi
    local head="" sig file
    local -A meta
    # A repository deleted under the shell has no HEAD, and the failed read
    # would run the user's ZERR trap at every prompt.
    { head=$(<$git_dir/HEAD) } 2>/dev/null || :
    [[ $head == 'ref: '* ]] || head=detached
    sig=$head
    for file in $_gpw_archived_files; do
        meta=()
        # Most of these files are normally absent, and a failing statement would
        # run the user's ZERR trap at every prompt.
        [[ -e $file ]] && zstat -H meta -F '%s.%N' -- $file 2>/dev/null
        sig+=$'\0'${meta[inode]-}:${meta[size]-}:${meta[mtime]-}
    done
    [[ $sig == "$_gpw_archived_sig" ]] && return 0
    _gpw_archived_sig=$sig
    _gpw_archived_spawn
}

# Safely reset prompt, avoiding interference with active zle operations
_safe_reset_prompt() {
    if zle; then
        if (( ! _git_prompt_focused )); then
            _git_prompt_redraw_pending=1
            return 0
        fi
        # Check if we're in the middle of completion, search, or other sensitive operations
        case "${WIDGET:-}" in
            expand-or-complete|complete-word|menu-*|*search*|*history*|\
            fzf-tab-complete|fzf-tab-*|_fzf-tab-*|*fzf*)
                # Don't interrupt these operations
                ;;
            *)
                # Safe to reset prompt
                _git_prompt_redraw_pending=0
                zle reset-prompt
                ;;
        esac
    fi
}

_gpw_focus_in() {
    _git_prompt_focused=1
    if (( _git_prompt_redraw_pending )); then
        _safe_reset_prompt
    fi
}

_gpw_focus_out() {
    _git_prompt_focused=0
}

_gpw_focus_start() {
    _git_prompt_redraw_pending=0
    _git_prompt_focus_reporting=1
    printf '\e[?1004h'
}

_gpw_focus_stop() {
    if (( _git_prompt_focus_reporting )); then
        printf '\e[?1004l'
        _git_prompt_focus_reporting=0
    fi
}

# A loader with local_traps set, as zsh-defer and emulate -L zsh leave it, would
# discard function traps defined while this file is sourced, which leaves
# SIGUSR1 to kill the shell.
() {
    setopt local_options no_local_traps

    # SIGUSR1 redraws the prompt and SIGUSR2 also restarts the watcher. A signal
    # from outside can arrive while zle draws, so these pass the work to the zle
    # -F handler; see _gpw_notify_open.
    TRAPUSR1() {
        # Cleared first, so that a signal from outside during the redraw is
        # passed on like any other.
        if (( _gpw_redraw_now )); then
            _gpw_redraw_now=0
            _safe_reset_prompt
            return 0
        fi
        if [[ -n $_gpw_notify_fd ]]; then
            print -nu $_gpw_notify_fd . 2>/dev/null
        else
            _safe_reset_prompt
        fi
    }

    TRAPUSR2() {
        if [[ -n $_gpw_notify_fd ]]; then
            _gpw_restart_pending=1
            print -nu $_gpw_notify_fd . 2>/dev/null
        else
            _start_git_watcher
            _safe_reset_prompt
        fi
    }
}

# Stop the watcher and the lookup on shell exit. Both wait for what they kill to
# be reaped, which matters here too: zsh reaps a disowned child only while it
# keeps running, so after this hook a killed fswatch would linger as a zombie.
_git_prompt_watcher_exit() {
    (( ZSH_SUBSHELL )) && return 0
    _gpw_focus_stop
    local pid=$_git_prompt_watcher_pid i
    _stop_git_watcher
    if [[ -z $_gpw_idle_fd ]]; then
        # Without zle _gpw_reap does not wait, and zsh reaps a disowned child only
        # while it keeps running. kill -0 succeeds for a zombie, so also stop once
        # the PID is no longer this shell's child (gone, or recycled).
        for i in {1..50}; do
            kill -0 "$pid" 2>/dev/null || break
            [[ "$(_gpw_ppid_of "$pid")" == "$$" ]] || break
            sleep 0.02
        done
    fi
    _gpw_archived_take_pid
    _gpw_archived_kill
}

if [[ -o interactive && -t 1 && ${TERM_PROGRAM:-} == (iTerm.app|ghostty) &&
      -z ${TMUX:-} && -z ${STY:-} ]]; then
    autoload -Uz add-zle-hook-widget
    zle -N _gpw_focus_in
    zle -N _gpw_focus_out
    () {
        local keymap
        for keymap in main emacs viins vicmd; do
            bindkey -M "$keymap" $'\e[I' _gpw_focus_in
            bindkey -M "$keymap" $'\e[O' _gpw_focus_out
        done
    }
    # Foreground programs must not receive focus events intended for ZLE.
    add-zle-hook-widget line-init _gpw_focus_start
    add-zle-hook-widget line-finish _gpw_focus_stop
    # Incremental search exits when it receives a user-defined widget's key.
    add-zle-hook-widget isearch-update _gpw_focus_stop
    add-zle-hook-widget isearch-exit _gpw_focus_start
fi

# Check for git repo changes when changing directories
chpwd_functions+=(_check_git_repo_change)
precmd_functions=(${${precmd_functions-}:#(_gpw_archived_poll|_gpw_notify_drain)} _gpw_notify_drain _gpw_archived_poll)

# Initialize on shell startup
_check_git_repo_change

# Clean up watcher on shell exit and signals
zshexit_functions+=(_git_prompt_watcher_exit)

# There are deliberately no traps on the signals that terminate the shell, even
# though that is the one path where zshexit_functions does not run. zsh reads a
# zero return from a trap function as "signal handled" and carries on, so a trap
# added merely to stop the watcher instead makes the shell outlive its terminal.
# An idle shell still dies, because reading the destroyed tty fails, but one
# waiting on a foreground job has only SIGHUP to go by, and swallowing that
# strands it for good, burning a core on the redraw signals its orphaned watcher
# goes on sending. Nothing restores the default behaviour in that state: not
# returning 128 plus the signal number as zshmisc suggests, not re-raising the
# signal with the trap reset, not exiting outright. Trapping SIGTERM is no safer,
# since it makes a script that sources this plugin survive a kill that would
# otherwise end it. Dropping it does cost one thing: an interactive shell ignores
# SIGTERM whether or not this plugin is loaded, so sending one used to stop the
# watcher of a shell that kept running, and now does nothing. Nothing documents
# that, and it is not worth leaving every script unkillable to keep.
#
# Cleanup after a signal therefore belongs to the reader subprocess, which
# notices within a second that the shell is gone, kills fswatch and removes the
# temporary files through its own EXIT trap. Only the normal exit path, where the
# shell is still around to do the work, cleans up synchronously.
