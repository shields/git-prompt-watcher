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

# The public interface is git-prompt-watcher_plugin_unload, the
# ':git-prompt-watcher:archived' zstyle and GIT_PROMPT_WATCHER_ARCHIVED; see the
# README. Everything named _gpw_* is private.
#
# The watcher for the current repository is a helper process, which the shell
# reads through a zle -F handler. That handler runs only while zle waits for
# input, so it can redraw the prompt; the helper never signals the shell, since
# zsh runs a trap even while zle draws the prompt, and a redraw from there loses
# output or crashes the shell.

(( ${+functions[git-prompt-watcher_plugin_unload]} )) && git-prompt-watcher_plugin_unload

typeset -g _gpw_helper=${${(%):-%x}:A:h}/libexec/git-prompt-watcher-helper.zsh
typeset -g _gpw_git_dir="" _gpw_helper_fd="" _gpw_helper_id="" _gpw_helper_pid="" _gpw_fswatch_pid=""
typeset -g _gpw_buffer="" _gpw_archived_status="" _gpw_last_widget=""
typeset -gi _gpw_archived_enabled=0 _gpw_archived_generation=0
typeset -gi _gpw_focused=1 _gpw_redraw_pending=0 _gpw_focus_reporting=0
# A shell started from one whose repository was archived inherits the export.
unset GIT_PROMPT_WATCHER_ARCHIVED

# Decide cheaply whether git could find a repository from the current directory,
# so that the common case of no repository anywhere above skips forking git. Any
# candidate defers to git, which has the final say.
_gpw_repo_possible() {
    emulate -L zsh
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

_gpw_chpwd() {
    emulate -L zsh
    trap - ZERR
    # zsh runs chpwd hooks for a cd in a subshell too, where $$ is still the
    # shell's PID, so the hook would stop the shell's own watcher.
    (( ZSH_SUBSHELL )) && return 0
    local git_dir=""
    _gpw_repo_possible && git_dir=$(command git rev-parse --absolute-git-dir 2>/dev/null)
    [[ $git_dir == "$_gpw_git_dir" ]] && return 0
    _gpw_git_dir=$git_dir
    if [[ -n $git_dir ]]; then
        _gpw_start
    else
        _gpw_stop
    fi
    return 0
}

_gpw_archived_wanted() {
    zstyle -t ':git-prompt-watcher:archived' enabled
}

# Only a shell with zle has a prompt to redraw.
_gpw_start() {
    emulate -L zsh
    trap - ZERR
    _gpw_stop
    [[ -o zle && -n $_gpw_git_dir ]] || return 0
    _gpw_archived_enabled=0
    _gpw_archived_wanted && _gpw_archived_enabled=1
    local fd line data="" chunk
    local -A st
    # The helper inherits no user configuration, and none of the shell's own
    # descriptors as its standard input and error, which would keep the
    # terminal open. Opening the pipe again through its /dev/fd name makes it
    # close on exec, so that a program the shell execs, which keeps its PID,
    # leaves the helper without a reader, and the helper ends.
    if ! sysopen -r -o cloexec -u fd <(exec ${commands[zsh]:-zsh} -f -- $_gpw_helper $$ \
            $_gpw_archived_enabled < /dev/null 2> /dev/null); then
        print -ru2 -- "git-prompt-watcher: cannot start $_gpw_helper"
        return 0
    fi
    # A signal that the user traps does not interrupt sysread.
    while [[ $data != *$'\n'* ]] && sysread -t 5 -i $fd chunk; do
        data+=$chunk
    done
    line=${data%%$'\n'*}
    if [[ $data != *$'\n'* || $line != "pid "<-> ]]; then
        exec {fd}<&-
        print -ru2 -- "git-prompt-watcher: $_gpw_helper did not start"
        return 0
    fi
    zstat -H st -f $fd
    _gpw_helper_fd=$fd _gpw_helper_id=$st[device]:$st[inode]
    _gpw_helper_pid=${line#pid } _gpw_buffer=${data#*$'\n'}
    zle -F -w $fd _gpw_on_output
    return 0
}

# Whether the helper's descriptor still refers to its pipe. Code outside the
# plugin can close it, and its number can then name another file.
_gpw_fd_ours() {
    local -A st
    [[ -n $_gpw_helper_fd ]] && zstat -H st -f $_gpw_helper_fd 2>/dev/null &&
        [[ $st[device]:$st[inode] == "$_gpw_helper_id" ]]
}

# zsh does not restart a write that a signal interrupts, so a child that exits
# while zle draws the prompt loses it to SIGCHLD. The helper is stopped here and
# reaped before this returns, and its end of the pipe closes as it exits.
_gpw_stop() {
    emulate -L zsh
    trap - ZERR
    local fd=$_gpw_helper_fd pid=$_gpw_helper_pid data i st
    local -i ours=0
    _gpw_fd_ours && ours=1
    _gpw_helper_fd="" _gpw_helper_id="" _gpw_helper_pid="" _gpw_fswatch_pid="" _gpw_buffer=""
    _gpw_archived_status="" _gpw_archived_generation=0
    unset GIT_PROMPT_WATCHER_ARCHIVED
    [[ -n $fd ]] || return 0
    if (( ours )); then
        zle -F $fd 2>/dev/null
    elif [[ "$(zle -F -L 2>/dev/null)" == *"zle -F -w $fd _gpw_on_output"* ]]; then
        zle -F $fd 2>/dev/null
    fi
    if _gpw_is_child $pid && kill -TERM $pid 2>/dev/null; then
        for i in {1..20}; do
            (( ours )) || break
            sysread -t 0.1 -i $fd -s 65536 data
            st=$?
            (( st == 5 || st == 2 )) && break
        done
    fi
    (( ours )) && exec {fd}<&-
    _gpw_reap $pid
    return 0
}

_gpw_is_child() {
    emulate -L zsh
    local pid=$1 ppid=""
    [[ $pid == <-> ]] || return 1
    if [[ -r /proc/$pid/stat ]]; then
        # "pid (comm) state ppid ...", where comm may contain spaces or ')'.
        local stat
        IFS= read -r stat < /proc/$pid/stat 2>/dev/null
        stat=${stat##*\) }
        ppid=${${(s: :)stat}[2]}
    elif (( $+commands[ps] )); then
        ppid=$(ps -p $pid -o ppid= 2>/dev/null)
    fi
    [[ ${ppid//[[:space:]]/} == $$ ]]
}

# A child that has closed its descriptors is about to exit, and kill -0 fails
# once zsh's SIGCHLD handler has reaped it.
_gpw_reap() {
    emulate -L zsh
    local pid=$1
    local -i i=0
    [[ $pid == <-> ]] || return 0
    while kill -0 $pid 2>/dev/null && (( ++i < 100000 )); do :; done
    return 0
}

# The fd handler. A widget, unlike a plain handler, can redraw the prompt.
_gpw_on_output() {
    emulate -L zsh
    trap - ZERR
    # LASTWIDGET names this handler once it has run, so the widget before it is
    # kept for _gpw_reset_prompt.
    [[ $LASTWIDGET == _gpw_on_output ]] || _gpw_last_widget=$LASTWIDGET
    _gpw_read redraw
    return 0
}

# Requests made while a command ran are satisfied by the prompt about to be
# drawn, so they are read here without redrawing.
_gpw_precmd() {
    emulate -L zsh
    trap - ZERR
    [[ -n $_gpw_helper_fd ]] && _gpw_read
    # The zstyle applies from the next prompt.
    if [[ -n $_gpw_git_dir ]]; then
        local -i wanted=0
        _gpw_archived_wanted && wanted=1
        (( wanted != _gpw_archived_enabled )) && _gpw_start
    fi
    return 0
}

_gpw_read() {
    local mode=${1-} fd=$_gpw_helper_fd data line complete="" rest="" old=${GIT_PROMPT_WATCHER_ARCHIVED-}
    local -a words messages
    local -i redraw=0 ended=0 st
    [[ -n $fd ]] || return 0
    if ! _gpw_fd_ours; then
        _gpw_stop
        return 0
    fi
    while :; do
        sysread -t 0 -i $fd -s 65536 data
        st=$?
        if (( st == 0 )); then
            _gpw_buffer+=$data
        else
            # 4 is a timeout, with nothing more to read. Anything else, end of
            # file or an error, means the helper is gone.
            (( st == 4 )) || ended=1
            break
        fi
    done
    # Splitting a long backlog in one step keeps it fast: cutting off a line at a
    # time, or matching ${_gpw_buffer%$'\n'*}, takes time quadratic in its length.
    if [[ $_gpw_buffer == *$'\n'* ]]; then
        rest=${_gpw_buffer##*$'\n'}
        complete=${_gpw_buffer:0:$(( ${#_gpw_buffer} - ${#rest} ))}
        _gpw_buffer=$rest
    fi
    for line in ${(f)complete}; do
        words=(${(s: :)line})
        case ${words[1]-} in
            redraw) redraw=1 ;;
            fswatch) _gpw_fswatch_pid=${words[2]-} ;;
            archived)
                _gpw_archived_status=${words[2]-} _gpw_archived_generation=${words[3]-0}
                case $_gpw_archived_status in
                    archived) export GIT_PROMPT_WATCHER_ARCHIVED=${words[4]-} ;;
                    # The answer for the same remote is usually unchanged, and
                    # the marker must not flicker while it is fetched again.
                    pending)
                        [[ ${words[4]-} == "${GIT_PROMPT_WATCHER_ARCHIVED-}" ]] ||
                            unset GIT_PROMPT_WATCHER_ARCHIVED
                        ;;
                    *) unset GIT_PROMPT_WATCHER_ARCHIVED ;;
                esac
                ;;
            error) messages+=("git-prompt-watcher: ${line#error }") ;;
        esac
    done
    (( ended )) && _gpw_stop
    [[ ${GIT_PROMPT_WATCHER_ARCHIVED-} != "$old" ]] && redraw=1
    # Printed above the prompt, an error stays on the screen, where a redraw
    # would erase a message shown below it with zle -M.
    if (( $#messages )); then
        [[ $mode == redraw ]] && zle -I
        print -ru2 -l -- $messages
    fi
    [[ $mode == redraw ]] && (( redraw )) && _gpw_reset_prompt
    return 0
}

# Redraw unless the terminal is not focused, or a completion menu or search is
# open, which _gpw_last_widget shows.
_gpw_reset_prompt() {
    if (( ! _gpw_focused )); then
        _gpw_redraw_pending=1
        return 0
    fi
    case $_gpw_last_widget in
        expand-or-complete|complete-word|menu-*|*search*|*history*|\
        fzf-tab-complete|fzf-tab-*|_fzf-tab-*|*fzf*)
            ;;
        *)
            _gpw_redraw_pending=0
            zle reset-prompt
            ;;
    esac
}

_gpw_focus_in() {
    _gpw_focused=1
    if (( _gpw_redraw_pending )); then
        _gpw_redraw_pending=0
        zle reset-prompt
    fi
}

_gpw_focus_out() {
    _gpw_focused=0
}

_gpw_focus_start() {
    _gpw_redraw_pending=0
    _gpw_focus_reporting=1
    printf '\e[?1004h'
}

_gpw_focus_stop() {
    if (( _gpw_focus_reporting )); then
        printf '\e[?1004l'
        _gpw_focus_reporting=0
    fi
}

_gpw_exit() {
    # A subshell that exits runs the shell's exit hooks too.
    (( ZSH_SUBSHELL )) && return 0
    _gpw_focus_stop
    _gpw_stop
}

# Undo everything loading the plugin did. Loading it again calls this first.
git-prompt-watcher_plugin_unload() {
    emulate -L zsh
    trap - ZERR
    _gpw_exit
    chpwd_functions=(${chpwd_functions:#_gpw_chpwd})
    precmd_functions=(${precmd_functions:#_gpw_precmd})
    zshexit_functions=(${zshexit_functions:#_gpw_exit})
    if (( $+functions[_gpw_focus_in] )) && [[ -o zle ]] && zle -l _gpw_focus_in >/dev/null; then
        add-zle-hook-widget -d line-init _gpw_focus_start
        add-zle-hook-widget -d line-finish _gpw_focus_stop
        add-zle-hook-widget -d isearch-update _gpw_focus_stop
        add-zle-hook-widget -d isearch-exit _gpw_focus_start
        local keymap
        for keymap in main emacs viins vicmd; do
            bindkey -M $keymap -r $'\e[I' $'\e[O'
        done
        zle -D _gpw_focus_in _gpw_focus_out _gpw_focus_start _gpw_focus_stop
    fi
    [[ -o zle ]] && zle -l _gpw_on_output >/dev/null && zle -D _gpw_on_output
    unset GIT_PROMPT_WATCHER_ARCHIVED
    unset -m '_gpw_*'
    unfunction -m '_gpw_*'
    unfunction git-prompt-watcher_plugin_unload
}

if [[ -o zle ]] && zmodload -F zsh/system b:sysread b:sysopen && zmodload -F zsh/stat b:zstat; then
    zle -N _gpw_on_output
    if [[ -t 1 && ${TERM_PROGRAM:-} == (iTerm.app|ghostty) && -z ${TMUX:-} && -z ${STY:-} ]]; then
        autoload -Uz add-zle-hook-widget
        zle -N _gpw_focus_in
        zle -N _gpw_focus_out
        () {
            local keymap
            for keymap in main emacs viins vicmd; do
                bindkey -M $keymap $'\e[I' _gpw_focus_in
                bindkey -M $keymap $'\e[O' _gpw_focus_out
            done
        }
        # Foreground programs must not receive focus events intended for ZLE.
        add-zle-hook-widget line-init _gpw_focus_start
        add-zle-hook-widget line-finish _gpw_focus_stop
        # Incremental search exits when it receives a user-defined widget's key.
        add-zle-hook-widget isearch-update _gpw_focus_stop
        add-zle-hook-widget isearch-exit _gpw_focus_start
    fi
fi

chpwd_functions+=(_gpw_chpwd)
precmd_functions+=(_gpw_precmd)
zshexit_functions+=(_gpw_exit)
_gpw_chpwd

# There are deliberately no traps on the signals that terminate the shell, even
# though that is the one path where zshexit_functions does not run. zsh reads a
# zero return from a trap function as "signal handled" and carries on, so a trap
# added merely to stop the watcher instead makes the shell outlive its terminal.
# Trapping SIGTERM is no safer, since it makes a script that sources this plugin
# survive a kill that would otherwise end it. The helper notices within a second
# that the shell is gone, and stops fswatch and cleans up itself.
