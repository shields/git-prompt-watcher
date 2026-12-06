# The plugin runs this with zsh -f, once for each repository an interactive
# shell enters, and reads what it writes through a zle -F handler:
#
#   pid PID                          first, so that the shell can stop it
#   fswatch PID                      each time fswatch starts
#   redraw                           after each batch of changes
#   archived STATUS GENERATION [REMOTE]  the archived-remote state, where the
#                                    generation counts evaluations
#   error MESSAGE                    before it gives up
#
# A process substitution here stops, with SIGTTOU or SIGTTIN, when the shell
# runs the helper from its terminal, so there are none.
#
# Arguments: the shell's PID, then 1 to look up whether the remote is archived.
# It starts in the shell's working directory, which selects the repository, and
# runs from the top of the work tree. It ends on SIGTERM, when the shell is gone,
# or when fswatch exits.

emulate zsh
setopt extended_glob
zmodload zsh/datetime zsh/system || exit 1
zmodload -F zsh/stat b:zstat || exit 1
zmodload -F zsh/files b:zf_rm || exit 1

integer shell_pid=$1 archived=$2 stop=0 restart=0 generation=0 changed=0
float next_alive=0
typeset fswatch_pid="" gh_pid="" job_pid="" gh_remote="" gh_slug="" sig="" poll=1
typeset dir="" git_dir="" repo_root="" common="" git_locks=""
typeset -a ignore_names=()
typeset -A cache=() ignore_sigs=()

export GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 GH_SPINNER_DISABLED=1
unset GH_FORCE_TTY CLICOLOR_FORCE GH_DEBUG DEBUG

# A write to a shell that is gone fails, and the helper still cleans up.
trap '' PIPE
trap 'stop=1' TERM INT HUP

print -r -- "pid $$" || exit 1

emit() {
    print -r -- "$*" || stop=1
}

fail() {
    emit error "$*"
    stop=1
}

# The shell runs with its tty, and the helper must not outlive it, which happens
# when the shell dies of a signal and never runs its exit hook. The PID may also
# have been exec'd into another program, which must never be signalled.
shell_alive() {
    kill -0 $shell_pid 2>/dev/null || return 1
    local comm=""
    if [[ -r /proc/$shell_pid/comm ]]; then
        IFS= read -r comm < /proc/$shell_pid/comm 2>/dev/null
    elif (( $+commands[ps] )); then
        comm=$(ps -p $shell_pid -o comm= 2>/dev/null)
    fi
    [[ -z $comm || $comm == *zsh* ]]
}

# Runs a command with its output in $dir/out. The wait ends as soon as a signal
# arrives, where a command substitution would delay the exit until a slow git
# call returned.
run() {
    command "$@" < /dev/null > $dir/out 2> /dev/null {ev}>&- &
    job_pid=$!
    wait $job_pid
    if (( stop )); then
        cleanup
        exit 0
    fi
    job_pid=""
}

# Sets REPLY to a signature of a file's metadata, never its contents.
file_sig() {
    local -A meta
    [[ -e $1 ]] && zstat -H meta -F '%s.%N' -- $1 2>/dev/null
    REPLY=${meta[inode]-}:${meta[size]-}:${meta[mtime]-}
}

# Whether any ignore file differs from when fswatch started.
ignore_files_changed() {
    local file
    for file in ${(k)ignore_sigs}; do
        file_sig $file
        [[ $REPLY == "${ignore_sigs[$file]}" ]] || return 0
    done
    return 1
}

start_fswatch() {
    stop_fswatch

    # Nested .gitignore files need explicit watches on Linux/inotify. Git lists
    # them without scanning ignored build directories, unrelated nested
    # repositories, or .git. An ignored .gitignore can still contain active
    # rules, so those are included while Git's pruning of ignored parents stays.
    local -aU ignore_files=() roots=()
    local root file
    if [[ -n $repo_root ]]; then
        roots=($repo_root)
        # Registered submodules contribute to the parent repository's status.
        # foreach visits only checked-out submodules, nested ones included.
        if [[ -f $repo_root/.gitmodules ]]; then
            run git -C $repo_root submodule foreach --quiet --recursive \
                'printf "%s\0" "$toplevel/$sm_path"'
            roots+=(${(0)"$(<$dir/out)"})
        fi
        for root in $roots; do
            run git -C $root ls-files --cached --others --exclude-standard \
                --exclude='!.gitignore' -z -- ':(glob)**/.gitignore'
            for file in ${(0)"$(<$dir/out)"}; do
                [[ -f $root/$file ]] && ignore_files+=($root/$file)
            done
        done
    fi
    # --path expands a leading ~.
    local global=$(command git config --global --path core.excludesfile 2>/dev/null)
    [[ -n $global && -f $global ]] && ignore_files+=($global)
    # A change to any of these rebuilds the filter. Some fswatch versions report
    # events on one watched file under another's name, so the files' metadata
    # is compared after every batch, whatever names it gave.
    ignore_names=(.gitignore ${global:+${global:t}})
    ignore_sigs=()
    for file in $ignore_files $git_dir/info/exclude; do
        file_sig $file
        ignore_sigs[${file:A}]=$REPLY
    done

    # Directories that Git ignores, as fswatch filter patterns. It is built after
    # the metadata above is recorded, so an ignore file that changes in between is
    # read here and noticed again by the next batch.
    run git ls-files --others --ignored --exclude-standard --directory
    {
        print -r -- '.git/objects/.*'
        print -r -- '.git/logs/.*'
        sed 's|/$|/.*|' $dir/out
    } > $dir/filter

    local -a paths=($git_dir/index $git_dir/HEAD $git_dir/refs $git_dir/info/exclude)
    (( archived )) && paths+=($common/config $git_dir/config.worktree $git_dir/reftable)
    # A file that does not exist yet is never reported, so the first write of a
    # per-worktree configuration is only seen through its directory.
    (( archived )) && [[ ! -e $git_dir/config.worktree ]] && paths+=($git_dir)
    # --batch-marker ends each batch with a "NoOp" line, so that a change to many
    # files redraws once. fswatch tolerates paths that do not exist yet, such as
    # the index before the first commit.
    # fswatch 1.14, as in Debian, reports opening and reading a file as an event,
    # so the helper's own reads of HEAD and the configuration would be reported
    # after every batch.
    local -a events=(Created Updated Removed Renamed OwnerModified AttributeModified
        MovedFrom MovedTo)
    fswatch --batch-marker --filter-from=$dir/filter --latency=0.1 ${events/#/--event=} \
        -- $paths $ignore_files ${repo_root:-$PWD} \
        < /dev/null > $dir/events 2> /dev/null {ev}>&- &
    fswatch_pid=$!
    emit fswatch $fswatch_pid
}

stop_fswatch() {
    [[ -n $fswatch_pid ]] || return 0
    kill -KILL $fswatch_pid 2>/dev/null
    wait $fswatch_pid 2>/dev/null
    fswatch_pid=""
    # fswatch can write several batches for one change at once. The ones still
    # queued describe changes that the restart reads anew, and would restart it
    # again.
    local discarded
    while sysread -t 0 -i $ev -s 65536 discarded; do :; done
}

# Archived-remote lookup.

# The final character checks are what keep anything but a plain owner/repo out
# of the gh API path.
github_slug() {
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

stop_lookup() {
    [[ -n $gh_pid ]] || return 0
    kill -KILL $gh_pid 2>/dev/null
    wait $gh_pid 2>/dev/null
    gh_pid=""
}

# Look up the remote of the current branch, falling back to origin, when HEAD or
# the configuration has changed. The signature holds the configuration files'
# metadata, never their contents.
check_archived() {
    (( archived )) || return 0
    local head="" new file
    { head=$(<$git_dir/HEAD) } 2>/dev/null
    [[ $head == 'ref: '* ]] || head=detached
    new=$head
    for file in $common/config $git_dir/config.worktree $git_dir/reftable/tables.list; do
        file_sig $file
        new+=$'\0'$REPLY
    done
    [[ $new == "$sig" ]] && return 0
    sig=$new
    stop_lookup
    (( ++generation ))

    local ref remote="" url
    ref=$(command git symbolic-ref -q HEAD 2>/dev/null)
    if [[ $ref == refs/heads/* ]]; then
        remote=$(command git config --get "branch.${ref#refs/heads/}.remote" 2>/dev/null)
    fi
    [[ -z $remote || $remote == . ]] && remote=origin
    if [[ $remote != [A-Za-z0-9][A-Za-z0-9._/-]# ]] ||
        ! url=$(command git remote get-url $remote 2>/dev/null) ||
        ! github_slug $url; then
        emit archived none $generation
        return 0
    fi
    # The lowercase form only keys the cache: ${(L)} follows the locale, and in a
    # Turkish one an I becomes a dotless i that GitHub does not resolve.
    local name=$REPLY slug=${(L)REPLY}
    if (( $+cache[$slug] )); then
        report $remote $cache[$slug]
        return 0
    fi
    emit archived pending $generation $remote
    gh_remote=$remote gh_slug=$slug
    command gh api --hostname github.com "repos/$name" --jq .archived \
        < /dev/null > $dir/answer 2> /dev/null {ev}>&- &
    gh_pid=$!
}

finish_lookup() {
    local answer=""
    wait $gh_pid 2>/dev/null
    gh_pid=""
    { answer=$(<$dir/answer) } 2>/dev/null
    zf_rm -f -- $dir/answer
    # Only an exact answer counts; an error stays uncached.
    [[ $answer == (true|false) ]] && cache[$gh_slug]=$answer
    report $gh_remote $answer
}

report() {
    case $2 in
        true) emit archived archived $generation $1 ;;
        false) emit archived active $generation $1 ;;
        *) emit archived unknown $generation $1 ;;
    esac
}

# The shell waits for the helper on every change of directory, and a killed
# fswatch can take milliseconds to release its watches, so the helper leaves
# its children to be reaped by whoever inherits them.
cleanup() {
    [[ -n $fswatch_pid ]] && kill -KILL $fswatch_pid 2>/dev/null
    [[ -n $gh_pid ]] && kill -KILL $gh_pid 2>/dev/null
    [[ -n $job_pid ]] && kill -KILL $job_pid 2>/dev/null
    [[ -n $dir ]] && zf_rm -rf -- $dir
}

git_dir=$(command git rev-parse --absolute-git-dir 2>/dev/null)
if [[ -z $git_dir ]]; then
    emit error "not in a Git repository"
    exit 1
fi
# Empty without a work tree, as in a bare repository or inside .git.
repo_root=$(command git rev-parse --show-toplevel 2>/dev/null)
common=$git_dir
if [[ -r $git_dir/commondir ]]; then
    { common=$(<$git_dir/commondir) } 2>/dev/null
    [[ $common == /* ]] || common=$git_dir/$common
fi

if ! dir=$(mktemp -d "${TMPDIR:-/tmp}/gpw.XXXXXX" 2>/dev/null); then
    dir=""
    emit error "cannot create a temporary directory"
    exit 1
fi
# The helper changes directory below, so a relative TMPDIR is made absolute.
[[ $dir == /* ]] || dir=$PWD/$dir
if ! mkfifo $dir/events 2>/dev/null; then
    fail "cannot create a FIFO in $dir"
    cleanup
    exit 1
fi
# Opened read-write, so that it never reports end of file between fswatch runs.
exec {ev}<>$dir/events

# The filter lists ignored directories relative to the working directory, and a
# start directory that is removed later would fail every Git call.
if [[ -n $repo_root ]] && ! cd -q -- $repo_root; then
    fail "cannot enter $repo_root"
    cleanup
    exit 1
fi

if (( archived )) && (( ! $+commands[gh] )); then
    archived=0
fi
(( archived )) || emit archived off 0

# Git creates and removes a lock file for each command that writes, including a
# prompt's git status refreshing the index. A redraw for one alone would run the
# prompt's git status again, and that would create the next one.
git_locks="(${(b)git_dir:A}|${(b)common:A})/*.lock"

start_fswatch
check_archived

while (( ! stop )); do
    # gh sends no event when it ends.
    if [[ -n $gh_pid ]]; then poll=0.1; else poll=1; fi
    if IFS= read -r -t $poll -u $ev line; then
        if [[ $line == NoOp ]]; then
            if (( changed )); then
                changed=0
                ignore_files_changed && restart=1
                if (( restart )); then
                    restart=0
                    start_fswatch
                fi
                check_archived
                emit redraw
            fi
        elif [[ ${line:A} != ${~git_locks} ]]; then
            changed=1
            if (( ${ignore_names[(Ie)${line:t}]} )) && [[ -z ${ignore_sigs[${line:A}]+x} ]]; then
                restart=1
            fi
        fi
    fi
    if [[ -n $gh_pid ]] && ! kill -0 $gh_pid 2>/dev/null; then
        finish_lookup
    fi
    if ! kill -0 $fswatch_pid 2>/dev/null; then
        fail "fswatch exited"
    elif (( EPOCHREALTIME >= next_alive )); then
        shell_alive || stop=1
        (( next_alive = EPOCHREALTIME + 1 ))
    fi
done
cleanup
