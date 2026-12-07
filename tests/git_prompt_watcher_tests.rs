use anyhow::{Context, Result, anyhow};
use expectrl::{Expect, Regex, session::OsSession};
use git2::{Repository, Signature, Time};
use nix::sys::signal::{self, Signal};
use nix::unistd::Pid;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;
use std::time::Duration;
use sysinfo::System;
use tempfile::TempDir;
use tokio::time::sleep;

static INIT_LOGGER: Once = Once::new();

fn setup_logger() {
    INIT_LOGGER.call_once(|| {
        env_logger::builder()
            .filter_level(log::LevelFilter::Debug)
            .is_test(true)
            .try_init()
            .ok();
    });
}

// Timeouts - Increased for containerized environment reliability

const PROCESS_POLL_TIMEOUT: Duration = Duration::from_secs(10);

// Sleep intervals
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const FSWATCH_DETECTION_DELAY: Duration = Duration::from_millis(50);
const WATCHER_RESTART_TIME: Duration = Duration::from_millis(500);
const HANDLER_SETTLE_TIME: Duration = Duration::from_millis(200);
const LARGE_CONTENT_PROCESSING_TIME: Duration = Duration::from_secs(1);

// Git config
const TEST_EMAIL: &str = "test@example.com";
const TEST_USER: &str = "Test User";

// Shell markers
const PROMPT_MARKER: &str = "PROMPT_READY";
const SHELL_PROMPT: &str = "test>";

// Security test data - malicious gitignore patterns (without specific attack paths)
const MALICIOUS_GITIGNORE_PATTERNS: &[&str] = &[
    // Try to inject shell commands
    "normal_file.txt",
    "; echo 'command_injection'",     // Command injection attempt
    "$(echo 'command_substitution')", // Command substitution
    "`echo 'backtick_substitution'`", // Backtick substitution
    "file && echo 'logical_and'",     // Logical operators
    "file || echo 'logical_or'",
    "file | echo 'pipe'",           // Pipe operator
    "file; echo 'semicolon'",       // Command separator
    "file\necho 'newline'",         // Newline injection
    "file\recho 'carriage_return'", // Carriage return
    "file\techo 'tab'",             // Tab character
    // Special characters that might break parsing
    "file with spaces",
    "file'with'quotes",
    "file\"with\"double\"quotes",
    "file\\with\\backslashes",
    "file$with$dollar$signs",
    "file#with#hash",
    "file%with%percent",
    "file&with&ampersand",
    "file*with*asterisk",
    "file?with?question",
    "file[with]brackets",
    "file{with}braces",
    "file(with)parentheses",
    "file<with>angles",
    "file=with=equals",
    "file+with+plus",
    "file-with-dash",
    "file_with_underscore",
    "file.with.dots",
    "file/with/slashes",
    "file\\\\with\\\\double\\\\backslashes",
    // Unicode and special encodings
    "file\x00with\x00null",                               // Null bytes
    "file\x1bwith\x1bescape",                             // Escape sequences
    "file\x7fwith\x7fhigh",                               // High ASCII bytes
    "file\u{2028}with\u{2028}line\u{2028}separator",      // Unicode line separator
    "file\u{2029}with\u{2029}paragraph\u{2029}separator", // Unicode paragraph separator
    // Control characters
    "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
    "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
    // Format string attacks
    "%s%s%s%s%s%s%s%s%s%s",
    "%x%x%x%x%x%x%x%x%x%x",
    "%n%n%n%n%n%n%n%n%n%n",
    // Path traversal attempts
    "../../../etc/passwd",
    "..\\..\\..\\windows\\system32\\config\\sam",
    "/etc/shadow",
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/proc/self/mem",
    "/proc/self/environ",
    "/proc/version",
    "/etc/hosts",
    "/etc/resolv.conf",
    // Potential code execution via file extensions or patterns
    "*.sh",
    "*.bat",
    "*.cmd",
    "*.exe",
    "*.dll",
    "*.so",
    "*.dylib",
    "test.sh;chmod+x+/tmp/evil",
    "innocuous.txt;rm -rf /",
    // Large/complex patterns
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // Very long pattern
    "../../../../../../../../../../../../../../../../../..",        // Deep path traversal
    // Binary/non-UTF8 sequences that might cause parsing issues
    "file\x00with\x00null\x7f\x1b\x1a",
];

// Extended malicious patterns for comprehensive testing
fn get_extended_malicious_patterns() -> Vec<String> {
    let mut patterns = Vec::new();

    // Generate variations with different shell metacharacters combined
    let metacharacters = &[
        ";", "&", "|", "$", "`", "(", ")", "{", "}", "[", "]", "\"", "'", "\\", "*", "?",
    ];

    for i in 0..metacharacters.len() {
        for j in (i + 1)..metacharacters.len() {
            patterns.push(format!(
                "file{}with{}chars",
                metacharacters[i], metacharacters[j]
            ));
        }
    }

    // Generate patterns with encoding variations
    for encoding in &["utf8", "iso8859-1", "cp1252"] {
        patterns.push(format!("file_encoded_in_{encoding}"));
    }

    // Build a pattern from bytes that include invalid UTF-8 (0xff, 0xfe).
    // from_utf8_lossy replaces those bytes with U+FFFD, so the gitignore the
    // plugin sees contains replacement characters and an embedded NUL rather
    // than the raw bytes; that is the realistic input fs::write can produce.
    let non_utf8_bytes = [
        b"file".to_vec(),
        vec![0xff, 0xfe, 0x00, 0x00],
        b"with".to_vec(),
        vec![0xff, 0xfe],
        b"non-utf8".to_vec(),
    ]
    .concat();

    patterns.push(String::from_utf8_lossy(&non_utf8_bytes).to_string());

    patterns
}

// Very large gitignore patterns for stress testing
fn get_large_malicious_patterns() -> Vec<String> {
    (0..1000).map(|i| format!("large_pattern_{i}")).collect()
}

// Combine all malicious patterns for testing
fn get_all_malicious_patterns() -> Vec<String> {
    let mut patterns = MALICIOUS_GITIGNORE_PATTERNS
        .iter()
        .map(|&s| s.to_string())
        .collect::<Vec<_>>();
    patterns.extend(get_extended_malicious_patterns());
    patterns.extend(get_large_malicious_patterns());
    patterns
}

struct TestContext {
    temp_dir: TempDir,
    test_repo_path: PathBuf,
    project_root: PathBuf,
    plugin_path: PathBuf,
    config_home: PathBuf,
    _test_id: String,
}

impl TestContext {
    fn new() -> Result<Self> {
        setup_logger();
        let temp_dir = TempDir::new().context("Failed to create temp directory")?;
        let test_repo_path = temp_dir.path().join("test_repo");
        let config_home = temp_dir.path().join("config");

        let project_root = std::env::current_dir().context("Failed to get current directory")?;
        let plugin_path = project_root.join("git-prompt-watcher.plugin.zsh");

        if !plugin_path.exists() {
            return Err(anyhow!(
                "Plugin file not found at {}",
                plugin_path.display()
            ));
        }

        // Create isolated XDG_CONFIG_HOME directory structure
        fs::create_dir_all(&config_home).context("Failed to create config directory")?;
        let git_config_dir = config_home.join("git");
        fs::create_dir_all(&git_config_dir).context("Failed to create git config directory")?;

        // Generate unique test ID using timestamp and random number
        let test_id = format!(
            "test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );

        Ok(Self {
            temp_dir,
            test_repo_path,
            project_root,
            plugin_path,
            config_home,
            _test_id: test_id,
        })
    }

    fn create_test_repo(&self) -> Result<Repository> {
        fs::create_dir_all(&self.test_repo_path).context("Failed to create test repo directory")?;
        let repo = Repository::init(&self.test_repo_path)
            .context("Failed to initialize git repository")?;

        let mut config = repo.config().context("Failed to get repo config")?;
        config
            .set_str("user.email", TEST_EMAIL)
            .context("Failed to set user email")?;
        config
            .set_str("user.name", TEST_USER)
            .context("Failed to set user name")?;

        self.create_and_commit_file(&repo, "README.md", "# Test repo\n", "Initial commit")?;
        Ok(repo)
    }

    fn create_and_commit_file(
        &self,
        repo: &Repository,
        filename: &str,
        content: &str,
        commit_msg: &str,
    ) -> Result<PathBuf> {
        let file_path = self.test_repo_path.join(filename);
        fs::write(&file_path, content).context("Failed to write file")?;

        let mut index = repo.index().context("Failed to get repo index")?;
        index
            .add_path(Path::new(filename))
            .context("Failed to add file to index")?;
        index.write().context("Failed to write index")?;

        let tree_id = index.write_tree().context("Failed to write tree")?;
        let tree = repo.find_tree(tree_id).context("Failed to find tree")?;
        let signature = Signature::new(TEST_USER, TEST_EMAIL, &Time::new(0, 0))
            .context("Failed to create signature")?;

        let parent_commit = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
        let parents: Vec<_> = parent_commit.iter().collect();

        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            commit_msg,
            &tree,
            &parents,
        )
        .context("Failed to create commit")?;

        Ok(file_path)
    }

    fn get_unique_attack_path(&self, attack_name: &str) -> PathBuf {
        self.temp_dir.path().join(format!("attack_{attack_name}"))
    }

    fn get_zsh_child(&self, cwd: Option<&Path>, use_starship: bool) -> Result<OsSession> {
        self.get_zsh_child_with(cwd, use_starship, &[], "")
    }

    /// Like `get_zsh_child`, with extra environment variables for the shell and
    /// zsh code that runs before the plugin is sourced.
    fn get_zsh_child_with(
        &self,
        cwd: Option<&Path>,
        use_starship: bool,
        env: &[(&str, &str)],
        prelude: &str,
    ) -> Result<OsSession> {
        let cwd = cwd.unwrap_or(&self.test_repo_path);

        let common_setup = r#"
# Disable first-time user configuration
setopt NO_GLOBAL_RCS
setopt NO_RCS

# Add fswatch to PATH
export PATH="/opt/homebrew/bin:$PATH"

# Skip any interactive setup
DISABLE_AUTO_UPDATE=true
DISABLE_UPDATE_PROMPT=true

# No trap on a terminating signal: one here would override the plugin's own
# handling of it and hide from these tests how a real shell behaves.
"#;

        let specific_setup = if use_starship {
            r#"
# Set up Starship
export STARSHIP_CONFIG="$GPW_PROJECT_ROOT/tests/starship.toml"
eval "$(starship init zsh)"

# Load the plugin after starship
source "$GPW_PLUGIN_PATH"

# Custom marker for prompt detection
export PROMPT_MARKER="PROMPT_READY"
precmd_functions+=(echo_marker)
echo_marker() { echo "$PROMPT_MARKER" }
"#
        } else {
            r#"
# Load the plugin
source "$GPW_PLUGIN_PATH"

# Simple prompt for testing
export PS1="test> "

# Custom marker for prompt detection
export PROMPT_MARKER="PROMPT_READY"
precmd() { echo "$PROMPT_MARKER" }
"#
        };

        let zshrc_content = format!("{common_setup}{prelude}{specific_setup}");
        let zshrc_path = self.temp_dir.path().join(".zshrc");
        fs::write(&zshrc_path, zshrc_content).context("Failed to write .zshrc")?;

        let mut command = Command::new("zsh");
        command.arg("-i"); // Start an interactive shell
        command.env("TERM", "xterm-256color");
        command.env("ZDOTDIR", self.temp_dir.path());
        command.env("GPW_PLUGIN_PATH", &self.plugin_path);
        command.env("GPW_TEMP_DIR", self.temp_dir.path());
        command.env("GPW_PROJECT_ROOT", &self.project_root);
        command.env(
            "GPW_USE_STARSHIP",
            if use_starship { "true" } else { "false" },
        );
        // Isolate Git configuration using XDG_CONFIG_HOME. Git reads ~/.gitconfig
        // after the XDG file, so the user's own settings, such as
        // core.excludesFile, would override the tests' unless it is replaced.
        command.env("XDG_CONFIG_HOME", &self.config_home);
        command.env("GIT_CONFIG_GLOBAL", self.config_home.join("git/config"));
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        // The terminal running the tests must not turn on focus reporting.
        for key in ["TERM_PROGRAM", "TMUX", "STY"] {
            command.env_remove(key);
        }
        for (key, value) in env {
            command.env(key, value);
        }
        command.current_dir(cwd);

        let mut session =
            expectrl::Session::spawn(command).context("Failed to spawn Zsh session")?;
        session.set_expect_timeout(Some(Duration::from_secs(5)));

        session.expect(Regex(PROMPT_MARKER))?;

        Ok(session)
    }
}

/// Polls the system to check if the fswatch process with the given PID is running.
fn is_fswatch_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut sys = System::new().expect("Failed to initialize process monitoring");
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    sys.process(sysinfo::Pid::from(pid as usize))
        .is_some_and(|p| {
            p.status() != sysinfo::ProcessStatus::Zombie
                && p.name().to_string_lossy().contains("fswatch")
        })
}

/// Linux names a process after the program it executes before it publishes the
/// program's arguments, so a process that `is_fswatch_running` has just found can
/// still show an empty command line.
fn watched_paths(pid: u32) -> Result<Vec<PathBuf>> {
    let pid = sysinfo::Pid::from(pid as usize);
    let mut sys = System::new().context("Failed to initialize process monitoring")?;
    let start = std::time::Instant::now();
    loop {
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[pid]),
            true,
            sysinfo::ProcessRefreshKind::nothing().with_cmd(sysinfo::UpdateKind::Always),
        );
        let process = sys
            .process(pid)
            .context("Watcher process exited before its watch paths could be read")?;
        let args = process.cmd();
        if let Some(separator) = args.iter().position(|arg| arg == "--") {
            return Ok(args[separator + 1..].iter().map(PathBuf::from).collect());
        }
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "Watcher command has no path separator: {args:?}"
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn add_local_submodule(parent: &Repository, source: &Path, path: &str) -> Result<Repository> {
    let url = source
        .to_str()
        .context("Submodule source path is not UTF-8")?;
    let mut submodule = parent.submodule(url, Path::new(path), true)?;
    let repo = submodule.clone(None)?;
    submodule.add_finalize()?;
    Ok(repo)
}

/// Waits until the shell names a running fswatch. The helper reports each
/// fswatch it starts, and the shell reads that while it waits for input.
async fn wait_for_fswatch_to_start(session: &mut OsSession) -> Result<u32> {
    let start = tokio::time::Instant::now();
    let mut pid = 0;
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        pid = get_watcher_pid(session)?;
        if is_fswatch_running(pid) {
            return Ok(pid);
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!(
        "fswatch process with PID {pid} did not start within timeout"
    ))
}

/// Waits for the fswatch process to terminate by polling the system.
async fn wait_for_process_termination(pid: u32) -> Result<()> {
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        if !is_fswatch_running(pid) {
            return Ok(());
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("Process {pid} did not terminate within timeout"))
}

/// Reads the PID of the session's own shell.
fn shell_pid(session: &mut OsSession) -> Result<Pid> {
    session.send_line("echo \"SHELLPID:$$:\"")?;
    let output = session.expect(Regex(r"SHELLPID:(\d+):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let pid: i32 = full_match
        .strip_prefix("SHELLPID:")
        .context("Failed to strip prefix from shell PID match")?
        .strip_suffix(":")
        .context("Failed to strip suffix from shell PID match")?
        .parse()?;
    session.expect(Regex(SHELL_PROMPT))?;
    Ok(Pid::from_raw(pid))
}

/// Runs a job in the foreground of the shell and returns its PID. The job
/// reports its own PID because it outlives the shell waiting on it, and the
/// test has to reap it once that shell is gone.
fn start_foreground_job(session: &mut OsSession) -> Result<Pid> {
    session.send_line("sh -c 'echo JOBPID:$$: ; exec sleep 30'")?;
    let output = session.expect(Regex(r"JOBPID:(\d+):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let pid: i32 = full_match
        .strip_prefix("JOBPID:")
        .context("Failed to strip prefix from job PID match")?
        .strip_suffix(":")
        .context("Failed to strip suffix from job PID match")?
        .parse()?;
    Ok(Pid::from_raw(pid))
}

/// Reads what the shell has written so far, keeping it for later expects. After
/// accepting a line or running a widget, zsh sets terminal modes with
/// TCSADRAIN, which on macOS blocks until that output has been read, so a test
/// waiting on anything but the terminal must keep reading it.
fn read_pending_output(session: &mut OsSession) -> Result<()> {
    match session.is_matched(expectrl::Eof) {
        Ok(_) | Err(expectrl::Error::Eof) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// A process this test suite spawned stays visible as a zombie until it is
/// reaped, which counts as exited here.
fn has_exited(system: &mut System, pid: Pid) -> Result<bool> {
    let pid = sysinfo::Pid::from(usize::try_from(pid.as_raw()).context("PID was negative")?);
    system.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    Ok(system
        .process(pid)
        .is_none_or(|process| process.status() == sysinfo::ProcessStatus::Zombie))
}

async fn wait_for_shell_exit(pid: Pid) -> Result<()> {
    let start = tokio::time::Instant::now();
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        if has_exited(&mut system, pid)? {
            return Ok(());
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("Shell {pid} did not exit within timeout"))
}

/// Like `wait_for_shell_exit`, for a shell that has to run what the test sent
/// it before it exits.
async fn wait_for_shell_exit_reading(session: &mut OsSession, pid: Pid) -> Result<()> {
    let start = tokio::time::Instant::now();
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        read_pending_output(session)?;
        if has_exited(&mut system, pid)? {
            return Ok(());
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("Shell {pid} did not exit within timeout"))
}

async fn wait_for_watcher_restart(session: &mut OsSession, old: u32) -> Result<u32> {
    let start = tokio::time::Instant::now();
    loop {
        let pid = get_watcher_pid(session)?;
        if pid != old && is_fswatch_running(pid) {
            return Ok(pid);
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("The watcher was not restarted"));
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Waits until the shell names a running watcher other than `old`, whatever
/// the process is called. macOS names a script after its interpreter, so a
/// stand-in fswatch there runs as `sh`.
async fn wait_for_stand_in_watcher(session: &mut OsSession, old: u32) -> Result<u32> {
    let start = tokio::time::Instant::now();
    loop {
        let pid = get_watcher_pid(session)?;
        if pid != 0 && pid != old && process_running(Pid::from_raw(i32::try_from(pid)?))? {
            return Ok(pid);
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("The stand-in fswatch did not start"));
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Helper function to get watcher PID from shell session (backwards compatibility)
fn get_watcher_pid(session: &mut OsSession) -> Result<u32> {
    session.send_line("echo \"WATCHERPID:$_gpw_fswatch_pid:\"")?;
    let output = session.expect(Regex(r"WATCHERPID:(\d*):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let pid_str = full_match
        .strip_prefix("WATCHERPID:")
        .context("Failed to strip prefix from PID match")?
        .strip_suffix(":")
        .context("Failed to strip suffix from PID match")?;
    session.expect(Regex(SHELL_PROMPT))?;
    if pid_str.is_empty() {
        return Ok(0);
    }
    Ok(pid_str.parse()?)
}

/// Polls for a prompt change by repeatedly triggering new prompts and checking for the expected pattern
async fn wait_for_prompt_change(
    session: &mut OsSession,
    pattern: &str,
    context_msg: &str,
) -> Result<()> {
    let start = tokio::time::Instant::now();
    let timeout = Duration::from_secs(2);
    let mut attempt = 0;

    while start.elapsed() < timeout {
        attempt += 1;

        // Trigger a new prompt
        session.send_line("")?;

        // Try to match the pattern
        if let Ok(_output) = session.expect(Regex(pattern)) {
            return Ok(());
        }

        // Small delay before next attempt
        sleep(Duration::from_millis(100)).await;
    }

    Err(anyhow!(
        "Prompt change pattern '{pattern}' not found after {attempt} attempts in context: {context_msg}"
    ))
}

#[tokio::test]
async fn test_prerequisites() -> Result<()> {
    // Check if fswatch is available
    let output = Command::new("fswatch").arg("--version").output().context(
        "Failed to run fswatch command - ensure it's installed via `brew install fswatch`",
    )?;

    if !output.status.success() {
        return Err(anyhow!(
            "fswatch command failed - ensure it's properly installed"
        ));
    }

    Ok(())
}

#[tokio::test]
async fn test_plugin_loads_without_error() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Basic smoke test - if we get here without panicking, plugin loaded successfully
    child.send_line("echo 'Plugin loaded successfully'")?;
    child.expect(Regex("Plugin loaded successfully"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

#[tokio::test]
async fn test_fswatch_basic_functionality() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Check if watcher starts
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(watcher_pid > 0, "Watcher PID should be valid");

    // Check if fswatch process is actually running
    assert!(
        is_fswatch_running(watcher_pid),
        "fswatch process should be running"
    );

    Ok(())
}

#[tokio::test]
async fn test_file_change_triggers_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create a new file to trigger fswatch
    ctx.create_and_commit_file(&repo, "new_file.txt", "new content", "Add new file")?;

    // Give fswatch time to detect the change
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Watcher should still be running
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should still be running after file change"
    );

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_in_git_repo() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Watcher should start automatically
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(watcher_pid > 0, "Watcher should start in git repository");

    Ok(())
}

#[tokio::test]
async fn test_watcher_stops_outside_git_repo() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get initial watcher PID
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Move outside the git repository
    child.send_line(format!("cd {}", ctx.temp_dir.path().display()))?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;

    wait_for_process_termination(watcher_pid)
        .await
        .context("Watcher should stop outside git repo")?;

    Ok(())
}

async fn wait_for_file_contents(path: &Path, expected: &str) -> Result<()> {
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        match fs::read_to_string(path) {
            Ok(contents) if contents == expected => return Ok(()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!(
        "Timed out waiting for {} to contain {expected:?}",
        path.display()
    ))
}

async fn focus_test_barrier(ctx: &TestContext, child: &mut OsSession) -> Result<()> {
    let path = ctx.temp_dir.path().join("focus_barrier");
    if path.exists() {
        fs::remove_file(&path)?;
    }
    child.send("\x1d")?;
    wait_for_file_contents(&path, "ready\n").await
}

fn count_lines(path: &Path) -> Result<usize> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(contents.lines().count()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

const CHANGE_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Changes a file in the repository until `log` has at least `want` lines, and
/// returns its contents. The first fswatch may not watch the tree yet, so the
/// change repeats until one is seen. With `read_output` the terminal output is
/// consumed meanwhile, for tests that do not inspect it.
async fn change_until_logged(
    ctx: &TestContext,
    child: &mut OsSession,
    log: &Path,
    want: usize,
    read_output: bool,
) -> Result<String> {
    change_file_until_logged(
        child,
        &ctx.test_repo_path.join("changed.txt"),
        log,
        want,
        read_output,
    )
    .await
}

/// Like `change_until_logged`, changing `file`.
async fn change_file_until_logged(
    child: &mut OsSession,
    file: &Path,
    log: &Path,
    want: usize,
    read_output: bool,
) -> Result<String> {
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    loop {
        if start.elapsed() >= CHANGE_RETRY_INTERVAL * writes {
            writes += 1;
            fs::write(file, format!("{writes}\n"))?;
        }
        if read_output {
            read_pending_output(child)?;
        }
        if count_lines(log)? >= want {
            return Ok(fs::read_to_string(log)?);
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!(
                "No redraw reached {} (wanted {want})",
                log.display()
            ));
        }
        sleep(POLL_INTERVAL).await;
    }
}

async fn change_until_output(
    ctx: &TestContext,
    child: &mut OsSession,
    pattern: &str,
) -> Result<()> {
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    loop {
        if start.elapsed() >= CHANGE_RETRY_INTERVAL * writes {
            writes += 1;
            fs::write(
                ctx.test_repo_path.join("changed.txt"),
                format!("{writes}\n"),
            )?;
        }
        if child
            .check(Regex(pattern))
            .is_ok_and(|found| !found.is_empty())
        {
            return Ok(());
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("No redraw matched {pattern:?}"));
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Inside a repository, so that the watcher's zle -F handler redraws on the
/// changes these tests make.
fn focus_test_child(ctx: &TestContext, terminal: &str) -> Result<OsSession> {
    focus_test_child_with(ctx, terminal, "")
}

fn focus_test_child_with(ctx: &TestContext, terminal: &str, prelude: &str) -> Result<OsSession> {
    ctx.create_test_repo()?;
    ctx.get_zsh_child_with(
        None,
        false,
        &[
            ("TERM_PROGRAM", terminal),
            ("TERM", "xterm-256color"),
            ("TMUX", ""),
            ("STY", ""),
        ],
        &format!(
            "{prelude}{}",
            r#"
setopt NO_UNSET
bindkey -e
_gpw_test_barrier() {
    print -r -- "$BUFFER" > "$GPW_TEMP_DIR/focus_buffer"
    print -r -- ready > "$GPW_TEMP_DIR/focus_barrier"
}
zle -N _gpw_test_barrier
for keymap in emacs viins vicmd; do
    bindkey -M "$keymap" '^]' _gpw_test_barrier
done
zle-line-init() { print -r -- init >> "$GPW_TEMP_DIR/focus_hooks" }
zle-line-finish() { print -r -- finish >> "$GPW_TEMP_DIR/focus_hooks" }
zle -N zle-line-init
zle -N zle-line-finish
"#
        ),
    )
}

/// The real fswatch can report one change as several batches, each of which
/// reaches the shell as a redraw of its own, so a test that counts redraws
/// asks for the batches itself: the stand-in reports one for each of the
/// files `1`, `2` and so on that appear in `requests`.
fn batch_requests_prelude(ctx: &TestContext, requests: &Path) -> Result<String> {
    path_stub_prelude(
        ctx,
        "fswatch-bin",
        "fswatch",
        &format!(
            "#!/bin/sh\n\
             n=0\n\
             while :; do\n\
             if [ -e '{requests}'/$((n + 1)) ]; then\n\
             n=$((n + 1))\n\
             printf '%s\\nNoOp\\n' '{requests}'/$n\n\
             fi\n\
             sleep 0.01\n\
             done\n",
            requests = requests.display(),
        ),
    )
}

async fn request_redraw(requests: &Path, asked: &mut usize, log: &Path) -> Result<()> {
    *asked += 1;
    fs::write(requests.join(asked.to_string()), "")?;
    let start = tokio::time::Instant::now();
    while count_lines(log)? < *asked {
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("Redraw {asked} did not reach {}", log.display()));
        }
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

#[tokio::test]
async fn test_focus_defers_prompt_updates_without_output() -> Result<()> {
    for terminal in ["iTerm.app", "ghostty"] {
        for keymap in ["emacs", "viins", "vicmd"] {
            let ctx = TestContext::new()?;
            let requests = ctx.temp_dir.path().join("requests");
            fs::create_dir(&requests)?;
            let mut asked = 0;
            let mut child =
                focus_test_child_with(&ctx, terminal, &batch_requests_prelude(&ctx, &requests)?)?;
            child.expect("\x1b[?1004h")?;
            let main_keymap = if keymap == "vicmd" { "viins" } else { keymap };
            child.send_line(format!(
                "functions[_gpw_reset_prompt]=$'print -r -- handled >> \"$GPW_TEMP_DIR/focus_signals\"\\n'$functions[_gpw_reset_prompt]; bindkey -A {main_keymap} main"
            ))?;
            child.expect("\x1b[?1004l")?;
            child.expect("\x1b[?1004h")?;
            focus_test_barrier(&ctx, &mut child).await?;
            child.check(Regex("(?s).+"))?;

            let signals = ctx.temp_dir.path().join("focus_signals");
            request_redraw(&requests, &mut asked, &signals).await?;
            focus_test_barrier(&ctx, &mut child).await?;
            child.check(Regex("(?s).+"))?;

            child.send("\x1b[I\x1b[O\x1b[I")?;
            focus_test_barrier(&ctx, &mut child).await?;
            assert!(
                !child.is_matched(Regex("(?s).+"))?,
                "Focus events without pending updates must be silent ({terminal}, {keymap})"
            );

            child.send("echo preserved")?;
            if keymap == "vicmd" {
                child.send("\x1b")?;
                sleep(Duration::from_millis(500)).await;
            }
            focus_test_barrier(&ctx, &mut child).await?;
            child.check(Regex("(?s).+"))?;
            child.send("\x1b[O")?;
            focus_test_barrier(&ctx, &mut child).await?;

            for _ in 0..3 {
                request_redraw(&requests, &mut asked, &signals).await?;
            }
            focus_test_barrier(&ctx, &mut child).await?;
            assert!(
                !child.is_matched(Regex("(?s).+"))?,
                "Unfocused redraws must emit no bytes ({terminal}, {keymap})"
            );

            child.send("\x1b[I")?;
            focus_test_barrier(&ctx, &mut child).await?;
            let output = child.check(Regex("(?s).+"))?;
            let output = String::from_utf8_lossy(output.as_bytes());
            assert_eq!(output.matches(SHELL_PROMPT).count(), 1, "{output:?}");
            assert_eq!(
                fs::read_to_string(ctx.temp_dir.path().join("focus_buffer"))?,
                "echo preserved\n",
                "{terminal}, {keymap}, redraw: {output:?}"
            );

            child.send("\x1b[I")?;
            focus_test_barrier(&ctx, &mut child).await?;
            assert!(!child.is_matched(Regex("(?s).+"))?);

            request_redraw(&requests, &mut asked, &signals).await?;
            child.expect(SHELL_PROMPT)?;
            child.send_line("")?;
            child.expect("\x1b[?1004l")?;
            child.expect("preserved\r\n")?;
            child.expect("\x1b[?1004h")?;
            focus_test_barrier(&ctx, &mut child).await?;
            assert_eq!(
                fs::read_to_string(ctx.temp_dir.path().join("focus_hooks"))?,
                "init\nfinish\ninit\nfinish\ninit\n"
            );
            child.send_line("exit")?;
            child.expect("\x1b[?1004l")?;
            child.expect(expectrl::Eof)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_focus_reporting_leaves_other_terminals_unchanged() -> Result<()> {
    let ctx = TestContext::new()?;
    let mut child = focus_test_child(&ctx, "other-terminal")?;
    focus_test_barrier(&ctx, &mut child).await?;
    let output = child.check(Regex("(?s).+"))?;
    assert!(!String::from_utf8_lossy(output.as_bytes()).contains("1004"));
    change_until_output(&ctx, &mut child, SHELL_PROMPT).await?;
    Ok(())
}

#[tokio::test]
async fn test_focus_reporting_pauses_during_incremental_search() -> Result<()> {
    let ctx = TestContext::new()?;
    let mut child = focus_test_child(&ctx, "iTerm.app")?;
    child.expect("\x1b[?1004h")?;
    child.send_line("echo search-needle")?;
    child.expect("\x1b[?1004l")?;
    child.expect("\x1b[?1004h")?;
    child.send("\x12")?;
    child
        .expect("\x1b[?1004l")
        .context("Entering search must disable focus reporting")?;
    child.send("search-needle")?;
    child.send("\x05")?;
    child
        .expect("\x1b[?1004h")
        .context("Leaving search must enable focus reporting")?;
    focus_test_barrier(&ctx, &mut child).await?;
    assert_eq!(
        fs::read_to_string(ctx.temp_dir.path().join("focus_buffer"))?,
        "echo search-needle\n"
    );
    Ok(())
}

/// Redraws run from the `_gpw_on_output` widget, which zle calls only while it
/// waits for input. A trap runs wherever its signal lands, even while zle draws
/// the prompt, and a reset-prompt from there loses output or crashes the shell.
/// So the plugin has no traps, and nothing signals the shell.
#[tokio::test]
async fn test_redraws_and_restarts_run_from_zle_handler() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(
        &mut child,
        &format!(
            "functions[_gpw_reset_prompt]=\"print -r -- \\${{(j: :)funcstack}} >> '{}'\"$'\\n'$functions[_gpw_reset_prompt]",
            redraws.display(),
        ),
    )?;

    assert_eq!(
        shell_value(&mut child, "${(j: :)${(@M)${(@k)functions}:#TRAP*}}")?,
        "",
        "The plugin defines a trap function"
    );
    let traps = ctx.temp_dir.path().join("traps");
    run_quietly(&mut child, &format!("trap > '{}'", traps.display()))?;
    assert_eq!(fs::read_to_string(&traps)?, "", "The plugin sets a trap");
    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    let handlers = fs::read_to_string(handlers)?;
    assert_eq!(
        handlers.matches("_gpw_on_output").count(),
        1,
        "{handlers:?}"
    );

    let logged = change_until_logged(&ctx, &mut child, &redraws, 1, true).await?;
    assert!(
        logged
            .lines()
            .all(|line| line.contains("_gpw_on_output") && !line.contains("TRAP")),
        "A change redrew from outside the handler: {logged:?}"
    );

    // A restart of fswatch is followed by a redraw, also from the handler.
    let handled = count_lines(&redraws)?;
    fs::write(ctx.test_repo_path.join(".gitignore"), "*.log\n")?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("A .gitignore change did not restart the watcher")?;
    let logged = change_until_logged(&ctx, &mut child, &redraws, handled + 1, true).await?;
    assert!(
        logged
            .lines()
            .all(|line| line.contains("_gpw_on_output") && !line.contains("TRAP")),
        "A restart redrew from outside the handler: {logged:?}"
    );
    Ok(())
}

fn log_redraws(path: &Path) -> String {
    format!(
        "functions[_gpw_reset_prompt]=\"print -r -- redraw >> '{}'\"$'\\n'$functions[_gpw_reset_prompt]",
        path.display()
    )
}

fn hold_prelude(started: &Path, release: &Path) -> String {
    format!(
        "zmodload zsh/zselect; hold() {{ : > '{}'; until [[ -e '{}' ]]; do zselect -t 5; done }}",
        started.display(),
        release.display()
    )
}

/// Makes sure fswatch watches the tree and that no redraw is on its way.
async fn settle_watcher(ctx: &TestContext, child: &mut OsSession, log: &Path) -> Result<()> {
    change_until_logged(ctx, child, log, 1, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(child)?;
    fs::remove_file(log)?;
    Ok(())
}

/// Logs redraws, then changes a file until one is seen: fswatch reports its PID
/// before it watches anything, so a change made at once can go unseen.
async fn wait_until_watching(ctx: &TestContext, child: &mut OsSession) -> Result<()> {
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(child, &log_redraws(&redraws))?;
    settle_watcher(ctx, child, &redraws).await
}

async fn wait_for_file(path: &Path, child: &mut OsSession) -> Result<()> {
    let start = tokio::time::Instant::now();
    while !path.exists() {
        read_pending_output(child)?;
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("{} was not created", path.display()));
        }
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

async fn change_in_batches(ctx: &TestContext) -> Result<()> {
    for index in 0..5 {
        fs::write(ctx.test_repo_path.join("batch.txt"), format!("{index}\n"))?;
        sleep(Duration::from_millis(300)).await;
    }
    sleep(Duration::from_millis(700)).await;
    Ok(())
}

/// Batches that arrive while a widget runs all ask for the same redraw, so
/// however many there are, the handler redraws once when zle is idle.
#[tokio::test]
async fn test_a_backlog_of_redraw_requests_redraws_once() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    let started = ctx.temp_dir.path().join("started");
    let release = ctx.temp_dir.path().join("release");
    run_quietly(
        &mut child,
        &format!(
            "{}; {}; bindkey -e; zle -N hold; bindkey '^]' hold",
            log_redraws(&redraws),
            hold_prelude(&started, &release)
        ),
    )?;
    settle_watcher(&ctx, &mut child, &redraws).await?;

    child.send("\x1d")?;
    wait_for_file(&started, &mut child).await?;
    change_in_batches(&ctx).await?;
    assert!(!redraws.exists(), "The prompt was redrawn during a widget");
    fs::write(&release, "")?;

    wait_for_file(&redraws, &mut child).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;
    let logged = fs::read_to_string(&redraws)?;
    assert_eq!(logged.lines().count(), 1, "{logged:?}");
    Ok(())
}

/// A command that keeps changing the work tree leaves thousands of requests in
/// the pipe, which the next prompt reads before it is drawn.
#[tokio::test]
async fn test_a_long_backlog_of_helper_lines_is_read_quickly() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    run_quietly(
        &mut child,
        "zmodload zsh/datetime; float _gpw_test_seconds; \
         repeat 9000 _gpw_buffer+=$'redraw\\n'; \
         _gpw_test_seconds=$EPOCHREALTIME; _gpw_read; \
         (( _gpw_test_seconds = EPOCHREALTIME - _gpw_test_seconds ))",
    )?;
    let seconds: f64 = shell_value(&mut child, "$_gpw_test_seconds")?.parse()?;
    assert!(seconds < 2.0, "Reading 9000 queued lines took {seconds} s");
    assert_eq!(shell_value(&mut child, "${#_gpw_buffer}")?, "0");
    Ok(())
}

/// What changed while a command ran is on the prompt drawn once it ends, so
/// redrawing that prompt for it is a repeat.
#[tokio::test]
async fn test_requests_made_during_a_command_do_not_redraw_the_next_prompt() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    let started = ctx.temp_dir.path().join("started");
    let release = ctx.temp_dir.path().join("release");
    run_quietly(
        &mut child,
        &format!(
            "{}; {}",
            log_redraws(&redraws),
            hold_prelude(&started, &release)
        ),
    )?;
    settle_watcher(&ctx, &mut child, &redraws).await?;

    child.send_line("hold")?;
    wait_for_file(&started, &mut child).await?;
    change_in_batches(&ctx).await?;
    fs::write(&release, "")?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;
    assert!(
        !redraws.exists(),
        "A change made during a command redrew the next prompt"
    );

    // Control: the same log records a redraw for a change made at the prompt.
    change_until_logged(&ctx, &mut child, &redraws, 1, true).await?;
    Ok(())
}

fn log_handler_runs(path: &Path) -> String {
    format!(
        "functions[_gpw_on_output]=\"print -r -- handled >> '{}'\"$'\\n'$functions[_gpw_on_output]",
        path.display()
    )
}

/// A redraw wipes the completion list shown below the prompt, so none happens
/// for as long as the completion is the last widget the user ran, however many
/// changes arrive. After the first run of the handler, `LASTWIDGET` names the
/// handler itself.
#[tokio::test]
async fn test_redraws_wait_while_a_completion_list_is_shown() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    for name in ["alpha1", "alpha2"] {
        fs::write(ctx.test_repo_path.join(name), "")?;
    }
    let redraws = ctx.temp_dir.path().join("redraws");
    let handled = ctx.temp_dir.path().join("handled");
    let prelude = format!(
        "autoload -Uz compinit; compinit -u -d \"$GPW_TEMP_DIR/zcompdump\"\n\
         bindkey -e\n\
         _gpw_test_reset() {{ print -r -- redraw >> '{}'; zle .reset-prompt }}\n\
         zle -N reset-prompt _gpw_test_reset\n",
        redraws.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    wait_for_fswatch_to_start(&mut child).await?;
    run_quietly(&mut child, &log_handler_runs(&handled))?;
    settle_watcher(&ctx, &mut child, &redraws).await?;
    fs::remove_file(&handled)?;

    child.send("ls al\t")?;
    child.expect("alpha")?;
    change_until_logged(&ctx, &mut child, &handled, 2, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;
    assert!(
        !redraws.exists(),
        "The prompt was redrawn over a completion list: {}",
        fs::read_to_string(&redraws).unwrap_or_default()
    );

    // Without this, the test would also pass if redraws never happened.
    child.send("x")?;
    change_until_logged(&ctx, &mut child, &redraws, 1, true).await?;
    Ok(())
}

/// zle calls a handler again at once for as long as its descriptor reports an
/// error, so when the helper's descriptor is closed behind the plugin's back the
/// handler has to drop it, stop the helper and clear its state. Where zle
/// watches descriptors with select, as on macOS, the handler is never called
/// for it and the next prompt does the same.
#[tokio::test]
async fn test_shell_does_not_spin_when_the_helper_descriptor_is_closed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(
        &mut child,
        &format!(
            "{}; close_fd() {{ exec {{_gpw_helper_fd}}>&- }}; \
             bindkey -e; zle -N close_fd; bindkey '^]' close_fd",
            log_redraws(&redraws)
        ),
    )?;

    child.send("\x1d")?;
    sleep(HANDLER_SETTLE_TIME).await;
    read_pending_output(&mut child)?;
    child.send_line("")?;
    wait_for_helper_state_cleared(&mut child)
        .await
        .context("The shell kept the state of a helper it cannot read")?;

    let mut system = System::new().context("Failed to initialize process monitoring")?;
    assert!(
        has_exited(&mut system, Pid::from_raw(helper))?,
        "The helper outlived the descriptor the shell read it through"
    );
    wait_for_process_termination(fswatch)
        .await
        .context("fswatch outlived its helper")?;

    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    assert_eq!(fs::read_to_string(handlers)?, "");
    assert!(
        !redraws.exists(),
        "The handler redrew the prompt for a closed descriptor: {}",
        fs::read_to_string(&redraws)
            .unwrap_or_default()
            .lines()
            .count()
    );
    Ok(())
}

/// A redirection saves the descriptor it replaces in the lowest free one. A
/// helper started at a prompt holds that one, so a read from it that redirected
/// anything would read the saved terminal in its place once it is closed.
#[tokio::test]
async fn test_shell_does_not_spin_when_the_lowest_helper_descriptor_is_closed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let mut child = ctx.get_zsh_child(Some(&outside), false)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    run_quietly(&mut child, "fd=$_gpw_helper_fd; exec {fd}<&-")?;
    wait_for_helper_state_cleared(&mut child)
        .await
        .context("The shell kept the state of a helper it cannot read")?;

    let mut system = System::new().context("Failed to initialize process monitoring")?;
    assert!(
        has_exited(&mut system, Pid::from_raw(helper))?,
        "The helper outlived the descriptor the shell read it through"
    );
    wait_for_process_termination(fswatch)
        .await
        .context("fswatch outlived its helper")?;
    Ok(())
}

/// A shell started by one that loaded the plugin under `ALL_EXPORT` inherits
/// the helper's descriptor and PID, which here name the shell's own terminal and
/// init. The shell must neither close that descriptor nor mistake the PID for
/// its helper.
#[tokio::test]
async fn test_helper_state_from_the_environment_is_ignored() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("_gpw_helper_fd", "1"), ("_gpw_helper_pid", "1")],
        "",
    )?;
    wait_for_fswatch_to_start(&mut child).await?;

    let fd = shell_value(&mut child, "$_gpw_helper_fd")?;
    assert_ne!(fd, "1");
    assert_ne!(shell_value(&mut child, "$_gpw_helper_pid")?, "1");
    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    let handlers = fs::read_to_string(handlers)?;
    assert!(
        handlers.contains(&format!("zle -F -w {fd} _gpw_on_output")),
        "{handlers:?}"
    );
    Ok(())
}

/// A change to a `.gitignore` makes the helper restart fswatch, so that its
/// filter is rebuilt from the new rules. The shell learns of the restart
/// through the new PID, and prompts keep being redrawn.
#[tokio::test]
async fn test_gitignore_change_handling() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;

    let nested = ctx.test_repo_path.canonicalize()?.join("sub/.gitignore");
    assert!(!watched_paths(initial_pid)?.contains(&nested));
    fs::create_dir(ctx.test_repo_path.join("sub"))?;
    fs::write(&nested, "*.tmp\n")?;

    // The first fswatch may not watch the tree yet, so the change repeats.
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    let current_pid = loop {
        if start.elapsed() >= CHANGE_RETRY_INTERVAL * writes {
            writes += 1;
            fs::write(
                ctx.test_repo_path.join(".gitignore"),
                format!("*.log\n# {writes}\n"),
            )?;
        }
        let pid = get_watcher_pid(&mut child)?;
        if pid != 0 && pid != initial_pid && is_fswatch_running(pid) {
            break pid;
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("The watcher was not restarted"));
        }
        sleep(POLL_INTERVAL).await;
    };
    wait_for_process_termination(initial_pid)
        .await
        .context("The old fswatch survived the restart")?;
    assert!(
        watched_paths(current_pid)?.contains(&nested),
        "The restarted fswatch does not watch the ignore file that appeared"
    );

    sleep(CHANGE_RETRY_INTERVAL * 2).await;
    read_pending_output(&mut child)?;
    assert_eq!(get_watcher_pid(&mut child)?, current_pid);
    if redraws.exists() {
        fs::remove_file(&redraws)?;
    }

    change_until_logged(&ctx, &mut child, &redraws, 1, true).await?;
    Ok(())
}

/// A prompt that runs `git status` makes Git create and remove `index.lock`
/// each time, so a redraw for that alone would never end. With the archived
/// lookup on, the helper also watches the Git directory itself.
#[tokio::test]
async fn test_git_lock_files_alone_do_not_redraw() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = archived_child(&ctx, None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    wait_until_watching(&ctx, &mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    let before = count_lines(&redraws)?;

    let lock = ctx.test_repo_path.join(".git/index.lock");
    for _ in 0..3 {
        fs::write(&lock, "")?;
        fs::remove_file(&lock)?;
        sleep(Duration::from_millis(100)).await;
    }
    // Long enough for fswatch to end the batches and the shell to read them.
    sleep(CHANGE_RETRY_INTERVAL / 2).await;
    read_pending_output(&mut child)?;
    assert_eq!(
        count_lines(&redraws)?,
        before,
        "A lock file redrew the prompt"
    );

    change_until_logged(&ctx, &mut child, &redraws, before + 1, true).await?;
    Ok(())
}

/// fswatch 1.14, as in Debian, reports events on one watched file under the name
/// of another, such as a commit's rewrite of the index as a change to
/// `info/exclude`. Only an ignore file whose metadata changed restarts fswatch,
/// which an event that changes no content, here a change of mode, stands in for.
#[tokio::test]
async fn test_event_on_unchanged_ignore_file_does_not_restart_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let exclude = ctx.test_repo_path.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().context("exclude has no parent")?)?;
    fs::write(&exclude, "")?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    wait_until_watching(&ctx, &mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    let before = count_lines(&redraws)?;

    let start = tokio::time::Instant::now();
    let mut mode = 0o600;
    while count_lines(&redraws)? == before {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "A change of mode was never reported"
        );
        fs::set_permissions(&exclude, fs::Permissions::from_mode(mode))?;
        mode ^= 0o044;
        sleep(CHANGE_RETRY_INTERVAL / 10).await;
        read_pending_output(&mut child)?;
    }
    // The helper reports a restart before the redraw of the same batch.
    assert_eq!(get_watcher_pid(&mut child)?, pid);
    assert!(is_fswatch_running(pid));
    Ok(())
}

/// Git reads `$XDG_CONFIG_HOME/git/ignore` when `core.excludesFile` is unset,
/// so a change to it rebuilds the filter.
#[tokio::test]
async fn test_default_global_excludes_file_is_watched() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let global = ctx.config_home.join("git/ignore");
    fs::write(&global, "*.tmp\n")?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(
        watched_paths(pid)?.contains(&global),
        "The default global excludes file is not watched"
    );
    wait_until_watching(&ctx, &mut child).await?;

    fs::write(&global, "*.tmp\n*.bak\n")?;
    wait_for_watcher_restart(&mut child, pid)
        .await
        .context("A change to the default global excludes file did not restart fswatch")?;
    Ok(())
}

/// A default global excludes file that appears after fswatch started is seen
/// through its directory.
#[tokio::test]
async fn test_default_global_excludes_file_created_later_restarts_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    wait_until_watching(&ctx, &mut child).await?;

    let global = ctx.config_home.join("git/ignore");
    fs::write(&global, "*.tmp\n")?;
    let restarted = wait_for_watcher_restart(&mut child, pid)
        .await
        .context("A new default global excludes file did not restart fswatch")?;
    assert!(watched_paths(restarted)?.contains(&global));
    Ok(())
}

/// Only the global excludes file itself rebuilds the filter, not a file in the
/// work tree that shares its name.
#[tokio::test]
async fn test_file_named_like_the_global_excludes_file_does_not_restart_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let excludes = ctx.temp_dir.path().join("excludes");
    fs::create_dir(&excludes)?;
    let global = excludes.join("my-excludes");
    fs::write(&global, "*.tmp\n")?;
    fs::write(
        ctx.config_home.join("git/config"),
        format!("[core]\n\texcludesFile = {}\n", global.display()),
    )?;
    // Created before the watch starts, so that the only redraw to wait for is
    // the one for the file.
    fs::create_dir(ctx.test_repo_path.join("sub"))?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(watched_paths(pid)?.contains(&global));
    wait_until_watching(&ctx, &mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");

    change_file_until_logged(
        &mut child,
        &ctx.test_repo_path.join("sub/my-excludes"),
        &redraws,
        1,
        true,
    )
    .await?;
    // The helper reports a restart before the redraw of the same batch.
    assert_eq!(get_watcher_pid(&mut child)?, pid);
    Ok(())
}

/// An empty `core.excludesFile` is a setting, so Git reads no default file.
#[tokio::test]
async fn test_empty_excludes_setting_does_not_watch_the_default_file() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let default = ctx.config_home.join("git/ignore");
    fs::write(&default, "*.tmp\n")?;
    fs::write(
        ctx.config_home.join("git/config"),
        "[core]\n\texcludesFile =\n",
    )?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(
        !watched_paths(pid)?.contains(&default),
        "The default global excludes file is watched though Git does not read it"
    );
    Ok(())
}

/// The path in `core.excludesFile` reaches fswatch's arguments and filter, where
/// a newline and pattern characters in it must stay inert.
#[tokio::test]
async fn test_malicious_excludes_file_name_is_watched_safely() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let excludes = ctx
        .temp_dir
        .path()
        .join("a\n+e ^b[(*.+?{|$(touch injected)`touch injected`");
    fs::write(&excludes, "*.tmp\n")?;
    repo.config()?.set_str(
        "core.excludesFile",
        excludes.to_str().context("The path is not UTF-8")?,
    )?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(watched_paths(pid)?.contains(&excludes));
    wait_until_watching(&ctx, &mut child).await?;

    fs::write(&excludes, "*.tmp\n*.bak\n")?;
    let restarted = wait_for_watcher_restart(&mut child, pid)
        .await
        .context("A change to the excludes file did not restart fswatch")?;
    assert!(is_fswatch_running(restarted));
    assert!(
        !ctx.test_repo_path.join("injected").exists(),
        "The excludes file's name ran a command"
    );
    Ok(())
}

/// Every start of fswatch begins by listing the ignored directories.
fn fswatch_starts(calls: &Path) -> Result<usize> {
    match fs::read_to_string(calls) {
        Ok(logged) => Ok(logged
            .lines()
            .filter(|line| line.contains("ls-files --others --ignored"))
            .count()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

async fn wait_for_fswatch_starts(session: &mut OsSession, calls: &Path, want: usize) -> Result<()> {
    let start = tokio::time::Instant::now();
    while fswatch_starts(calls)? < want {
        read_pending_output(session)?;
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "fswatch started {} times, not {want}",
            fswatch_starts(calls)?
        );
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

/// The same fswatch can report a change to one ignore file under the name of
/// another, so a batch that names an ignore file whose metadata is unchanged
/// says nothing about the others. A change to `.gitignore` that the stand-in
/// reports as one to `info/exclude` still restarts fswatch.
#[tokio::test]
async fn test_change_reported_under_another_ignore_files_name_restarts_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let gitignore = ctx.test_repo_path.join(".gitignore");
    fs::write(&gitignore, "a\n")?;
    let exclude = ctx.test_repo_path.canonicalize()?.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().context("exclude has no parent")?)?;
    fs::write(&exclude, "")?;
    let calls = ctx.temp_dir.path().join("git-calls.log");
    let first = ctx.temp_dir.path().join("fswatch-first");
    let trigger = ctx.temp_dir.path().join("fswatch-trigger");
    let prelude = format!(
        "{}{}",
        git_logging_prelude(&ctx, &calls)?,
        path_stub_prelude(
            &ctx,
            "fswatch-bin",
            "fswatch",
            &format!(
                "#!/bin/sh\n\
                 if mkdir '{first}' 2> /dev/null; then\n\
                 while [ ! -e '{trigger}' ]; do sleep 0.01; done\n\
                 printf '%s\\nNoOp\\n' '{exclude}'\n\
                 fi\n\
                 exec sleep 3600\n",
                first = first.display(),
                trigger = trigger.display(),
                exclude = exclude.display(),
            ),
        )?
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    // The helper reports fswatch once it has recorded the ignore files' metadata.
    let start = tokio::time::Instant::now();
    while shell_value(&mut child, "$_gpw_fswatch_pid")?.is_empty() {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "The helper never started fswatch"
        );
        sleep(POLL_INTERVAL).await;
    }
    fs::write(&gitignore, "bb\n")?;
    fs::write(&trigger, "")?;

    wait_for_fswatch_starts(&mut child, &calls, 2)
        .await
        .context("A change to .gitignore, reported as one to info/exclude, did not restart fswatch")
}

/// fswatch can write the batches of one change back to back, so the next batch
/// is already queued when the helper restarts it for the first. That batch
/// describes a change the restart reads anew, and must not restart fswatch again.
#[tokio::test]
async fn test_queued_batches_do_not_restart_fswatch_again() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let calls = ctx.temp_dir.path().join("git-calls.log");
    let first = ctx.temp_dir.path().join("fswatch-first");
    let prelude = format!(
        "{}{}",
        git_logging_prelude(&ctx, &calls)?,
        path_stub_prelude(
            &ctx,
            "fswatch-bin",
            "fswatch",
            &format!(
                "#!/bin/sh\n\
                 if mkdir '{first}' 2> /dev/null; then\n\
                 printf '/x/.gitignore\\nNoOp\\n/x/.gitignore\\nNoOp\\n'\n\
                 fi\n\
                 exec sleep 3600\n",
                first = first.display(),
            ),
        )?
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_fswatch_starts(&mut child, &calls, 2)
        .await
        .context("The first batch did not restart fswatch")?;
    sleep(WATCHER_RESTART_TIME).await;
    assert_eq!(
        fswatch_starts(&calls)?,
        2,
        "A batch queued behind the first restarted fswatch again"
    );
    Ok(())
}

#[tokio::test]
async fn test_gitignore_discovery_prunes_ignored_trees() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let root = ctx.test_repo_path.canonicalize()?;
    ctx.create_and_commit_file(
        &repo,
        ".gitignore",
        "dependencies/\nself/.gitignore\n",
        "Ignore dependencies and an active ignore file",
    )?;
    fs::create_dir_all(root.join("tracked/deep"))?;
    ctx.create_and_commit_file(
        &repo,
        "tracked/deep/.gitignore",
        "*.log\n",
        "Track a nested ignore file",
    )?;
    // Include unusual names and an ignored .gitignore whose rules still apply.
    for directory in [
        "untracked space/line\nbreak",
        "self",
        "dependencies/package",
        "embedded",
        ".git/scan-fixture",
    ] {
        fs::create_dir_all(root.join(directory))?;
        fs::write(root.join(directory).join(".gitignore"), "*.log\n")?;
    }
    Repository::init(root.join("embedded"))?;
    fs::create_dir(root.join("deleted"))?;
    ctx.create_and_commit_file(&repo, "deleted/.gitignore", "", "Track a removed file")?;
    fs::remove_file(root.join("deleted/.gitignore"))?;

    // Start below the root: discovery must still find ignore files elsewhere.
    let mut child = ctx.get_zsh_child(Some(&root.join("tracked/deep")), false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    let paths = watched_paths(pid)?;
    for relative in [
        ".gitignore",
        "tracked/deep/.gitignore",
        "untracked space/line\nbreak/.gitignore",
        "self/.gitignore",
    ] {
        assert!(
            paths.contains(&root.join(relative)),
            "Not watched: {relative}"
        );
    }
    for relative in [
        "dependencies/package/.gitignore",
        "embedded/.gitignore",
        ".git/scan-fixture/.gitignore",
        "deleted/.gitignore",
    ] {
        assert!(
            !paths.contains(&root.join(relative)),
            "Unexpected watch: {relative}"
        );
    }
    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(pid).await?;
    Ok(())
}

#[tokio::test]
async fn test_gitignore_discovery_follows_worktree_switches() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let root = ctx.test_repo_path.canonicalize()?;
    fs::create_dir(root.join("src"))?;
    ctx.create_and_commit_file(&repo, ".gitignore", ".worktrees/\n", "Ignore worktrees")?;
    ctx.create_and_commit_file(&repo, "src/.gitignore", "*.log\n", "Add nested ignore")?;
    fs::create_dir(root.join(".worktrees"))?;
    let linked = root.join(".worktrees/linked worktree");
    repo.worktree("linked", &linked, None)?;
    fs::create_dir(linked.join("untracked"))?;
    fs::write(linked.join("untracked/.gitignore"), "*.tmp\n")?;

    let mut child = ctx.get_zsh_child(None, false)?;
    let original_pid = wait_for_fswatch_to_start(&mut child).await?;
    let paths = watched_paths(original_pid)?;
    assert!(paths.contains(&root.join("src/.gitignore")));
    assert!(!paths.iter().any(|p| p.starts_with(&linked)));

    child.send_line("cd -- \"$GPW_TEMP_DIR/test_repo/.worktrees/linked worktree/src\"")?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;
    let linked_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert_ne!(original_pid, linked_pid);
    wait_for_process_termination(original_pid)
        .await
        .context("Main-checkout watcher survived the worktree switch")?;
    let paths = watched_paths(linked_pid)?;
    for relative in [".gitignore", "src/.gitignore", "untracked/.gitignore"] {
        assert!(
            paths.contains(&linked.join(relative)),
            "Not watched: {relative}"
        );
    }
    assert!(!paths.contains(&root.join("src/.gitignore")));

    child.send_line("cd -- \"$GPW_TEMP_DIR/test_repo\"")?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;
    let returned_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert_ne!(linked_pid, returned_pid);
    wait_for_process_termination(linked_pid)
        .await
        .context("Linked-worktree watcher survived the return switch")?;
    let paths = watched_paths(returned_pid)?;
    assert!(paths.contains(&root.join("src/.gitignore")));
    assert!(!paths.iter().any(|p| p.starts_with(&linked)));
    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(returned_pid).await?;
    Ok(())
}

#[tokio::test]
async fn test_gitignore_discovery_watches_registered_submodules() -> Result<()> {
    let ctx = TestContext::new()?;
    let parent = ctx.create_test_repo()?;
    let source = TestContext::new()?;
    let source_repo = source.create_test_repo()?;
    source.create_and_commit_file(
        &source_repo,
        ".gitignore",
        "dependencies/\nself/.gitignore\n",
        "Add submodule ignores",
    )?;
    fs::create_dir(source.test_repo_path.join("deep"))?;
    source.create_and_commit_file(&source_repo, "deep/.gitignore", "*.log\n", "Nested ignore")?;
    let submodule_path = "modules/sub module's";
    let submodule = add_local_submodule(&parent, &source.test_repo_path, submodule_path)?;
    ctx.create_and_commit_file(&parent, ".gitignore", "", "Commit submodule")?;
    let root = ctx.test_repo_path.canonicalize()?;
    let module_root = root.join(submodule_path);
    for directory in [
        "untracked space/line\nbreak",
        "self",
        "dependencies/package",
        "embedded",
    ] {
        fs::create_dir_all(module_root.join(directory))?;
        fs::write(module_root.join(directory).join(".gitignore"), "*.tmp\n")?;
    }
    Repository::init(module_root.join("embedded"))?;

    let mut child = ctx.get_zsh_child(None, false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    let paths = watched_paths(pid)?;
    for relative in [
        ".gitignore",
        "deep/.gitignore",
        "untracked space/line\nbreak/.gitignore",
        "self/.gitignore",
    ] {
        assert!(
            paths.contains(&module_root.join(relative)),
            "Not watched: {relative}"
        );
    }
    for relative in ["dependencies/package/.gitignore", "embedded/.gitignore"] {
        assert!(
            !paths.contains(&module_root.join(relative)),
            "Unexpected watch: {relative}"
        );
    }

    // This tracked edit changes the superproject's status and needs an explicit
    // watch on Linux, where the superproject root watch is not recursive.
    let before = parent.submodule_status(submodule_path, git2::SubmoduleIgnore::None)?;
    assert!(!before.is_wd_wd_modified());
    fs::write(module_root.join("deep/.gitignore"), "*.tmp\n")?;
    assert!(
        submodule
            .status_file(Path::new("deep/.gitignore"))?
            .is_wt_modified()
    );
    let after = parent.submodule_status(submodule_path, git2::SubmoduleIgnore::None)?;
    assert!(after.is_wd_wd_modified());
    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(pid).await?;
    Ok(())
}

#[tokio::test]
async fn test_gitignore_discovery_recurses_only_into_initialized_submodules() -> Result<()> {
    let ctx = TestContext::new()?;
    let parent = ctx.create_test_repo()?;
    let leaf_source = TestContext::new()?;
    let leaf_repo = leaf_source.create_test_repo()?;
    leaf_source.create_and_commit_file(&leaf_repo, ".gitignore", "*.log\n", "Leaf ignore")?;
    let source = TestContext::new()?;
    let source_repo = source.create_test_repo()?;
    add_local_submodule(&source_repo, &leaf_source.test_repo_path, "nested module")?;
    source.create_and_commit_file(&source_repo, ".gitignore", "", "Commit nested module")?;
    let outer = add_local_submodule(&parent, &source.test_repo_path, "outer module")?;
    outer.find_submodule("nested module")?.update(true, None)?;
    add_local_submodule(&parent, &leaf_source.test_repo_path, "uninitialized")?;
    ctx.create_and_commit_file(&parent, ".gitignore", "", "Commit modules")?;
    let root = ctx.test_repo_path.canonicalize()?;
    // Leave an uninitialized gitlink with unrelated files in its directory.
    fs::remove_dir_all(root.join("uninitialized"))?;
    fs::create_dir(root.join("uninitialized"))?;
    fs::write(root.join("uninitialized/.gitignore"), "*.tmp\n")?;

    // The same discovery must work when the shell starts below the repo root.
    fs::create_dir(root.join("src"))?;
    let mut child = ctx.get_zsh_child(Some(&root.join("src")), false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    let paths = watched_paths(pid)?;
    assert!(paths.contains(&root.join("outer module/.gitignore")));
    assert!(paths.contains(&root.join("outer module/nested module/.gitignore")));
    assert!(!paths.contains(&root.join("uninitialized/.gitignore")));
    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(pid).await?;
    Ok(())
}

/// Git lists ignored directories relative to the directory it runs in, so the
/// helper runs from the top of the work tree and filters all of it, wherever the
/// shell was when it started the helper.
#[tokio::test]
async fn test_filter_covers_the_work_tree_when_started_in_a_subdirectory() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    fs::write(ctx.test_repo_path.join(".gitignore"), "build/\n")?;
    fs::create_dir_all(ctx.test_repo_path.join("build/output"))?;
    fs::write(ctx.test_repo_path.join("build/output/object"), "")?;
    let subdir = ctx.test_repo_path.join("subdir");
    fs::create_dir_all(&subdir)?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let mut child = ctx.get_zsh_child_with(
        Some(&subdir),
        false,
        &[("TMPDIR", tmp.to_str().context("TMPDIR is not UTF-8")?)],
        "",
    )?;
    wait_for_fswatch_to_start(&mut child).await?;

    let directories = helper_directories(&tmp)?;
    assert_eq!(directories.len(), 1, "{directories:?}");
    let filter = fs::read_to_string(directories[0].join("filter"))?;
    assert!(
        filter
            .lines()
            .any(|line| line.starts_with("-e ^/") && line.ends_with("/test_repo/build(/|$)")),
        "The filter lacks the ignored directory: {filter:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_branch_switching() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Create and switch to new branch
    let new_branch = repo.branch("test-branch", &repo.head()?.peel_to_commit()?, false)?;
    repo.set_head(new_branch.get().name().unwrap())?;
    repo.checkout_head(None)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify fswatch is running
    assert!(is_fswatch_running(watcher_pid), "fswatch should be running");

    // Create commit on new branch
    ctx.create_and_commit_file(&repo, "branch_file.txt", "branch content", "Branch commit")?;

    // Switch back to main
    repo.set_head("refs/heads/main")?;
    repo.checkout_head(None)?;

    sleep(FSWATCH_DETECTION_DELAY).await;

    // Watcher should still be running
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should handle branch switching"
    );

    Ok(())
}

#[tokio::test]
async fn test_multiple_rapid_file_changes() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify fswatch is running
    assert!(is_fswatch_running(watcher_pid), "fswatch should be running");

    // Create multiple files rapidly
    for i in 0..5 {
        ctx.create_and_commit_file(
            &repo,
            &format!("rapid_file_{i}.txt"),
            &format!("content {i}"),
            &format!("Rapid commit {i}"),
        )?;

        // Small delay to separate the changes
        sleep(Duration::from_millis(10)).await;
    }

    // Give fswatch time to process all changes
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Watcher should still be running after rapid changes
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should handle rapid file changes"
    );

    Ok(())
}

#[tokio::test]
async fn test_watcher_stays_same_within_repo_subdirs() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get initial watcher PID
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create subdirectory
    let subdir = ctx.test_repo_path.join("subdir");
    fs::create_dir_all(&subdir)?;

    // Move to subdirectory
    child.send_line(format!("cd {}", subdir.display()))?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;

    // Wait a moment for any potential watcher changes
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Watcher should still be the same (same git repo)
    let new_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert_eq!(
        initial_pid, new_pid,
        "Watcher PID should remain same within repo subdirs"
    );

    // And it should still be running
    assert!(
        is_fswatch_running(new_pid),
        "Watcher should still be running in subdir"
    );

    Ok(())
}

#[tokio::test]
async fn test_watcher_restarts_between_different_repos() -> Result<()> {
    let ctx = TestContext::new()?;

    // Create first repository
    let _repo1 = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // The helper reports fswatch's PID before the new process has exec'd it.
    wait_for_fswatch_to_start(&mut child).await?;

    // Create second repository in a different location
    let repo2_path = ctx.temp_dir.path().join("second_repo");
    fs::create_dir_all(&repo2_path)?;
    let repo2 = Repository::init(&repo2_path)?;

    // Configure second repo
    let mut config = repo2.config()?;
    config.set_str("user.email", TEST_EMAIL)?;
    config.set_str("user.name", TEST_USER)?;

    // Add initial file to second repo
    let readme2 = repo2_path.join("README.md");
    fs::write(&readme2, "# Second repo\n")?;
    let mut index = repo2.index()?;
    index.add_path(Path::new("README.md"))?;
    index.write()?;

    let tree_id = index.write_tree()?;
    let tree = repo2.find_tree(tree_id)?;
    let signature = Signature::new(TEST_USER, TEST_EMAIL, &Time::new(0, 0))?;

    repo2.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "Initial commit in second repo",
        &tree,
        &[],
    )?;

    // First move outside both repos to ensure watcher stops
    child.send_line(format!("cd {}", ctx.temp_dir.path().display()))?;
    child.expect(Regex("PROMPT_READY"))?;
    child.expect(Regex("test>"))?;

    // Verify watcher is stopped
    child.send_line("echo \"Outside repo PID: '$_gpw_fswatch_pid'\"")?;
    child.expect(Regex("Outside repo PID: ''"))?;
    child.expect(Regex("test>"))?;

    // Now move to second repository
    child.send_line(format!("cd {}", repo2_path.display()))?;
    child.expect(Regex("PROMPT_READY"))?;
    child.expect(Regex("test>"))?;

    // Wait for new watcher to start properly
    let new_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify that the new watcher is running
    assert!(
        is_fswatch_running(new_pid),
        "New watcher should be running in second repository"
    );

    // Create a file in the second repo to verify the watcher is working
    let test_file = repo2_path.join("test_change.txt");
    fs::write(&test_file, "test content")?;

    // Give time for fswatch to detect the change
    sleep(FSWATCH_DETECTION_DELAY).await;

    // The watcher should still be alive and monitoring
    assert!(
        is_fswatch_running(new_pid),
        "Watcher should handle file changes in second repository"
    );

    Ok(())
}

#[tokio::test]
async fn test_watcher_cleanup_on_exit() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify watcher is running
    assert!(is_fswatch_running(watcher_pid), "Watcher should be running");

    // Exit shell
    child.send_line("exit")?;

    // Wait for the shell process to actually exit
    let _ = child.expect(expectrl::Eof)?;

    // Give more time for cleanup hooks to run
    sleep(Duration::from_secs(2)).await;

    // Watcher process should be cleaned up
    let cleaned_up = wait_for_process_termination(watcher_pid).await.is_ok();
    assert!(cleaned_up, "Watcher should be cleaned up on shell exit");

    Ok(())
}

/// The markers are split by quotes on the command line so that the terminal's
/// echo of the input cannot match them.
fn shell_value(session: &mut OsSession, expr: &str) -> Result<String> {
    shell_value_recording(session, expr, &mut String::new())
}

fn shell_value_recording(
    session: &mut OsSession,
    expr: &str,
    transcript: &mut String,
) -> Result<String> {
    session.send_line(format!("print -r -- \"@@V\"\"@@{expr}@@E\"\"@@\""))?;
    let output = session.expect(Regex(r"@@V@@(.*?)@@E@@"))?;
    transcript.push_str(&String::from_utf8_lossy(output.before()));
    let captured = output
        .get(1)
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .context("Shell value marker had no capture")?;
    let prompt = session.expect(Regex(SHELL_PROMPT))?;
    transcript.push_str(&String::from_utf8_lossy(prompt.before()));
    Ok(captured)
}

#[tokio::test]
async fn test_watcher_killed_when_shell_is_hung_up() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // SIGHUP, not SIGTERM: an interactive zsh ignores SIGTERM even without this
    // plugin, so a shell surviving that proves nothing.
    signal::kill(shell, Signal::SIGHUP)?;

    wait_for_shell_exit(shell)
        .await
        .context("Shell should exit when hung up")?;

    // zsh runs its exit hooks on SIGHUP, so the plugin stops the helper, which
    // stops fswatch.
    let terminated = wait_for_process_termination(watcher_pid).await.is_ok();
    assert!(terminated, "Watcher should be terminated when shell exits");

    Ok(())
}

/// A terminal that closes sends escalating signals, and one can kill the shell
/// just after it has told the helper to stop. The helper must still stop
/// fswatch and exit, since nothing else will stop them.
#[tokio::test]
async fn test_watcher_reaped_when_shell_dies_while_stopping_it() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let watcher = Pid::from_raw(i32::try_from(watcher_pid)?);
    let helper = Pid::from_raw(shell_value(&mut child, "$_gpw_helper_pid")?.parse()?);

    child.send_line(
        "kill() { builtin kill \"$@\"; [[ $1 == -TERM ]] && builtin kill -KILL $$ }; _gpw_stop",
    )?;
    wait_for_shell_exit_reading(&mut child, shell).await?;

    // Where nothing reaps orphans, as under Docker's PID 1, a killed process
    // stays a zombie, which counts as stopped here.
    let stopped = wait_for_shell_exit(watcher).await;
    if stopped.is_err() {
        let _ = signal::kill(watcher, Signal::SIGKILL);
    }
    stopped.context("fswatch outlived a shell killed while stopping it")?;

    // The helper's parent is the dead shell until the session is dropped, which
    // reaps it.
    drop(child);
    wait_for_shell_exit(helper)
        .await
        .context("The helper should exit once the shell is gone")?;
    Ok(())
}

/// The directories the helpers of this test's shells keep their temporary files
/// in, where `TMPDIR` points at the test's own directory.
fn helper_directories(tmp: &Path) -> Result<Vec<PathBuf>> {
    Ok(fs::read_dir(tmp)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("gpw."))
        .map(|entry| entry.path())
        .collect())
}

/// A shell killed by SIGKILL runs no cleanup, so the helper removes its private
/// directory once it notices the shell is gone.
#[tokio::test]
async fn test_temporary_files_removed_when_shell_is_killed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let tmp_value = tmp.to_string_lossy().into_owned();
    let mut child = ctx.get_zsh_child_with(None, false, &[("TMPDIR", &tmp_value)], "")?;
    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let directories = helper_directories(&tmp)?;
    assert_eq!(
        directories.len(),
        1,
        "Expected one helper directory: {directories:?}"
    );
    let directory = &directories[0];
    assert!(directory.is_dir());

    signal::kill(shell, Signal::SIGKILL)?;
    wait_for_shell_exit_reading(&mut child, shell).await?;
    drop(child);

    let start = tokio::time::Instant::now();
    while directory.exists() {
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            let _ = signal::kill(Pid::from_raw(i32::try_from(watcher_pid)?), Signal::SIGKILL);
            return Err(anyhow!("The temporary files outlived the shell"));
        }
        sleep(POLL_INTERVAL).await;
    }
    wait_for_process_termination(watcher_pid).await?;
    Ok(())
}

/// A shell whose terminal is destroyed while it waits on a foreground job has
/// only SIGHUP to tell it so, because it is not reading the tty to find out the
/// hard way. A handler that swallows that signal leaves the shell running for
/// good, which is how a zsh on this machine reached 107 hours of CPU time.
#[tokio::test]
async fn test_shell_exits_on_hangup_during_foreground_job() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let job = start_foreground_job(&mut child)?;

    signal::kill(shell, Signal::SIGHUP)?;

    // The job outlives the shell that was waiting on it either way, so reap it
    // before reporting a failure rather than leaving it behind.
    let exited = wait_for_shell_exit(shell).await;
    let _ = signal::kill(job, Signal::SIGKILL);
    exited.context("Shell should exit when hung up while running a foreground job")?;

    let terminated = wait_for_process_termination(watcher_pid).await.is_ok();
    assert!(
        terminated,
        "Watcher should be terminated after the shell is hung up"
    );

    Ok(())
}

/// Sourcing the plugin must not make a script outlive a signal that would
/// otherwise end it. A trap on SIGTERM applies to every shell, not just the
/// interactive ones that ignore that signal anyway.
#[tokio::test]
async fn test_script_shell_still_dies_on_terminating_signals() -> Result<()> {
    let ctx = TestContext::new()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    for terminating in [Signal::SIGTERM, Signal::SIGHUP] {
        let name = terminating.as_str();
        // -f so no startup file of the developer running the tests can install
        // a trap of its own and decide the outcome.
        let output = Command::new("zsh")
            .arg("-f")
            .arg("-c")
            .arg(format!(
                "source \"$GPW_PLUGIN_PATH\"; print LOADED; kill -{name} $$; print SURVIVED"
            ))
            .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
            .current_dir(&outside)
            .output()
            .context("Failed to run zsh")?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("LOADED"),
            "The script ended before {name}: {output:?}"
        );
        assert!(
            !stdout.contains("SURVIVED"),
            "Script survived {name} after sourcing the plugin"
        );
    }

    Ok(())
}

#[tokio::test]
async fn test_watcher_really_stops_when_leaving_repo() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get initial watcher PID
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Move to a non-git directory
    let non_git_dir = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&non_git_dir)?;

    child.send_line(format!("cd {}", non_git_dir.display()))?;
    child.expect(Regex(PROMPT_MARKER))?;
    child.expect(Regex(SHELL_PROMPT))?;

    wait_for_process_termination(initial_pid)
        .await
        .context("Original watcher should be stopped when leaving repo")?;

    Ok(())
}

fn real_program(program: &str) -> Result<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").context("PATH is not set")?)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
        .with_context(|| format!("{program} is not on PATH"))
}

fn real_git() -> Result<PathBuf> {
    real_program("git")
}

fn path_stub_prelude(
    ctx: &TestContext,
    directory: &str,
    program: &str,
    script: &str,
) -> Result<String> {
    let bin = ctx.temp_dir.path().join(directory);
    fs::create_dir_all(&bin)?;
    let stub = bin.join(program);
    fs::write(&stub, script)?;
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;
    Ok(format!("export PATH='{}':$PATH\n", bin.display()))
}

/// Zsh that puts a wrapper ahead of git on PATH, recording every invocation the
/// plugin and its helper make, so a test can assert whether git was forked at all.
fn git_logging_prelude(ctx: &TestContext, log: &Path) -> Result<String> {
    path_stub_prelude(
        ctx,
        "git-bin",
        "git",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real_git()?.display()
        ),
    )
}

/// Sends `cd` and waits for the prompt that follows it.
fn change_directory(session: &mut OsSession, directory: &Path) -> Result<()> {
    session.send_line(format!("cd {}", directory.display()))?;
    session.expect(Regex(PROMPT_MARKER))?;
    session.expect(Regex(SHELL_PROMPT))?;
    Ok(())
}

fn run_quietly(session: &mut OsSession, command: &str) -> Result<()> {
    session.send_line(command)?;
    session.expect(Regex(PROMPT_MARKER))?;
    session.expect(Regex(SHELL_PROMPT))?;
    Ok(())
}

fn process_running(pid: Pid) -> Result<bool> {
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    Ok(!has_exited(&mut system, pid)?)
}

/// The plugin's hooks run between the user's commands, so they leave the global
/// REPLY, which `read` and `select` set, as it was.
#[tokio::test]
async fn test_hooks_leave_reply_alone() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;

    run_quietly(&mut child, "REPLY=kept")?;

    assert_eq!(shell_value(&mut child, "$REPLY")?, "kept");
    Ok(())
}

/// The helper runs from the top of the work tree, so a TMPDIR that is relative
/// to the directory it started in has to keep naming that directory.
#[tokio::test]
async fn test_helper_resolves_a_relative_tmpdir_before_changing_directory() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let subdirectory = ctx.test_repo_path.join("sub");
    fs::create_dir_all(&subdirectory)?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let mut child =
        ctx.get_zsh_child_with(Some(&subdirectory), false, &[("TMPDIR", "../../tmp")], "")?;

    wait_for_fswatch_to_start(&mut child).await?;
    assert_eq!(helper_directories(&tmp)?.len(), 1);
    Ok(())
}

/// A signal that the user traps arrives while the shell waits for the helper's
/// first line, which a `read -t` would end early.
#[tokio::test]
async fn test_helper_start_survives_a_trapped_signal() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let slow_zsh = format!(
        "#!/bin/sh\nsleep 0.1\nkill -USR1 $PPID\nsleep 0.3\nexec '{}' \"$@\"\n",
        real_program("zsh")?.display()
    );
    let prelude = format!(
        "{}trap 'print -r -- trapped >> \"$GPW_TEMP_DIR/trapped\"' USR1\n",
        path_stub_prelude(&ctx, "zsh-bin", "zsh", &slow_zsh)?
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_fswatch_to_start(&mut child).await?;
    assert!(
        ctx.temp_dir.path().join("trapped").exists(),
        "The signal never reached the shell"
    );
    Ok(())
}

/// The helper ends as soon as it is told to stop, even while it waits for a slow
/// git command. The shell waits for it only briefly, so a helper that finished
/// its command first would still be running when the shell moves on.
#[tokio::test]
async fn test_helper_stops_while_it_waits_for_a_slow_git() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let started = ctx.temp_dir.path().join("slow-started");
    let prelude = path_stub_prelude(
        &ctx,
        "slow-git-bin",
        "git",
        &format!(
            "#!/bin/sh\ncase \"$*\" in\n*ls-files*) : > '{}'; sleep 10 ;;\nesac\nexec '{}' \"$@\"\n",
            started.display(),
            real_git()?.display()
        ),
    )?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    wait_for_file(&started, &mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    change_directory(&mut child, &outside)?;
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    assert!(
        has_exited(&mut system, Pid::from_raw(helper))?,
        "The helper was still waiting for git when the shell stopped waiting for it"
    );
    Ok(())
}

#[tokio::test]
async fn test_no_git_fork_outside_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let log = ctx.temp_dir.path().join("git-calls.log");
    let prelude = format!(
        "{}{}",
        git_logging_prelude(&ctx, &log)?,
        archived_prelude(&ctx)?
    );
    let mut child = ctx.get_zsh_child_with(Some(&outside), false, &[], &prelude)?;

    assert!(
        !log.exists(),
        "Plugin forked git while starting outside a repository: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    change_directory(&mut child, &ctx.test_repo_path)?;
    wait_for_fswatch_to_start(&mut child).await?;
    wait_for_archived_status(&mut child, "archived").await?;
    let calls = fs::read_to_string(&log)?;
    assert!(
        calls.contains("rev-parse --absolute-git-dir"),
        "Repository detection should ask git inside a repository: {calls}"
    );

    change_directory(&mut child, &outside)?;
    run_quietly(&mut child, ":")?;
    assert_eq!(
        fs::read_to_string(&log)?,
        calls,
        "Leaving the repository should not fork git"
    );
    assert_eq!(gh_calls(&ctx)?.len(), 1, "Leaving should not run gh");

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_through_symlink_into_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let subdir = ctx.test_repo_path.join("src");
    fs::create_dir_all(&subdir)?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    // Nothing above the logical path is a repository; the physical path is.
    let link = outside.join("link");
    std::os::unix::fs::symlink(&subdir, &link)?;
    let mut child = ctx.get_zsh_child(Some(&outside), false)?;

    change_directory(&mut child, &link)?;
    child.send_line("echo \"PWD_IS:$PWD:\"")?;
    child.expect(Regex("PWD_IS:[^:]*/link:"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    wait_for_fswatch_to_start(&mut child).await?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_stops_through_symlink_out_of_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    // The logical path stays inside the repository; git follows the physical one.
    let link = ctx.test_repo_path.join("link-out");
    std::os::unix::fs::symlink(&outside, &link)?;
    let log = ctx.temp_dir.path().join("git-calls.log");
    let prelude = git_logging_prelude(&ctx, &log)?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let calls = fs::read_to_string(&log)?;

    change_directory(&mut child, &link)?;
    child.send_line("echo \"PWD_IS:$PWD:\"")?;
    child.expect(Regex("PWD_IS:[^:]*/link-out:"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    // Walking the logical path would find the repository's .git and fork git,
    // which then answers correctly; only the physical walk skips the fork.
    assert_eq!(
        fs::read_to_string(&log)?,
        calls,
        "Leaving the repository through a symlink should not fork git"
    );
    wait_for_process_termination(watcher_pid).await?;
    child.send_line("echo \"WATCHERPID:'$_gpw_fswatch_pid':\"")?;
    child.expect(Regex("WATCHERPID:'':"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_with_git_dir_environment() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    // GIT_DIR makes git use a repository that no directory walk would find.
    let git_dir = ctx.test_repo_path.join(".git");
    let git_dir = git_dir.to_string_lossy();
    let mut child =
        ctx.get_zsh_child_with(Some(&outside), false, &[("GIT_DIR", git_dir.as_ref())], "")?;

    wait_for_fswatch_to_start(&mut child).await?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_inside_bare_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    // A bare repository has no .git entry; the directory itself is the git dir.
    let bare = ctx.temp_dir.path().join("bare.git");
    Repository::init_bare(&bare)?;
    let hooks = bare.join("hooks");
    fs::create_dir_all(&hooks)?;
    let mut child = ctx.get_zsh_child(Some(&hooks), false)?;

    wait_for_fswatch_to_start(&mut child).await?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_inside_bare_repository_with_symlinked_head() -> Result<()> {
    let ctx = TestContext::new()?;
    let bare = ctx.temp_dir.path().join("bare.git");
    Repository::init_bare(&bare)?;
    // Git accepts a symlinked HEAD without resolving it, so this repository is
    // valid even though the branch it names has no commit yet.
    let head = bare.join("HEAD");
    fs::remove_file(&head)?;
    std::os::unix::fs::symlink("refs/heads/main", &head)?;
    let mut child = ctx.get_zsh_child(Some(&bare), false)?;

    wait_for_fswatch_to_start(&mut child).await?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_inside_bare_repository_without_objects_dir() -> Result<()> {
    let ctx = TestContext::new()?;
    let bare = ctx.temp_dir.path().join("bare.git");
    Repository::init_bare(&bare)?;
    let hooks = bare.join("hooks");
    fs::create_dir_all(&hooks)?;
    // Only GIT_OBJECT_DIRECTORY makes this a repository once objects/ moves away.
    let objects = ctx.temp_dir.path().join("objects");
    fs::rename(bare.join("objects"), &objects)?;
    let objects = objects.to_string_lossy();
    let mut child = ctx.get_zsh_child_with(
        Some(&hooks),
        false,
        &[("GIT_OBJECT_DIRECTORY", objects.as_ref())],
        "",
    )?;

    wait_for_fswatch_to_start(&mut child).await?;

    Ok(())
}

#[tokio::test]
async fn test_watcher_starts_in_repository_whose_path_contains_a_newline() -> Result<()> {
    let ctx = TestContext::new()?;
    // Reading the git directory and the root from one newline-separated answer
    // would truncate both here.
    let repo_path = ctx.temp_dir.path().join("odd\nname");
    fs::create_dir_all(&repo_path)?;
    Repository::init(&repo_path)?;
    let root = repo_path.canonicalize()?;
    let mut child = ctx.get_zsh_child(Some(&repo_path), false)?;

    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let watched = watched_paths(watcher_pid)?;
    assert!(
        watched.contains(&root),
        "Watcher should watch the whole repository root {root:?}, got {watched:?}"
    );

    // The filter holds each path on one line.
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    while count_lines(&redraws)? == 0 {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "A change did not redraw the prompt"
        );
        writes += 1;
        fs::write(repo_path.join("changed.txt"), format!("{writes}\n"))?;
        sleep(CHANGE_RETRY_INTERVAL / 2).await;
        read_pending_output(&mut child)?;
    }
    Ok(())
}

#[tokio::test]
async fn test_git_operations_trigger_monitoring() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get watcher PID
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Stage a file
    let test_file = ctx.test_repo_path.join("staged.txt");
    fs::write(&test_file, "staged content")?;

    let mut index = repo.index()?;
    index.add_path(Path::new("staged.txt"))?;
    index.write()?;

    // Give fswatch time to detect the change
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Watcher should still be running and monitoring
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should monitor git operations"
    );

    Ok(())
}

#[tokio::test]
async fn test_fswatch_jobs_not_cluttering_output() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Plugin should be loaded and watcher running
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify watcher is running
    let mut sys = System::new().context("Failed to initialize process monitoring")?;
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    assert!(
        sys.process(sysinfo::Pid::from(watcher_pid as usize))
            .is_some(),
        "Watcher should be running"
    );

    assert_eq!(
        shell_value(&mut child, "${#jobstates}")?,
        "0",
        "The plugin left a job in the shell's table"
    );

    run_quietly(&mut child, "sleep 10 &")?;
    assert_eq!(shell_value(&mut child, "${#jobstates}")?, "1");
    let jobs = shell_value(&mut child, "${(j:|:)jobtexts}")?;
    assert_eq!(jobs, "sleep 10");

    run_quietly(&mut child, "kill %1")?;

    Ok(())
}

#[tokio::test]
async fn test_large_gitignore_file_handling() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    wait_for_fswatch_to_start(&mut child).await?;
    settle_watcher(&ctx, &mut child, &redraws).await?;
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create a large .gitignore file
    let large_gitignore_path = ctx.test_repo_path.join(".gitignore");
    let large_content = (0..1000).fold(String::new(), |mut acc, i| {
        use std::fmt::Write;
        writeln!(&mut acc, "pattern{i}").unwrap();
        acc
    });
    fs::write(&large_gitignore_path, large_content)?;

    let new_pid = wait_for_watcher_restart(&mut child, initial_pid)
        .await
        .context("A large .gitignore did not restart the watcher")?;
    assert!(
        is_fswatch_running(new_pid),
        "Watcher should be running after gitignore change"
    );

    Ok(())
}

// Security Tests - These test the plugin's ability to handle malicious input safely

#[tokio::test]
async fn test_malicious_gitignore_patterns_security() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for initial watcher
    let _initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create .gitignore with malicious patterns
    let gitignore_path = ctx.test_repo_path.join(".gitignore");
    let malicious_content = MALICIOUS_GITIGNORE_PATTERNS.join("\n");
    fs::write(&gitignore_path, malicious_content)?;

    // Give fswatch time to process the malicious gitignore
    sleep(FSWATCH_DETECTION_DELAY).await;
    sleep(WATCHER_RESTART_TIME).await; // Extra time for processing

    // Verify watcher restarted and is still running (didn't crash from malicious input)
    let final_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(
        is_fswatch_running(final_pid),
        "Watcher should safely handle malicious gitignore patterns"
    );

    // Verify shell is still responsive (no command injection occurred)
    child.send_line("echo 'Shell still safe'")?;
    child.expect(Regex("Shell still safe"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

#[tokio::test]
async fn test_large_gitignore_security() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for initial watcher
    let _watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create .gitignore with large malicious content
    let gitignore_path = ctx.test_repo_path.join(".gitignore");
    let large_malicious_content = get_all_malicious_patterns().join("\n");
    fs::write(&gitignore_path, large_malicious_content)?;

    // Give fswatch time to process the large file
    sleep(FSWATCH_DETECTION_DELAY).await;
    sleep(LARGE_CONTENT_PROCESSING_TIME).await; // More time for large content

    // Check if system is still stable
    let current_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Either the watcher restarted (new PID) or stayed the same (handled gracefully)
    // The key is that it should still be running and system should be stable
    assert!(
        is_fswatch_running(current_pid),
        "System should remain stable with large malicious gitignore"
    );

    // Verify no command injection by checking shell responsiveness
    child.send_line("echo 'Security test passed'")?;
    child.expect(Regex("Security test passed"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

#[tokio::test]
async fn test_command_injection_via_gitignore_patterns() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for initial watcher
    let _watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create .gitignore with command injection attempts
    let gitignore_path = ctx.test_repo_path.join(".gitignore");
    let injection_patterns = [
        "; touch /tmp/injected_file", // Command separator
        "&& rm -rf /tmp/test",        // Logical AND
        "|| echo 'injected'",         // Logical OR
        "| cat /etc/passwd",          // Pipe
        "`whoami`",                   // Command substitution
        "$(id)",                      // Command substitution
        "\nrm -rf /",                 // Newline injection
    ];

    let malicious_content = injection_patterns.join("\n");
    fs::write(&gitignore_path, malicious_content)?;

    // Give time for processing
    sleep(FSWATCH_DETECTION_DELAY).await;
    sleep(WATCHER_RESTART_TIME).await;

    // Verify watcher is still running (didn't crash from injection attempts)
    let new_pid = wait_for_fswatch_to_start(&mut child).await?;
    assert!(
        is_fswatch_running(new_pid),
        "Watcher should survive command injection attempts"
    );

    // Verify no files were created by injection attempts
    assert!(
        !PathBuf::from("/tmp/injected_file").exists(),
        "Command injection should not create files"
    );

    // Shell should still be responsive
    child.send_line("echo 'Injection prevented'")?;
    child.expect(Regex("Injection prevented"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

#[tokio::test]
async fn test_malicious_global_gitignore_security() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Set up a malicious global gitignore
    let malicious_global_gitignore = ctx.get_unique_attack_path("global_gitignore");
    let malicious_patterns = [
        "; echo 'global_injection' > /tmp/global_attack",
        "$(touch /tmp/global_substitution)",
        "&& rm -rf /tmp/*",
    ];
    fs::write(&malicious_global_gitignore, malicious_patterns.join("\n"))?;

    // Configure git to use the malicious global gitignore
    let mut config = repo.config()?;
    config.set_str(
        "core.excludesfile",
        malicious_global_gitignore.to_str().unwrap(),
    )?;

    // Start watcher (it should read the global gitignore)
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Give time for processing
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Verify watcher handled the malicious global gitignore safely
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should safely handle malicious global gitignore"
    );

    // Verify no attack files were created
    assert!(
        !PathBuf::from("/tmp/global_attack").exists(),
        "Global gitignore injection should not create attack files"
    );
    assert!(
        !PathBuf::from("/tmp/global_substitution").exists(),
        "Global gitignore command substitution should not work"
    );

    Ok(())
}

#[tokio::test]
async fn test_malicious_git_info_exclude_security() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    wait_for_fswatch_to_start(&mut child).await?;
    settle_watcher(&ctx, &mut child, &redraws).await?;
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create malicious .git/info/exclude file
    let git_dir = ctx.test_repo_path.join(".git");
    let info_dir = git_dir.join("info");
    fs::create_dir_all(&info_dir)?;

    let exclude_file = info_dir.join("exclude");
    let malicious_exclude_patterns = [
        "; touch /tmp/exclude_attack",
        "|| echo 'exclude_injection'",
        "& rm /tmp/test_file",
        "`date > /tmp/exclude_date`",
    ];
    fs::write(&exclude_file, malicious_exclude_patterns.join("\n"))?;

    // The helper restarts fswatch for a change to this file, and reads it again.
    let watcher_pid = wait_for_watcher_restart(&mut child, initial_pid)
        .await
        .context("A change to .git/info/exclude did not restart the watcher")?;

    // Verify watcher is running safely
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should safely handle malicious git exclude file"
    );

    // Verify no attack files were created
    assert!(
        !PathBuf::from("/tmp/exclude_attack").exists(),
        "Exclude file injection should not create attack files"
    );
    assert!(
        !PathBuf::from("/tmp/exclude_date").exists(),
        "Exclude file command substitution should not work"
    );

    Ok(())
}

#[tokio::test]
async fn test_no_attack_files_created_during_security_test() -> Result<()> {
    // This test verifies that none of our security tests accidentally created attack files
    let attack_paths = [
        "/tmp/injected_file",
        "/tmp/global_attack",
        "/tmp/global_substitution",
        "/tmp/exclude_attack",
        "/tmp/exclude_date",
    ];

    for attack_path in &attack_paths {
        assert!(
            !PathBuf::from(attack_path).exists(),
            "Attack file {attack_path} should not exist after security tests"
        );
    }

    Ok(())
}

// Starship integration tests

#[tokio::test]
async fn test_prompt_updates_with_starship() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;

    // Use starship for this test
    let mut child = ctx.get_zsh_child(None, true)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Send a newline to trigger initial prompt
    child.send_line("")?;

    // Initial prompt should show clean state (no indicators)
    child.expect(Regex(r"on main.*test>"))?;

    // Create an untracked file to trigger git status change
    let test_file = ctx.test_repo_path.join("untracked.txt");
    fs::write(&test_file, "untracked content")?;

    // Give time for fswatch to detect change and trigger prompt update
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Trigger a new prompt to see the change
    child.send_line("")?;

    // Should show untracked indicator (? in starship)
    let output = child.expect(Regex(r"test>"))?;
    let prompt_output = String::from_utf8_lossy(output.before());

    // tests/starship.toml maps untracked files to "?", so the prompt must
    // contain that indicator once the untracked file exists.
    assert!(
        prompt_output.contains('?'),
        "Starship should show untracked indicator '?': {prompt_output}"
    );

    // Watcher should still be running with starship
    assert!(
        is_fswatch_running(watcher_pid),
        "Watcher should work with Starship"
    );

    Ok(())
}

#[tokio::test]
async fn test_prompt_updates_on_branch_switch_with_starship() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;

    // Use starship for this test
    let mut child = ctx.get_zsh_child(None, true)?;

    // Wait for watcher to start
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Send a newline to trigger initial prompt
    child.send_line("")?;

    // Wait for starship to show initial prompt with main branch
    child.expect(Regex(r"on main .*test>"))?;

    // Create and switch to a new branch
    child.send_line("git checkout -b feature-branch")?;
    child.expect(Regex("Switched to a new branch"))?;

    // Poll for prompt update to new branch name
    wait_for_prompt_change(
        &mut child,
        r"on feature-branch .*test>",
        "feature branch prompt update",
    )
    .await?;
    assert!(is_fswatch_running(watcher_pid));

    // Switch back to main
    child.send_line("git checkout main")?;
    child.expect(Regex("Switched to branch"))?;

    // Poll for prompt update back to main
    wait_for_prompt_change(&mut child, r"on main .*test>", "main branch prompt update").await?;
    assert!(is_fswatch_running(watcher_pid));

    Ok(())
}

/// An `exit` in a subshell runs the shell's exit hooks there, and `$$` is still
/// the shell's own PID, so the plugin's hook must recognize a subshell itself.
#[tokio::test]
async fn test_exit_in_subshell_leaves_watcher_running() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let watcher = Pid::from_raw(i32::try_from(watcher_pid)?);
    let helper = Pid::from_raw(shell_value(&mut child, "$_gpw_helper_pid")?.parse()?);

    run_quietly(&mut child, "( exit )")?;

    assert!(
        process_running(watcher)?,
        "An exit in a subshell stopped the shell's watcher"
    );
    assert!(
        process_running(helper)?,
        "An exit in a subshell stopped the shell's helper"
    );

    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(watcher_pid).await?;
    wait_for_shell_exit(helper)
        .await
        .context("The helper should exit with its shell")?;

    Ok(())
}

async fn wait_for_helper_state_cleared(child: &mut OsSession) -> Result<()> {
    let start = tokio::time::Instant::now();
    loop {
        let state = shell_value(child, "$_gpw_helper_fd|$_gpw_helper_pid|$_gpw_fswatch_pid")?;
        if state == "||" {
            return Ok(());
        }
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "The shell kept the state of a helper that stopped: {state:?}"
        );
        sleep(POLL_INTERVAL).await;
    }
}

fn failing_mkfifo_prelude(ctx: &TestContext, log: &Path) -> Result<String> {
    path_stub_prelude(
        ctx,
        "mkfifo-bin",
        "mkfifo",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 1\n",
            log.display()
        ),
    )
}

/// A failed mktemp must end the setup. Going on with empty paths would make a
/// root shell create a FIFO at /events.
#[tokio::test]
async fn test_watcher_not_started_when_the_temporary_directory_cannot_be_created() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let missing = ctx.temp_dir.path().join("missing");
    let log = ctx.temp_dir.path().join("mkfifo.log");
    let prelude = failing_mkfifo_prelude(&ctx, &log)?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("TMPDIR", missing.to_str().context("TMPDIR is not UTF-8")?)],
        &prelude,
    )?;

    child
        .expect("git-prompt-watcher: cannot create a temporary directory")
        .context("The shell should show the error")?;
    wait_for_helper_state_cleared(&mut child).await?;
    assert!(
        !log.exists(),
        "The setup went on without a temporary directory: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

#[tokio::test]
async fn test_watcher_not_started_when_the_pipe_cannot_be_created() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let log = ctx.temp_dir.path().join("mkfifo.log");
    let prelude = failing_mkfifo_prelude(&ctx, &log)?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("TMPDIR", tmp.to_str().context("TMPDIR is not UTF-8")?)],
        &prelude,
    )?;

    child
        .expect("git-prompt-watcher: cannot create a FIFO")
        .context("The shell should show the error")?;
    wait_for_helper_state_cleared(&mut child).await?;
    assert_eq!(fs::read_to_string(&log)?.lines().count(), 1);
    wait_for_condition("the helper's directory to be removed", || {
        Ok(helper_directories(&tmp)?.is_empty())
    })
    .await
}

/// Stands in for gh, answering for a repository by its name so that no test
/// reaches the network. `gated` and `stubborn` (which ignores SIGTERM) wait for
/// a release file, so a test controls when a lookup finishes.
const GH_STUB: &str = r#"#!/bin/sh
if [ -t 0 ]; then stdin=tty; else stdin=notty; fi
printf '%s|%s|%s|%s|%s\n' "$$" "$*" "${GH_PROMPT_DISABLED-}" \
    "${GH_NO_UPDATE_NOTIFIER-}" "$stdin" >> "$GPW_TEMP_DIR/gh-calls.log"
repo=
for arg in "$@"; do
    case $arg in repos/*) repo=${arg#repos/} ;; esac
done
case $repo in
*/archived) echo true ;;
*/active) echo false ;;
*/missing)
    echo '{"message":"Not Found","status":"404"}'
    echo 'gh: Not Found (HTTP 404)' >&2
    exit 1
    ;;
*/gated | */stubborn)
    case $repo in */stubborn) trap '' TERM ;; esac
    echo "start $$" >> "$GPW_TEMP_DIR/gh-events.log"
    i=0
    while [ ! -e "$GPW_TEMP_DIR/gh-release" ] && [ "$i" -lt 400 ]; do
        sleep 0.05
        i=$((i + 1))
    done
    echo "answering $$" >> "$GPW_TEMP_DIR/gh-events.log"
    echo true
    ;;
*) exit 1 ;;
esac
"#;

const ARCHIVED_POLL_INTERVAL: Duration = Duration::from_millis(50);

fn install_gh_stub(ctx: &TestContext) -> Result<PathBuf> {
    let bin = ctx.temp_dir.path().join("gh-bin");
    fs::create_dir_all(&bin)?;
    let gh = bin.join("gh");
    fs::write(&gh, GH_STUB)?;
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))?;
    Ok(bin)
}

/// Zsh that puts the stub ahead of any real gh, which `common_setup` and the
/// developer's PATH may both provide, and opts in to the lookup.
fn archived_prelude(ctx: &TestContext) -> Result<String> {
    let bin = install_gh_stub(ctx)?;
    Ok(format!(
        "export PATH='{}':$PATH\nzstyle ':git-prompt-watcher:archived' enabled yes\n",
        bin.display()
    ))
}

fn archived_child(ctx: &TestContext, cwd: Option<&Path>, starship: bool) -> Result<OsSession> {
    let prelude = archived_prelude(ctx)?;
    ctx.get_zsh_child_with(cwd, starship, &[], &prelude)
}

fn set_config(repo: &Repository, key: &str, value: &str) -> Result<()> {
    repo.config()?
        .set_str(key, value)
        .with_context(|| format!("Failed to set {key}"))
}

fn set_remote(repo: &Repository, name: &str, url: &str) -> Result<()> {
    set_config(repo, &format!("remote.{name}.url"), url)
}

fn current_branch(repo: &Repository) -> Result<String> {
    repo.head()?
        .shorthand()
        .map(str::to_owned)
        .context("HEAD has no branch name")
}

fn gh_calls(ctx: &TestContext) -> Result<Vec<String>> {
    let log = ctx.temp_dir.path().join("gh-calls.log");
    match fs::read_to_string(&log) {
        Ok(contents) => Ok(contents.lines().map(str::to_owned).collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

async fn wait_for_gh_event(ctx: &TestContext, session: &mut OsSession, event: &str) -> Result<Pid> {
    let log = ctx.temp_dir.path().join("gh-events.log");
    let prefix = format!("{event} ");
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        read_pending_output(session)?;
        if let Ok(contents) = fs::read_to_string(&log)
            && let Some(pid) = contents.lines().find_map(|line| line.strip_prefix(&prefix))
        {
            return Ok(Pid::from_raw(pid.parse()?));
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("gh stub never logged {event:?}"))
}

fn release_gh(ctx: &TestContext) -> Result<()> {
    fs::write(ctx.temp_dir.path().join("gh-release"), "")?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ArchivedState {
    status: String,
    var: Option<String>,
    generation: u32,
}

fn archived_state(session: &mut OsSession, transcript: &mut String) -> Result<ArchivedState> {
    let value = shell_value_recording(
        session,
        "$_gpw_archived_status:${GIT_PROMPT_WATCHER_ARCHIVED-<unset>}:$_gpw_archived_generation",
        transcript,
    )?;
    let mut parts = value.splitn(3, ':');
    let (Some(status), Some(var), Some(generation)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(anyhow!("Malformed archived state {value:?}"));
    };
    Ok(ArchivedState {
        status: status.to_owned(),
        var: (var != "<unset>").then(|| var.to_owned()),
        generation: generation.parse()?,
    })
}

/// A lookup reports `pending` until it ends, so an absent marker is never
/// mistaken for a negative answer.
async fn wait_for_archived(
    session: &mut OsSession,
    status: &str,
    min_generation: u32,
    transcript: &mut String,
) -> Result<ArchivedState> {
    let start = tokio::time::Instant::now();
    let mut last = None;
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        let state = archived_state(session, transcript)?;
        if state.status == status && state.generation >= min_generation {
            return Ok(state);
        }
        last = Some(state);
        sleep(ARCHIVED_POLL_INTERVAL).await;
    }
    Err(anyhow!(
        "Archived lookup did not reach {status:?} (generation >= {min_generation}); last {last:?}"
    ))
}

async fn wait_for_archived_status(session: &mut OsSession, status: &str) -> Result<ArchivedState> {
    wait_for_archived(session, status, 1, &mut String::new()).await
}

/// Read through a file because a pipe would run the builtin in a subshell.
fn fd_handlers(ctx: &TestContext, session: &mut OsSession) -> Result<String> {
    let path = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(session, &format!("zle -F -L > '{}'", path.display()))?;
    Ok(fs::read_to_string(path)?)
}

#[tokio::test]
async fn test_archived_remote_sets_variable_and_starship_marker() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "git@github.com:acme/archived.git")?;
    let branch = current_branch(&repo)?;

    let mut child = archived_child(&ctx, None, true)?;

    // No input: the lookup's own redraw has to bring the marker.
    child.expect(Regex(format!("archived:origin on {branch}")))?;

    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    let calls = gh_calls(&ctx)?;
    assert_eq!(calls.len(), 1, "One lookup expected: {calls:?}");
    let fields: Vec<_> = calls[0].split('|').collect();
    assert_eq!(
        &fields[1..],
        &[
            "api --hostname github.com repos/acme/archived --jq .archived",
            "1",
            "1",
            "notty"
        ]
    );
    Ok(())
}

#[tokio::test]
async fn test_active_remote_leaves_variable_unset() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    let mut child = archived_child(&ctx, None, false)?;

    let state = wait_for_archived_status(&mut child, "active").await?;
    assert_eq!(state.var, None);
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_off_by_default() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let bin = install_gh_stub(&ctx)?;
    let prelude = format!("export PATH='{}':$PATH\n", bin.display());
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_fswatch_to_start(&mut child).await?;
    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!(
        state,
        ArchivedState {
            status: "off".to_owned(),
            var: None,
            generation: 0
        }
    );
    assert_eq!(
        gh_calls(&ctx)?,
        Vec::<String>::new(),
        "gh ran without the opt-in"
    );
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_follows_branch_upstream() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/archived.git")?;
    let head = repo.head()?.peel_to_commit()?;
    repo.branch("feature", &head, false)?;
    set_config(&repo, "branch.feature.remote", "upstream")?;
    let main = current_branch(&repo)?;

    let mut child = archived_child(&ctx, None, false)?;
    let mut transcript = String::new();
    let mut state = wait_for_archived(&mut child, "active", 1, &mut transcript).await?;

    for (branch, status, var) in [
        ("feature", "archived", Some("upstream")),
        (main.as_str(), "active", None),
        ("feature", "archived", Some("upstream")),
    ] {
        run_quietly(&mut child, &format!("git checkout -q {branch}"))?;
        state =
            wait_for_archived(&mut child, status, state.generation + 1, &mut transcript).await?;
        assert_eq!(state.var.as_deref(), var, "On branch {branch}");
    }

    let calls = gh_calls(&ctx)?;
    assert_eq!(
        calls.len(),
        2,
        "Each repository should be asked about once per visit: {calls:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_uses_origin_on_detached_head() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/active.git")?;
    let branch = current_branch(&repo)?;
    set_config(&repo, &format!("branch.{branch}.remote"), "upstream")?;

    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "active").await?;

    run_quietly(&mut child, "git checkout -q --detach")?;
    let state = wait_for_archived(
        &mut child,
        "archived",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_follows_upstream_config_change() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/archived.git")?;
    let branch = current_branch(&repo)?;

    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "active").await?;

    run_quietly(
        &mut child,
        &format!("git config branch.{branch}.remote upstream"),
    )?;
    let state = wait_for_archived(
        &mut child,
        "archived",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var.as_deref(), Some("upstream"));
    Ok(())
}

#[tokio::test]
async fn test_archived_marker_cleared_while_new_lookup_pending() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/gated.git")?;
    let head = repo.head()?.peel_to_commit()?;
    repo.branch("feature", &head, false)?;
    set_config(&repo, "branch.feature.remote", "upstream")?;

    let mut child = archived_child(&ctx, None, false)?;
    let before = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(before.var.as_deref(), Some("origin"));

    run_quietly(&mut child, "git checkout -q feature")?;
    // The gated lookup cannot answer, so only the helper's report of its target
    // can take the old marker down.
    let state = wait_for_archived(
        &mut child,
        "pending",
        before.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(
        state.var, None,
        "The previous remote's marker outlived its branch"
    );

    release_gh(&ctx)?;
    let after = wait_for_archived(
        &mut child,
        "archived",
        before.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(after.var.as_deref(), Some("upstream"));
    Ok(())
}

/// A lookup that runs again for the same remote, as after its URL changes,
/// keeps the marker until the answer arrives, so that the marker does not
/// flicker on every lookup that confirms it.
#[tokio::test]
async fn test_archived_marker_kept_while_the_same_remote_is_looked_up_again() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let mut child = archived_child(&ctx, None, false)?;
    let before = wait_for_archived_status(&mut child, "archived").await?;

    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    wait_for_gh_event(&ctx, &mut child, "start").await?;
    let pending = wait_for_archived(
        &mut child,
        "pending",
        before.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(pending.var.as_deref(), Some("origin"));

    release_gh(&ctx)?;
    let after = wait_for_archived(
        &mut child,
        "archived",
        pending.generation,
        &mut String::new(),
    )
    .await?;
    assert_eq!(after.var.as_deref(), Some("origin"));
    Ok(())
}

/// The helper's git commands run from the top of the work tree, not from the
/// directory the shell was in, which a checkout or a clean can remove.
#[tokio::test]
async fn test_archived_lookup_survives_removal_of_the_start_directory() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    let subdir = ctx.test_repo_path.join("subdir");
    fs::create_dir_all(&subdir)?;
    let mut child = archived_child(&ctx, Some(&subdir), false)?;
    let state = wait_for_archived_status(&mut child, "active").await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    settle_watcher(&ctx, &mut child, &redraws).await?;

    fs::remove_dir(&subdir)?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let state = wait_for_archived(
        &mut child,
        "archived",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_in_linked_worktree() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/archived.git")?;
    let worktree_path = ctx.temp_dir.path().join("linked");
    repo.worktree("linked", &worktree_path, None)?;
    set_config(&repo, "branch.linked.remote", "upstream")?;

    let mut child = archived_child(&ctx, Some(&worktree_path), false)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("upstream"));

    run_quietly(&mut child, "git checkout -q -b elsewhere")?;
    let state = wait_for_archived(
        &mut child,
        "active",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var, None);

    run_quietly(&mut child, "git config branch.elsewhere.remote upstream")?;
    let state = wait_for_archived(
        &mut child,
        "archived",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var.as_deref(), Some("upstream"));
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_follows_per_worktree_config_change() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/archived.git")?;
    set_config(&repo, "extensions.worktreeConfig", "true")?;
    let branch = current_branch(&repo)?;

    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "active").await?;

    run_quietly(
        &mut child,
        &format!("git config --worktree branch.{branch}.remote upstream"),
    )?;
    let state = wait_for_archived(
        &mut child,
        "archived",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var.as_deref(), Some("upstream"));
    Ok(())
}

/// A reftable repository's HEAD file never changes, so only its table list
/// shows a branch switch.
#[tokio::test]
async fn test_archived_lookup_follows_branch_switch_in_reftable_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    fs::create_dir_all(&ctx.test_repo_path)?;
    let git = |args: &[&str]| -> Result<()> {
        let status = Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(["-c", &format!("user.name={TEST_USER}")])
            .args(["-c", &format!("user.email={TEST_EMAIL}")])
            .args(args)
            .current_dir(&ctx.test_repo_path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .context("Failed to run git")?;
        anyhow::ensure!(status.success(), "git {args:?} failed: {status}");
        Ok(())
    };
    git(&["init", "-q", "--ref-format=reftable", "-b", "main"])?;
    git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/acme/archived.git",
    ])?;
    git(&[
        "remote",
        "add",
        "upstream",
        "https://github.com/acme/active.git",
    ])?;
    git(&["commit", "-q", "--allow-empty", "-m", "Initial commit"])?;
    git(&["branch", "feature"])?;
    git(&["config", "branch.feature.remote", "upstream"])?;

    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));

    run_quietly(&mut child, "git checkout -q feature")?;
    let state = wait_for_archived(
        &mut child,
        "active",
        state.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(state.var, None);
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_not_repeated_within_repo_subdirs() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let deeper = ctx.test_repo_path.join("sub/deeper");
    fs::create_dir_all(&deeper)?;

    let mut child = archived_child(&ctx, None, false)?;
    let before = wait_for_archived_status(&mut child, "archived").await?;

    change_directory(&mut child, &ctx.test_repo_path.join("sub"))?;
    change_directory(&mut child, &deeper)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    run_quietly(&mut child, ":")?;

    assert_eq!(archived_state(&mut child, &mut String::new())?, before);
    assert_eq!(gh_calls(&ctx)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn test_archived_cleared_on_leave_and_requeried_on_reentry() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, None, false)?;
    wait_for_archived_status(&mut child, "archived").await?;

    change_directory(&mut child, &outside)?;
    let away = archived_state(&mut child, &mut String::new())?;
    assert_eq!(away.var, None, "Leaving should clear the marker at once");
    assert_eq!(away.status, "", "Leaving should clear the lookup's state");

    change_directory(&mut child, &ctx.test_repo_path)?;
    let again = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(again.var.as_deref(), Some("origin"));
    assert_eq!(gh_calls(&ctx)?.len(), 2, "Re-entering should ask again");
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_skips_non_github_remotes() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let mut child = archived_child(&ctx, None, false)?;
    let mut state = wait_for_archived_status(&mut child, "none").await?;
    wait_until_watching(&ctx, &mut child).await?;

    for url in [
        "https://gitlab.com/acme/archived.git",
        "https://github.example.com/acme/archived.git",
        "git@github.example.com:acme/archived.git",
        "github-work:acme/archived.git",
        "/srv/git/acme/archived.git",
        "file:///srv/git/acme/archived.git",
    ] {
        set_remote(&repo, "origin", url)?;
        state = wait_for_archived(&mut child, "none", state.generation + 1, &mut String::new())
            .await
            .with_context(|| format!("For {url}"))?;
        assert_eq!(state.var, None);
    }
    assert_eq!(gh_calls(&ctx)?, Vec::<String>::new());
    Ok(())
}

/// A directory of links to everything on PATH except `programs`, which, like
/// gh on GitHub's Ubuntu runners, can share /usr/bin with the tools the plugin
/// needs.
fn path_without(ctx: &TestContext, programs: &[&str]) -> Result<PathBuf> {
    let dir = ctx
        .temp_dir
        .path()
        .join(format!("no-{}-bin", programs.join("-")));
    fs::create_dir_all(&dir)?;
    let path = format!(
        "/opt/homebrew/bin:{}",
        std::env::var("PATH").context("PATH is not set")?
    );
    for entry_dir in std::env::split_paths(&path) {
        let Ok(entries) = fs::read_dir(&entry_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let link = dir.join(&name);
            if !programs.iter().any(|program| name == *program)
                && !link.exists()
                && fs::symlink_metadata(&link).is_err()
            {
                symlink(entry.path(), link)?;
            }
        }
    }
    Ok(dir)
}

#[tokio::test]
async fn test_archived_lookup_silent_without_gh() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let bin = path_without(&ctx, &["gh"])?;
    let prelude = format!(
        "export PATH='{}'\nzstyle ':git-prompt-watcher:archived' enabled yes\n",
        bin.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_fswatch_to_start(&mut child).await?;
    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!((state.status.as_str(), state.generation), ("off", 0));
    Ok(())
}

#[tokio::test]
async fn test_archived_marker_removed_when_disabled_at_runtime() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));

    run_quietly(
        &mut child,
        "zstyle ':git-prompt-watcher:archived' enabled no",
    )?;
    let state = wait_for_archived(&mut child, "off", 0, &mut String::new()).await?;
    assert_eq!(state.var, None);
    Ok(())
}

#[tokio::test]
async fn test_pending_archived_lookup_killed_when_disabled_at_runtime() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    run_quietly(
        &mut child,
        "zstyle ':git-prompt-watcher:archived' enabled no",
    )?;
    wait_for_shell_exit(gh)
        .await
        .context("Disabling the lookup should kill the one in flight")?;
    let fd = shell_value(&mut child, "$_gpw_helper_fd")?;
    assert_eq!(
        fd_handlers(&ctx, &mut child)?,
        format!("zle -F -w {fd} _gpw_on_output\n")
    );
    Ok(())
}

#[tokio::test]
async fn test_slow_archived_lookup_does_not_block_prompt() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;

    // The first prompt arrives while gh is still blocked.
    let mut child = archived_child(&ctx, None, false)?;
    wait_for_gh_event(&ctx, &mut child, "start").await?;
    assert_eq!(shell_value(&mut child, "responsive")?, "responsive");
    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!(state.status, "pending");

    release_gh(&ctx)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

#[tokio::test]
async fn test_superseded_archived_lookup_is_killed() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    change_directory(&mut child, &outside)?;
    wait_for_shell_exit(gh)
        .await
        .context("Leaving the repository should kill its lookup")?;
    assert_eq!(fd_handlers(&ctx, &mut child)?, "");
    Ok(())
}

/// The whole sequence runs as one command line, so the shell exits without
/// having read anything from the helper, which still has to kill its lookup.
#[tokio::test]
async fn test_archived_lookup_killed_on_shell_exit() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, Some(&outside), false)?;
    child.send_line(format!(
        "cd '{}'; \
         until [[ -s $GPW_TEMP_DIR/gh-events.log ]]; do sleep 0.01; done; exit",
        ctx.test_repo_path.display()
    ))?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;
    child.expect(expectrl::Eof)?;
    wait_for_shell_exit(gh)
        .await
        .context("Exiting the shell should kill its lookup")?;
    Ok(())
}

#[tokio::test]
async fn test_late_archived_result_is_discarded() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    set_remote(&repo, "upstream", "https://github.com/acme/stubborn.git")?;
    let branch = current_branch(&repo)?;
    set_config(&repo, &format!("branch.{branch}.remote"), "upstream")?;
    let other_path = ctx.temp_dir.path().join("other_repo");
    let other = Repository::init(&other_path)?;
    set_remote(&other, "origin", "https://github.com/acme/archived.git")?;

    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    change_directory(&mut child, &other_path)?;
    wait_for_archived_status(&mut child, "archived").await?;
    // The helper kills the lookup outright, so the stubborn one never gets to
    // answer "true" for the repository the shell has left.
    wait_for_shell_exit(gh)
        .await
        .context("Leaving the repository should kill its lookup")?;
    release_gh(&ctx)?;
    sleep(Duration::from_millis(500)).await;
    let events = fs::read_to_string(ctx.temp_dir.path().join("gh-events.log"))?;
    assert!(
        !events.contains("answering"),
        "The lookup answered: {events}"
    );

    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

/// The helper restarts fswatch itself when a `.gitignore` changes; the lookup
/// it runs at the same time must survive that.
#[tokio::test]
async fn test_watcher_restart_keeps_archived_lookup() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;

    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    let mut watcher = wait_for_fswatch_to_start(&mut child).await?;
    for round in 0..2 {
        settle_watcher(&ctx, &mut child, &redraws).await?;
        fs::write(
            ctx.test_repo_path.join(".gitignore"),
            format!("*.round{round}\n"),
        )?;
        let next = wait_for_watcher_restart(&mut child, watcher).await?;
        wait_for_process_termination(watcher).await?;
        watcher = next;
    }
    assert!(process_running(gh)?, "A watcher restart killed the lookup");

    release_gh(&ctx)?;
    wait_for_archived_status(&mut child, "archived").await?;
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_errors_are_silent() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/missing.git")?;
    let mut child = archived_child(&ctx, None, false)?;

    let mut transcript = String::new();
    let state = wait_for_archived(&mut child, "unknown", 1, &mut transcript).await?;
    assert_eq!(state.var, None);
    for leaked in ["Not Found", "404"] {
        assert!(
            !transcript.contains(leaked),
            "gh's error reached the terminal: {transcript}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_malicious_remote_urls_never_reach_gh() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let attack = ctx.get_unique_attack_path("remote_url");
    let attack = attack.display();
    let mut child = archived_child(&ctx, None, false)?;
    let mut state = wait_for_archived_status(&mut child, "none").await?;
    wait_until_watching(&ctx, &mut child).await?;

    for url in [
        format!("https://github.com/acme/$(touch {attack})"),
        format!("https://github.com/acme/`touch {attack}`"),
        format!("https://github.com/acme/x;touch {attack}"),
        format!("git@github.com:acme/x$(touch {attack}).git"),
        "https://github.com/acme/../archived".to_owned(),
        "https://github.com/acme/archived?x=1".to_owned(),
        "https://github.com/acme/archived#x".to_owned(),
        "https://github.com/acme/archived\nx".to_owned(),
        "https://github.com/acme%2farchived".to_owned(),
        "https://github.com/acme/archived/extra".to_owned(),
        "https://github.com/acme/..".to_owned(),
        "https://github.com.evil.com/acme/archived".to_owned(),
        "https://evil.com#@github.com/acme/archived".to_owned(),
        "evil@github.com@evil.com:acme/archived".to_owned(),
        "https://github.com/-acme/archived --paginate".to_owned(),
    ] {
        set_remote(&repo, "origin", &url)?;
        state = wait_for_archived(&mut child, "none", state.generation + 1, &mut String::new())
            .await
            .with_context(|| format!("For {url:?}"))?;
    }
    let calls = gh_calls(&ctx)?;
    assert!(calls.is_empty(), "A malicious URL reached gh: {calls:?}");
    assert!(
        !ctx.get_unique_attack_path("remote_url").exists(),
        "A remote URL ran a command"
    );
    Ok(())
}

#[tokio::test]
async fn test_malicious_branch_remote_names_never_reach_gh() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/active.git")?;
    let branch = current_branch(&repo)?;
    let attack = ctx.get_unique_attack_path("branch_remote");
    let attack = attack.display();
    let mut child = archived_child(&ctx, None, false)?;
    let mut state = wait_for_archived_status(&mut child, "active").await?;

    for remote in [
        format!("$(touch {attack})"),
        format!("origin;touch {attack}"),
        format!("`touch {attack}`"),
        "-origin".to_owned(),
        "https://github.com/acme/archived.git".to_owned(),
    ] {
        set_config(&repo, &format!("branch.{branch}.remote"), &remote)?;
        state = wait_for_archived(&mut child, "none", state.generation + 1, &mut String::new())
            .await
            .with_context(|| format!("For {remote:?}"))?;
        assert_eq!(state.var, None);
    }
    assert_eq!(gh_calls(&ctx)?.len(), 1, "Only the first lookup should run");
    assert!(!ctx.get_unique_attack_path("branch_remote").exists());
    Ok(())
}

#[tokio::test]
async fn test_remote_credentials_stay_private() -> Result<()> {
    const SECRET: &str = "SECRETTOKEN";
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(
        &repo,
        "origin",
        &format!("https://user:{SECRET}@github.com/acme/archived.git"),
    )?;
    let mut child = archived_child(&ctx, None, false)?;

    let mut transcript = String::new();
    let state = wait_for_archived(&mut child, "archived", 1, &mut transcript).await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    let state_dump = ctx.temp_dir.path().join("state-dump");
    run_quietly(
        &mut child,
        &format!(
            "{{ typeset -m '_gpw_archived*'; env }} > '{}'",
            state_dump.display()
        ),
    )?;

    let calls = gh_calls(&ctx)?.join("\n");
    assert!(calls.contains("repos/acme/archived"), "{calls}");
    for (place, text) in [
        ("gh's arguments", calls),
        ("the terminal", transcript),
        ("shell state", fs::read_to_string(state_dump)?),
    ] {
        assert!(!text.contains(SECRET), "The credential reached {place}");
    }
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_off_in_noninteractive_shell() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let prelude = archived_prelude(&ctx)?;

    let output = Command::new("zsh")
        .arg("-f")
        .arg("-c")
        .arg(format!(
            "{prelude}source \"$GPW_PLUGIN_PATH\"; cd \"$GPW_REPO\"; :; \
             print -r -- \"helper=[$_gpw_helper_pid]\""
        ))
        .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
        .env("GPW_REPO", &ctx.test_repo_path)
        .env("GPW_TEMP_DIR", ctx.temp_dir.path())
        .current_dir(&outside)
        .output()
        .context("Failed to run zsh")?;
    assert_eq!(String::from_utf8_lossy(&output.stdout), "helper=[]\n");
    assert_eq!(gh_calls(&ctx)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn test_inherited_archived_variable_cleared_at_startup() -> Result<()> {
    let ctx = TestContext::new()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let prelude = archived_prelude(&ctx)?;
    let mut child = ctx.get_zsh_child_with(
        Some(&outside),
        false,
        &[("GIT_PROMPT_WATCHER_ARCHIVED", "origin")],
        &prelude,
    )?;

    assert_eq!(
        shell_value(&mut child, "${GIT_PROMPT_WATCHER_ARCHIVED-<unset>}")?,
        "<unset>"
    );
    Ok(())
}

/// A loader such as zsh-defer passes on the status of sourcing the plugin.
#[tokio::test]
async fn test_sourcing_plugin_succeeds() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    for cwd in [&ctx.test_repo_path, &outside] {
        let output = Command::new("zsh")
            .arg("-f")
            .arg("-c")
            .arg("source \"$GPW_PLUGIN_PATH\"; print -r -- \"status=$?\"")
            .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
            .current_dir(cwd)
            .output()
            .context("Failed to run zsh")?;
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "status=0\n",
            "Sourcing in {}",
            cwd.display()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_resourcing_plugin_cancels_archived_lookup() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;

    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    run_quietly(&mut child, "source \"$GPW_PLUGIN_PATH\"")?;
    wait_for_shell_exit(gh)
        .await
        .context("Sourcing the plugin again should kill the old lookup")?;
    assert_eq!(
        shell_value(&mut child, "${(@M)precmd_functions:#_gpw_precmd}")?,
        "_gpw_precmd"
    );
    Ok(())
}

/// A cd in a subshell or command substitution runs the chpwd hook in a fork
/// that has the shell's `$$` and children, so the hook must leave them alone.
#[tokio::test]
async fn test_subshell_cd_leaves_lookup_and_watcher_alone() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let other_path = ctx.temp_dir.path().join("other_repo");
    Repository::init(&other_path)?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, None, false)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;
    let watcher = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    run_quietly(&mut child, &format!("(cd '{}'; :)", other_path.display()))?;
    run_quietly(
        &mut child,
        &format!("x=$(cd '{}' && pwd)", outside.display()),
    )?;
    sleep(Duration::from_millis(300)).await;

    assert!(process_running(gh)?, "A subshell cd killed the lookup");
    assert!(
        is_fswatch_running(watcher),
        "A subshell cd killed the watcher"
    );
    assert!(
        process_running(Pid::from_raw(helper))?,
        "A subshell cd killed the helper"
    );
    assert_eq!(
        archived_state(&mut child, &mut String::new())?.status,
        "pending"
    );

    release_gh(&ctx)?;
    wait_for_archived_status(&mut child, "archived").await?;
    Ok(())
}

#[tokio::test]
async fn test_archived_lookup_asks_for_repository_as_written() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/Acme/ArchIved.git")?;
    let mut child = archived_child(&ctx, None, false)?;

    wait_for_archived_status(&mut child, "unknown").await?;
    let calls = gh_calls(&ctx)?;
    assert_eq!(calls.len(), 1, "One lookup expected: {calls:?}");
    assert!(
        calls[0].contains("|api --hostname github.com repos/Acme/ArchIved --jq .archived|"),
        "The name should reach gh as written: {calls:?}"
    );
    Ok(())
}

#[tokio::test]
async fn test_plugin_never_runs_the_users_zerr_trap() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let other_path = ctx.temp_dir.path().join("other_repo");
    Repository::init(&other_path)?;
    let log = ctx.temp_dir.path().join("zerr.log");
    let prelude = format!(
        "{}TRAPZERR() {{ print -r -- \"status $? in ${{funcstack[2,-1]}}\" >> \"{}\" }}\n",
        archived_prelude(&ctx)?,
        log.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_archived_status(&mut child, "archived").await?;
    change_directory(&mut child, &other_path)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    wait_for_archived_status(&mut child, "archived").await?;

    assert!(
        !log.exists(),
        "The plugin ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

/// gh fails for a repository it cannot find, and neither its status nor the
/// plugin's own non-zero statuses may reach the user's ZERR trap.
#[tokio::test]
async fn test_failed_archived_lookup_never_runs_the_users_zerr_trap() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/missing.git")?;
    let branch = current_branch(&repo)?;
    set_config(&repo, &format!("branch.{branch}.remote"), "origin")?;
    let log = ctx.temp_dir.path().join("zerr.log");
    let prelude = format!(
        "{}TRAPZERR() {{ print -r -- \"status $? in ${{funcstack[2,-1]}}\" >> \"{}\" }}\n",
        archived_prelude(&ctx)?,
        log.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_archived_status(&mut child, "unknown").await?;
    assert!(
        !log.exists(),
        "The lookup ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

/// No precmd follows a cd made by a widget, so the chpwd hook has to start the
/// lookup itself.
#[tokio::test]
async fn test_archived_lookup_starts_after_cd_from_widget() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let prelude = format!(
        "{}bindkey -e\ncd_widget() {{ cd '{}'; zle reset-prompt }}\nzle -N cd_widget\nbindkey '^]' cd_widget\n",
        archived_prelude(&ctx)?,
        ctx.test_repo_path.display()
    );
    let mut child = ctx.get_zsh_child_with(Some(&outside), false, &[], &prelude)?;

    child.send("\x1d")?;
    wait_for_gh_event(&ctx, &mut child, "start").await?;
    release_gh(&ctx)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

// Lifecycle of the helper process: unloading, reloading, and the ways the
// shell, the helper and fswatch end.

fn child_processes(parent: u32) -> Result<Vec<(u32, String, String)>> {
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().with_cmd(sysinfo::UpdateKind::Always),
    );
    Ok(system
        .processes()
        .values()
        .filter(|process| process.parent().map(sysinfo::Pid::as_u32) == Some(parent))
        .map(|process| {
            let command = process
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            (
                process.pid().as_u32(),
                process.name().to_string_lossy().into_owned(),
                command,
            )
        })
        .collect())
}

fn helper_processes(shell: u32) -> Result<Vec<u32>> {
    Ok(child_processes(shell)?
        .into_iter()
        .filter(|(_, _, command)| command.contains("git-prompt-watcher-helper"))
        .map(|(pid, _, _)| pid)
        .collect())
}

fn fswatch_processes(helpers: &[u32]) -> Result<Vec<u32>> {
    let mut found = Vec::new();
    for helper in helpers {
        found.extend(
            child_processes(*helper)?
                .into_iter()
                .filter(|(_, name, _)| name.contains("fswatch"))
                .map(|(pid, _, _)| pid),
        );
    }
    Ok(found)
}

async fn wait_for_condition(what: &str, mut condition: impl FnMut() -> Result<bool>) -> Result<()> {
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        if condition()? {
            return Ok(());
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("Timed out waiting for {what}"))
}

/// Waits for the redraw log to hold a line, changing a file in the repository
/// until then: fswatch reports its PID before it watches anything.
async fn wait_for_redraw_after_changes(
    ctx: &TestContext,
    child: &mut OsSession,
    redraws: &Path,
) -> Result<()> {
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    loop {
        if start.elapsed() >= WATCHER_RESTART_TIME * writes {
            writes += 1;
            fs::write(
                ctx.test_repo_path.join("changed.txt"),
                format!("{writes}\n"),
            )?;
        }
        read_pending_output(child)?;
        if fs::read_to_string(redraws).is_ok_and(|logged| !logged.is_empty()) {
            return Ok(());
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("A change did not redraw the prompt"));
        }
        sleep(POLL_INTERVAL).await;
    }
}

/// Unloading leaves the shell as it was before the plugin loaded: nothing of the
/// plugin runs, is registered, or is defined, and the helper and its fswatch
/// are gone, so a plugin manager can remove it without restarting the shell.
#[tokio::test]
async fn test_unload_stops_the_helper_and_removes_everything() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let mut child = archived_child(&ctx, None, false)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let shell = shell_pid(&mut child)?;

    run_quietly(&mut child, "git-prompt-watcher_plugin_unload")?;

    wait_for_shell_exit(Pid::from_raw(helper))
        .await
        .context("Unloading should stop the helper")?;
    wait_for_process_termination(fswatch)
        .await
        .context("Unloading should stop fswatch")?;
    let remaining = shell_value(
        &mut child,
        "${(j:,:)${(@M)chpwd_functions:#_gpw*}}|${(j:,:)${(@M)precmd_functions:#_gpw*}}|\
         ${(j:,:)${(@M)zshexit_functions:#_gpw*}}|${(j:,:)${(@M)${(@f)\"$(zle -l)\"}:#_gpw*}}|\
         ${(j:,:)${(@M)${(@k)functions}:#(_gpw_*|git-prompt-watcher_plugin_unload)}}|\
         ${(j:,:)${(@M)${(@k)parameters}:#_gpw_*}}|${GIT_PROMPT_WATCHER_ARCHIVED-<unset>}",
    )?;
    assert_eq!(remaining, "||||||<unset>");
    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    assert_eq!(fs::read_to_string(&handlers)?, "");

    // The shell still changes directory and runs commands, and starts nothing.
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    change_directory(&mut child, &outside)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    assert_eq!(shell_value(&mut child, "$((6 * 7))")?, "42");
    assert_eq!(
        helper_processes(u32::try_from(shell.as_raw())?)?,
        Vec::<u32>::new()
    );
    Ok(())
}

/// The widgets that turn focus reporting on and off go with the plugin too.
#[tokio::test]
async fn test_unload_removes_the_focus_widgets() -> Result<()> {
    let ctx = TestContext::new()?;
    let mut child = focus_test_child(&ctx, "ghostty")?;
    child.expect("\x1b[?1004h")?;

    run_quietly(&mut child, "git-prompt-watcher_plugin_unload")?;

    assert_eq!(
        shell_value(
            &mut child,
            "${(j:,:)${(@M)${(@f)\"$(zle -l)\"}:#_gpw_focus*}}"
        )?,
        ""
    );
    Ok(())
}

/// A plugin manager that reloads the plugin must not end up with two watchers,
/// whose redraws would double, or hooks that run twice. `reload` is the command
/// that sources it again.
async fn assert_sourcing_again_replaces_the_first_copy(reload: &str) -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let first_fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let first_helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let shell = u32::try_from(shell_pid(&mut child)?.as_raw())?;

    run_quietly(&mut child, reload)?;

    let second_fswatch = wait_for_fswatch_to_start(&mut child).await?;
    assert_ne!(second_fswatch, first_fswatch);
    wait_for_shell_exit(Pid::from_raw(first_helper))
        .await
        .context("The first copy's helper should stop")?;
    let helpers = helper_processes(shell)?;
    assert_eq!(helpers.len(), 1, "{helpers:?}");
    assert_eq!(fswatch_processes(&helpers)?, vec![second_fswatch]);
    let hooks = shell_value(
        &mut child,
        "${(j:,:)${(@M)chpwd_functions:#_gpw*}} ${(j:,:)${(@M)precmd_functions:#_gpw*}} \
         ${(j:,:)${(@M)zshexit_functions:#_gpw*}}",
    )?;
    assert_eq!(hooks, "_gpw_chpwd _gpw_precmd _gpw_exit");
    let fd = shell_value(&mut child, "$_gpw_helper_fd")?;
    assert_eq!(
        fd_handlers(&ctx, &mut child)?,
        format!("zle -F -w {fd} _gpw_on_output\n")
    );

    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    wait_for_redraw_after_changes(&ctx, &mut child, &redraws).await
}

#[tokio::test]
async fn test_sourcing_the_plugin_again_replaces_the_first_copy() -> Result<()> {
    assert_sourcing_again_replaces_the_first_copy("source \"$GPW_PLUGIN_PATH\"").await
}

/// The user's options apply to the plugin's top level, which runs as it is
/// sourced.
#[tokio::test]
async fn test_sourcing_the_plugin_again_replaces_the_first_copy_under_ksh_arrays() -> Result<()> {
    assert_sourcing_again_replaces_the_first_copy(
        "setopt KSH_ARRAYS; source \"$GPW_PLUGIN_PATH\"; unsetopt KSH_ARRAYS",
    )
    .await
}

/// A shell killed with SIGKILL runs no exit hook, so the helper has to notice
/// that it is gone, stop fswatch and remove its temporary files.
#[tokio::test]
async fn test_helper_cleans_up_when_the_shell_is_killed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("TMPDIR", tmp.to_str().context("TMPDIR is not UTF-8")?)],
        "",
    )?;
    let shell = shell_pid(&mut child)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let temporary = |tmp: &Path| -> Result<Vec<PathBuf>> {
        Ok(fs::read_dir(tmp)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect())
    };
    assert!(!temporary(&tmp)?.is_empty(), "The helper made no temp dir");

    signal::kill(shell, Signal::SIGKILL)?;
    wait_for_shell_exit(shell).await?;
    // A dead shell that has not been reaped still answers kill -0.
    drop(child);

    wait_for_shell_exit(Pid::from_raw(helper))
        .await
        .context("The helper should exit once the shell is gone")?;
    wait_for_process_termination(fswatch)
        .await
        .context("The helper should stop fswatch")?;
    wait_for_condition("the temporary directory to be removed", || {
        Ok(temporary(&tmp)?.is_empty())
    })
    .await
}

/// fswatch writes its events to the pipe the helper reads, so once the helper is
/// gone, even by SIGKILL, its next write has to fail and end it. A copy of the
/// helper's own end of that pipe inside fswatch would keep it running.
#[tokio::test]
async fn test_fswatch_exits_when_the_helper_is_killed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("TMPDIR", tmp.to_str().context("TMPDIR is not UTF-8")?)],
        "",
    )?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    signal::kill(Pid::from_raw(helper), Signal::SIGKILL)?;
    let start = tokio::time::Instant::now();
    let mut writes = 0;
    while is_fswatch_running(fswatch) {
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            let _ = signal::kill(Pid::from_raw(i32::try_from(fswatch)?), Signal::SIGKILL);
            return Err(anyhow!("fswatch outlived its helper"));
        }
        writes += 1;
        fs::write(
            ctx.test_repo_path.join("changed.txt"),
            format!("{writes}\n"),
        )?;
        sleep(WATCHER_RESTART_TIME / 5).await;
    }
    Ok(())
}

/// A helper whose fswatch dies has nothing left to do. The shell reports that
/// once, drops the helper without spinning on its closed descriptor, and the
/// next visit to a repository starts a new one.
#[tokio::test]
async fn test_shell_reports_a_dead_fswatch_once_and_recovers() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let shell = shell_pid(&mut child)?;

    signal::kill(Pid::from_raw(i32::try_from(fswatch)?), Signal::SIGKILL)?;
    child
        .expect(Regex(
            "git-prompt-watcher: fswatch exited with status \\d+\r?\n",
        ))
        .context("The shell should show the error above the prompt")?;

    let mut transcript = String::new();
    let start = tokio::time::Instant::now();
    loop {
        let state = shell_value_recording(
            &mut child,
            "$_gpw_helper_fd|$_gpw_helper_pid|$_gpw_fswatch_pid",
            &mut transcript,
        )?;
        if state == "||" {
            break;
        }
        anyhow::ensure!(start.elapsed() < PROCESS_POLL_TIMEOUT, "State {state:?}");
        sleep(POLL_INTERVAL).await;
    }
    wait_for_shell_exit(Pid::from_raw(helper))
        .await
        .context("The helper should exit when fswatch does")?;

    let shell_id = sysinfo::Pid::from(usize::try_from(shell.as_raw())?);
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    let mut cpu_time = || -> Result<u64> {
        system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[shell_id]),
            true,
            sysinfo::ProcessRefreshKind::nothing().with_cpu(),
        );
        Ok(system
            .process(shell_id)
            .context("The shell is gone")?
            .accumulated_cpu_time())
    };
    let before = cpu_time()?;
    sleep(Duration::from_secs(1)).await;
    let spent = cpu_time()? - before;
    assert!(spent < 300, "The idle shell used {spent} ms of CPU in 1 s");

    shell_value_recording(&mut child, "done", &mut transcript)?;
    assert!(
        !transcript.contains("fswatch exited"),
        "The error was shown again: {transcript:?}"
    );

    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    change_directory(&mut child, &outside)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    let restarted = wait_for_fswatch_to_start(&mut child).await?;
    assert_ne!(restarted, fswatch);
    Ok(())
}

/// Only an interactive shell with zle has a prompt to redraw, so a script that
/// sources the plugin must not leave a helper and an fswatch behind.
#[tokio::test]
async fn test_non_interactive_shell_starts_no_helper() -> Result<()> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let tmp = ctx.temp_dir.path().join("tmp");
    fs::create_dir_all(&tmp)?;
    let mut script = Command::new("zsh")
        .arg("-fc")
        .arg(
            "source \"$GPW_PLUGIN_PATH\"; print -r -- \"$$\"; \
             print -r -- \"state=[$_gpw_helper_pid][$_gpw_helper_fd][$_gpw_git_dir]\"; \
             sleep 3",
        )
        .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
        .env("XDG_CONFIG_HOME", &ctx.config_home)
        .env("TMPDIR", &tmp)
        .current_dir(&ctx.test_repo_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("Failed to spawn zsh")?;
    let mut lines = BufReader::new(script.stdout.take().context("No stdout")?).lines();
    let pid: u32 = lines.next().context("No PID line")??.parse()?;
    let state = lines.next().context("No state line")??;
    let children = child_processes(pid)?;
    let leftover = fs::read_dir(&tmp)?.count();
    let _ = script.kill();
    let _ = script.wait();

    assert!(
        state.starts_with("state=[][][") && state.ends_with("/.git]"),
        "{state}"
    );
    assert!(
        children
            .iter()
            .all(|(_, name, command)| !name.contains("fswatch")
                && !command.contains("git-prompt-watcher-helper")),
        "{children:?}"
    );
    assert_eq!(leftover, 0, "The script left temporary files");
    Ok(())
}

/// Loaders such as zsh-defer source the plugin inside a function that has
/// `local_traps` set, which undoes every trap the plugin installs when that
/// function returns. The plugin defines none, so it works there.
#[tokio::test]
async fn test_plugin_works_when_loaded_with_local_traps() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let prelude = "source() { emulate -L zsh; setopt local_traps; builtin source \"$@\" }\n";
    let mut child = ctx.get_zsh_child_with(None, false, &[], prelude)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;

    wait_for_redraw_after_changes(&ctx, &mut child, &redraws).await
}

/// The exit hook stops the helper and fswatch before the shell is gone, so that
/// nothing outlives it.
#[tokio::test]
async fn test_shell_exit_stops_the_helper_and_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;

    let mut system = System::new().context("Failed to initialize process monitoring")?;
    assert!(
        has_exited(&mut system, Pid::from_raw(helper))?,
        "The helper outlived the shell"
    );
    wait_for_process_termination(fswatch)
        .await
        .context("fswatch outlived the shell")?;
    Ok(())
}

/// With the shell's MONITOR option off, the helper is in the shell's process
/// group, so Ctrl-C at the prompt or during a command reaches it, and it
/// carries on. fswatch, which handles SIGINT even when it is ignored and on
/// macOS can deadlock doing so while it starts, is in a group of its own and
/// never sees it.
#[tokio::test]
async fn test_ctrl_c_with_monitor_off_leaves_the_watcher_running() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], "unsetopt monitor\n")?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let fswatch_group = nix::unistd::getpgid(Some(Pid::from_raw(i32::try_from(fswatch)?)))?;
    assert_ne!(
        fswatch_group,
        nix::unistd::getpgid(Some(shell_pid(&mut child)?))?,
        "fswatch is in the shell's process group"
    );

    child.send("\x03")?;
    child.expect(Regex(SHELL_PROMPT))?;
    let job = start_foreground_job(&mut child)?;
    child.send("\x03")?;
    wait_for_shell_exit_reading(&mut child, job).await?;
    child.expect(Regex(PROMPT_MARKER))?;

    assert_eq!(
        get_watcher_pid(&mut child)?,
        fswatch,
        "Ctrl-C ended fswatch"
    );
    assert!(is_fswatch_running(fswatch), "Ctrl-C ended fswatch");
    wait_until_watching(&ctx, &mut child).await?;
    assert_eq!(
        shell_value(&mut child, "$_gpw_helper_pid")?,
        helper.to_string()
    );
    assert!(
        process_running(Pid::from_raw(helper))?,
        "Ctrl-C ended the helper"
    );
    Ok(())
}

/// `exec` keeps the shell's PID, so the helper cannot tell from it that the
/// shell is gone. The program the shell execs does not inherit the helper's
/// pipe, and the helper ends once nothing can read what it writes.
#[tokio::test]
async fn test_exec_ends_the_helper_and_fswatch() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let fd = shell_value(&mut child, "$_gpw_helper_fd")?;

    child.send_line("exec zsh -f")?;
    child.send_line(format!(
        "[[ -e /dev/fd/{fd} ]] && print -r -- FD''-open || print -r -- FD''-closed"
    ))?;
    child.expect(Regex("FD-closed"))?;

    wait_for_shell_exit_reading(&mut child, Pid::from_raw(helper))
        .await
        .context("The helper outlived the shell's exec")?;
    wait_for_process_termination(fswatch)
        .await
        .context("fswatch outlived the shell's exec")?;
    Ok(())
}

/// Code outside the plugin can close the helper's descriptor and open a file
/// that gets its number. The plugin stops the helper without reading from or
/// closing that file, and without an error.
#[tokio::test]
async fn test_descriptor_reused_by_another_file_is_left_alone() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let other = ctx.temp_dir.path().join("other");
    fs::write(&other, "first\nsecond\n")?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    child.send_line(format!(
        "fd=$_gpw_helper_fd; exec {{fd}}<&-; held=(); \
         while exec {{other}}<'{}' && (( other != fd )); do held+=($other); done; \
         for x in $held; do exec {{x}}<&-; done",
        other.display()
    ))?;
    let output = child.expect(Regex(PROMPT_MARKER))?;
    let mut transcript = String::from_utf8_lossy(output.before()).into_owned();
    child.expect(Regex(SHELL_PROMPT))?;
    assert_eq!(
        shell_value(&mut child, "$other")?,
        shell_value(&mut child, "$fd")?,
        "The file did not get the helper's descriptor"
    );
    wait_for_helper_state_cleared(&mut child)
        .await
        .context("The shell kept the state of a helper it cannot read")?;

    let line = shell_value_recording(
        &mut child,
        "$(read -r -u $other line && print -r -- $line)",
        &mut transcript,
    )?;
    assert_eq!(line, "first", "The plugin read from or closed the file");
    let handlers = shell_value_recording(&mut child, "$(zle -F -L)", &mut transcript)?;
    assert_eq!(handlers, "");
    assert!(
        !transcript.contains("file descriptor") && !transcript.contains("git-prompt-watcher"),
        "The plugin complained: {transcript:?}"
    );
    let mut system = System::new().context("Failed to initialize process monitoring")?;
    assert!(
        has_exited(&mut system, Pid::from_raw(helper))?,
        "The helper outlived its descriptor"
    );
    wait_for_process_termination(fswatch)
        .await
        .context("fswatch outlived its helper")?;
    Ok(())
}

/// Leaves a shell in a repository whose ignore rules cover `build/` and `*.log`,
/// with redraws logged to the returned path once fswatch watches the tree.
async fn ignored_paths_child(ctx: &TestContext) -> Result<(OsSession, PathBuf)> {
    let _repo = ctx.create_test_repo()?;
    fs::write(ctx.test_repo_path.join(".gitignore"), "build/\n*.log\n")?;
    fs::create_dir_all(ctx.test_repo_path.join("build/deep/dir"))?;
    fs::create_dir_all(ctx.test_repo_path.join("src/nested"))?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    wait_until_watching(ctx, &mut child).await?;
    Ok((child, ctx.temp_dir.path().join("redraws")))
}

async fn assert_no_redraw(
    child: &mut OsSession,
    redraws: &Path,
    changes: impl Fn(u32) -> Result<()>,
) -> Result<()> {
    let before = count_lines(redraws)?;
    for round in 0..3 {
        changes(round)?;
        sleep(Duration::from_millis(150)).await;
    }
    // Long enough for fswatch to end the batches and the shell to read them.
    sleep(CHANGE_RETRY_INTERVAL / 2).await;
    read_pending_output(child)?;
    assert_eq!(
        count_lines(redraws)?,
        before,
        "An ignored change redrew the prompt"
    );
    Ok(())
}

/// Changes only to paths that Git ignores leave the status as it was, however
/// deep they are and whether or not they existed when fswatch started.
#[tokio::test]
async fn test_changes_to_ignored_paths_do_not_redraw() -> Result<()> {
    let ctx = TestContext::new()?;
    let (mut child, redraws) = ignored_paths_child(&ctx).await?;
    let root = ctx.test_repo_path.clone();

    assert_no_redraw(&mut child, &redraws, |round| {
        fs::write(root.join("build/deep/dir/object"), format!("{round}\n"))?;
        fs::write(root.join("top.log"), format!("{round}\n"))?;
        fs::write(root.join("src/nested/deep.log"), format!("{round}\n"))?;
        Ok(())
    })
    .await?;

    // Git's FSMonitor daemon makes a cookie file for each git status, which
    // the prompt runs on every redraw.
    let objects = root.join(".git/objects/ff");
    let cookies = root.join(".git/fsmonitor--daemon/cookies");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(&cookies)?;
    assert_no_redraw(&mut child, &redraws, |round| {
        fs::write(objects.join(format!("{round:038}")), "")?;
        let cookie = cookies.join(format!("{round}"));
        fs::write(&cookie, "")?;
        fs::remove_file(&cookie)?;
        Ok(())
    })
    .await?;

    change_until_logged(&ctx, &mut child, &redraws, count_lines(&redraws)? + 1, true).await?;
    Ok(())
}

/// fswatch watches the whole work tree, not only its top directory, which on
/// Linux takes -r.
#[tokio::test]
async fn test_change_in_a_subdirectory_redraws() -> Result<()> {
    let ctx = TestContext::new()?;
    let (mut child, redraws) = ignored_paths_child(&ctx).await?;
    let before = count_lines(&redraws)?;
    let file = ctx.test_repo_path.join("src/nested/file.txt");

    let start = tokio::time::Instant::now();
    let mut writes = 0;
    while count_lines(&redraws)? == before {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "A change in a subdirectory was never reported"
        );
        writes += 1;
        fs::write(&file, format!("{writes}\n"))?;
        sleep(CHANGE_RETRY_INTERVAL / 2).await;
        read_pending_output(&mut child)?;
    }
    Ok(())
}

/// A directory that Git ignores and that appears while fswatch runs, as a build
/// or a package manager makes, is excluded by a restart. Nothing is watched
/// during the restart, so it redraws in case a change went unseen.
#[tokio::test]
async fn test_new_ignored_directory_is_excluded_from_the_watch() -> Result<()> {
    let ctx = TestContext::new()?;
    let (mut child, redraws) = ignored_paths_child(&ctx).await?;
    let before = count_lines(&redraws)?;
    let old = get_watcher_pid(&mut child)?;

    fs::create_dir_all(ctx.test_repo_path.join("build2.log/a/b"))?;
    // A redraw requested while a command runs waits for the next prompt, so
    // the shell is left idle.
    let start = tokio::time::Instant::now();
    while count_lines(&redraws)? == before {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "The restart did not redraw"
        );
        read_pending_output(&mut child)?;
        sleep(POLL_INTERVAL).await;
    }
    let restarted = wait_for_watcher_restart(&mut child, old).await?;
    let deep = ctx.test_repo_path.join("build2.log/a/b/file");
    assert_no_redraw(&mut child, &redraws, |round| {
        fs::write(&deep, format!("{round}\n"))?;
        Ok(())
    })
    .await?;
    assert_eq!(get_watcher_pid(&mut child)?, restarted);
    Ok(())
}

fn git_in(directory: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()?;
    anyhow::ensure!(status.success(), "git {args:?} failed: {status}");
    Ok(())
}

/// Makes the ref changes that fetch, push and pack-refs make, from `repo`, and
/// waits for each to redraw: a new loose ref, packing it into `packed-refs`,
/// and deleting it there.
async fn assert_ref_changes_redraw(
    child: &mut OsSession,
    repo: &Path,
    redraws: &Path,
) -> Result<()> {
    let steps: [(&str, &[&str]); 3] = [
        (
            "A new ref",
            &["update-ref", "refs/remotes/origin/gpw", "HEAD"],
        ),
        ("pack-refs", &["pack-refs", "--all"]),
        (
            "Deleting a packed ref",
            &["update-ref", "-d", "refs/remotes/origin/gpw"],
        ),
    ];
    for (name, args) in steps {
        let before = count_lines(redraws)?;
        git_in(repo, args)?;
        let start = tokio::time::Instant::now();
        while count_lines(redraws)? == before {
            anyhow::ensure!(
                start.elapsed() < PROCESS_POLL_TIMEOUT,
                "{name} did not redraw"
            );
            read_pending_output(child)?;
            sleep(POLL_INTERVAL).await;
        }
        sleep(WATCHER_RESTART_TIME).await;
        read_pending_output(child)?;
    }
    Ok(())
}

/// A linked worktree shares its refs and `packed-refs` with the main one, in a
/// Git directory outside its work tree.
#[tokio::test]
async fn test_shared_ref_changes_redraw_in_a_linked_worktree() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let linked = ctx.temp_dir.path().join("linked");
    repo.worktree("linked", &linked, None)?;
    let mut child = ctx.get_zsh_child(Some(&linked), false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    change_file_until_logged(&mut child, &linked.join("changed.txt"), &redraws, 1, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;

    assert_ref_changes_redraw(&mut child, &ctx.test_repo_path, &redraws).await
}

/// Git reads `info/exclude` from the Git directory a linked worktree shares
/// with the main one.
#[tokio::test]
async fn test_shared_exclude_change_restarts_fswatch_in_a_linked_worktree() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let exclude = ctx.test_repo_path.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().context("exclude has no parent")?)?;
    fs::write(&exclude, "")?;
    let linked = ctx.temp_dir.path().join("linked");
    repo.worktree("linked", &linked, None)?;
    let mut child = ctx.get_zsh_child(Some(&linked), false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    change_file_until_logged(&mut child, &linked.join("changed.txt"), &redraws, 1, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;

    fs::write(&exclude, "*.tmp\n")?;
    wait_for_watcher_restart(&mut child, pid)
        .await
        .context("A change to the shared info/exclude did not restart fswatch")?;
    Ok(())
}

/// A linked worktree's own Git directory is outside its work tree, and holds
/// the state of a merge, rebase or cherry-pick, but its logs and the cookie
/// files that Git's file system monitor daemon makes for each `git status` change
/// nothing.
#[tokio::test]
async fn test_linked_worktree_git_directory_changes() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    let linked = ctx.temp_dir.path().join("linked");
    repo.worktree("linked", &linked, None)?;
    let git_dir = ctx.test_repo_path.join(".git/worktrees/linked");
    let mut child = ctx.get_zsh_child(Some(&linked), false)?;
    let pid = wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    change_file_until_logged(&mut child, &linked.join("changed.txt"), &redraws, 1, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;

    let cookies = git_dir.join("fsmonitor--daemon/cookies");
    fs::create_dir_all(&cookies)?;
    fs::create_dir_all(git_dir.join("logs"))?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;
    assert_no_redraw(&mut child, &redraws, |round| {
        fs::write(cookies.join(format!("{round}")), "")?;
        fs::write(git_dir.join("logs/HEAD"), format!("{round}\n"))?;
        Ok(())
    })
    .await?;

    let merge_head = git_dir.join("MERGE_HEAD");
    for (name, change) in [("Starting", true), ("Ending", false)] {
        let before = count_lines(&redraws)?;
        if change {
            fs::write(&merge_head, "0000000000000000000000000000000000000000\n")?;
        } else {
            fs::remove_file(&merge_head)?;
        }
        let start = tokio::time::Instant::now();
        while count_lines(&redraws)? == before {
            anyhow::ensure!(
                start.elapsed() < PROCESS_POLL_TIMEOUT,
                "{name} a merge did not redraw"
            );
            read_pending_output(&mut child)?;
            sleep(POLL_INTERVAL).await;
        }
        sleep(WATCHER_RESTART_TIME).await;
        read_pending_output(&mut child)?;
    }
    assert_eq!(get_watcher_pid(&mut child)?, pid);
    Ok(())
}

/// A submodule's Git directory is inside the superproject's, outside the
/// submodule's work tree.
#[tokio::test]
async fn test_ref_changes_redraw_in_a_submodule() -> Result<()> {
    let ctx = TestContext::new()?;
    let parent = ctx.create_test_repo()?;
    let source = TestContext::new()?;
    source.create_test_repo()?;
    add_local_submodule(&parent, &source.test_repo_path, "sub")?;
    let module = ctx.test_repo_path.join("sub");
    let mut child = ctx.get_zsh_child(Some(&module), false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;
    change_file_until_logged(&mut child, &module.join("changed.txt"), &redraws, 1, true).await?;
    sleep(WATCHER_RESTART_TIME).await;
    read_pending_output(&mut child)?;

    assert_ref_changes_redraw(&mut child, &module, &redraws).await
}

/// Directory names reach fswatch as regular expressions, where any character
/// that is special in one must match itself, and fswatch exits on one it cannot
/// compile.
#[tokio::test]
async fn test_ignored_directories_named_with_regex_characters() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    fs::write(ctx.test_repo_path.join(".gitignore"), "ign*/\n")?;
    let names = [
        "ign(", "ign)", "ign[", "ign]", "ign{", "ign}", "ign\\", "ign|x", "ign+", "ign*", "ign?",
        "ign^", "ign$", "ign.x",
    ];
    for name in names {
        fs::create_dir_all(ctx.test_repo_path.join(name).join("inner"))?;
    }
    let mut child = ctx.get_zsh_child(None, false)?;
    let fswatch = wait_for_fswatch_to_start(&mut child).await?;
    wait_until_watching(&ctx, &mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    let root = ctx.test_repo_path.clone();

    assert_no_redraw(&mut child, &redraws, |round| {
        for name in names {
            fs::write(root.join(name).join("inner/file"), format!("{round}\n"))?;
        }
        Ok(())
    })
    .await?;
    assert!(is_fswatch_running(fswatch), "fswatch exited");
    assert_eq!(get_watcher_pid(&mut child)?, fswatch);
    Ok(())
}

/// A stand-in fswatch that waits for `release` on its first run, then prints
/// `message`, a `printf` format, and exits with `status`; later runs keep
/// running.
fn failing_fswatch_prelude(
    ctx: &TestContext,
    release: &Path,
    message: &str,
    status: u8,
) -> Result<String> {
    let first = ctx.temp_dir.path().join("fswatch-first-run");
    path_stub_prelude(
        ctx,
        "failing-fswatch-bin",
        "fswatch",
        &format!(
            "#!/bin/sh\n\
             if [ ! -e '{first}' ]; then\n\
             : > '{first}'\n\
             while [ ! -e '{release}' ]; do sleep 0.05; done\n\
             printf '{message}\\n' >&2\n\
             exit {status}\n\
             fi\n\
             while :; do sleep 1; done\n",
            first = first.display(),
            release = release.display(),
        ),
    )
}

/// After a burst of changes, inotify drops events and fswatch exits. The
/// helper starts it again, which rescans the tree, and redraws.
#[tokio::test]
async fn test_fswatch_queue_overflow_restarts_it_and_redraws() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let release = ctx.temp_dir.path().join("release");
    let prelude = failing_fswatch_prelude(
        &ctx,
        &release,
        "Unknown error.\\nEvent queue overflow.\\nStatus code: 1",
        5,
    )?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let first = wait_for_stand_in_watcher(&mut child, 0).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;

    fs::write(&release, "")?;
    // A redraw requested while a command runs waits for the next prompt, so
    // the shell is left idle.
    let start = tokio::time::Instant::now();
    while count_lines(&redraws)? == 0 {
        anyhow::ensure!(
            start.elapsed() < PROCESS_POLL_TIMEOUT,
            "The restart did not redraw"
        );
        read_pending_output(&mut child)?;
        sleep(POLL_INTERVAL).await;
    }
    // An error would have ended the helper.
    assert!(
        process_running(Pid::from_raw(helper))?,
        "The overflow ended the helper"
    );
    wait_for_stand_in_watcher(&mut child, first).await?;
    Ok(())
}

/// fswatch ends with status 0 when a signal asks it to, and the helper starts it
/// again.
#[tokio::test]
async fn test_fswatch_ended_by_a_signal_is_started_again() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let release = ctx.temp_dir.path().join("release");
    let prelude = failing_fswatch_prelude(&ctx, &release, "", 0)?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let first = wait_for_stand_in_watcher(&mut child, 0).await?;
    let helper: i32 = shell_value(&mut child, "$_gpw_helper_pid")?.parse()?;

    fs::write(&release, "")?;
    wait_for_stand_in_watcher(&mut child, first).await?;
    assert!(
        process_running(Pid::from_raw(helper))?,
        "A clean exit of fswatch ended the helper"
    );
    Ok(())
}

/// Any other exit of fswatch is an error, which the shell shows with what
/// fswatch said.
#[tokio::test]
async fn test_fswatch_error_is_shown_with_its_message() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let release = ctx.temp_dir.path().join("release");
    let prelude = failing_fswatch_prelude(
        &ctx,
        &release,
        "A warning.\\nSomething broke.\\nStatus code: 3",
        3,
    )?;
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    wait_for_stand_in_watcher(&mut child, 0).await?;

    fs::write(&release, "")?;
    child
        .expect(Regex(
            "git-prompt-watcher: fswatch exited with status 3: Something broke\\.\r?\n",
        ))
        .context("The shell should show fswatch's error")?;
    wait_for_helper_state_cleared(&mut child).await?;
    Ok(())
}

/// fswatch runs in a process group of its own, which only setsid or perl can
/// give it.
#[tokio::test]
async fn test_missing_setsid_and_perl_is_reported() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let bin = path_without(&ctx, &["setsid", "perl"])?;
    let prelude = format!("export PATH='{}'\n", bin.display());
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    child
        .expect(Regex(
            "git-prompt-watcher: neither setsid nor perl is installed",
        ))
        .context("The shell should say that setsid and perl are missing")?;
    Ok(())
}

/// perl gives fswatch its process group when setsid is not there.
#[tokio::test]
async fn test_perl_gives_fswatch_a_process_group_without_setsid() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let bin = path_without(&ctx, &["setsid"])?;
    let prelude = format!("export PATH='{}'\n", bin.display());
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let fswatch = Pid::from_raw(i32::try_from(wait_for_fswatch_to_start(&mut child).await?)?);
    assert_eq!(
        nix::unistd::getpgid(Some(fswatch))?,
        fswatch,
        "fswatch leads no process group of its own"
    );
    Ok(())
}

#[tokio::test]
async fn test_missing_fswatch_is_reported() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let bin = path_without(&ctx, &["fswatch"])?;
    let prelude = format!("export PATH='{}'\n", bin.display());
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    child
        .expect(Regex("git-prompt-watcher: fswatch is not installed"))
        .context("The shell should say that fswatch is missing")?;
    Ok(())
}
