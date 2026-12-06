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
const PROCESS_CLEANUP_DELAY: Duration = Duration::from_millis(50);
const WATCHER_RESTART_TIME: Duration = Duration::from_millis(500);
const SIGNAL_PROCESSING_TIME: Duration = Duration::from_millis(200);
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
        // Isolate Git configuration using XDG_CONFIG_HOME
        command.env("XDG_CONFIG_HOME", &self.config_home);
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
        .is_some_and(|p| p.name().to_string_lossy().contains("fswatch"))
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

/// Polls the shell variable to get the watcher's PID.
async fn get_watcher_pid_from_shell(session: &mut OsSession) -> Result<u32> {
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        if let Ok(pid) = get_watcher_pid(session)
            && pid > 0
        {
            return Ok(pid);
        }
        sleep(POLL_INTERVAL).await;
    }
    Err(anyhow!("Watcher PID variable was not set or was empty"))
}

/// Waits for the fswatch process to start by polling the shell variable.
async fn wait_for_fswatch_to_start(session: &mut OsSession) -> Result<u32> {
    let pid = get_watcher_pid_from_shell(session).await?;
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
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

/// Helper function to get watcher PID from shell session (backwards compatibility)
fn get_watcher_pid(session: &mut OsSession) -> Result<u32> {
    session.send_line("echo \"WATCHERPID:$_git_prompt_watcher_pid:\"")?;
    let output = session.expect(Regex(r"WATCHERPID:(\d+):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let pid_str = full_match
        .strip_prefix("WATCHERPID:")
        .context("Failed to strip prefix from PID match")?
        .strip_suffix(":")
        .context("Failed to strip suffix from PID match")?;
    session.expect(Regex(SHELL_PROMPT))?;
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

    // Give time for watcher to stop
    sleep(PROCESS_CLEANUP_DELAY).await;
    sleep(SIGNAL_PROCESSING_TIME).await;

    // Watcher should be stopped
    assert!(
        !is_fswatch_running(watcher_pid),
        "Watcher should stop outside git repo"
    );

    Ok(())
}

#[tokio::test]
async fn test_signal_handling_setup() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get shell PID for signal testing
    child.send_line("echo \"SHELL_PID:$$:\"")?;
    let output = child.expect(Regex(r"SHELL_PID:(\d+):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let shell_pid_str = full_match
        .strip_prefix("SHELL_PID:")
        .unwrap()
        .strip_suffix(":")
        .unwrap();
    let shell_pid: u32 = shell_pid_str.parse()?;
    child.expect(Regex(SHELL_PROMPT))?;

    // Test signal delivery to shell (should not crash)
    let shell_pid_nix = Pid::from_raw(i32::try_from(shell_pid).expect("shell PID too large"));
    signal::kill(shell_pid_nix, Signal::SIGUSR1)?;

    // Give time for signal processing
    sleep(SIGNAL_PROCESSING_TIME).await;

    // Shell should still be responsive
    child.send_line("echo 'Signal handled'")?;
    child.expect(Regex("Signal handled"))?;
    child.expect(Regex(SHELL_PROMPT))?;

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

/// Inside a repository, so that the watcher's zle -F handler, not the trap,
/// handles the signals these tests send.
fn focus_test_child(ctx: &TestContext, terminal: &str) -> Result<OsSession> {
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
print -r -- $$ > "$GPW_TEMP_DIR/focus_pid"
"#,
    )
}

#[tokio::test]
async fn test_focus_defers_prompt_updates_without_output() -> Result<()> {
    for terminal in ["iTerm.app", "ghostty"] {
        for keymap in ["emacs", "viins", "vicmd"] {
            let ctx = TestContext::new()?;
            let mut child = focus_test_child(&ctx, terminal)?;
            child.expect("\x1b[?1004h")?;
            let main_keymap = if keymap == "vicmd" { "viins" } else { keymap };
            child.send_line(format!(
                "functions[_safe_reset_prompt]=$'print -r -- handled >> \"$GPW_TEMP_DIR/focus_signals\"\\n'$functions[_safe_reset_prompt]; bindkey -A {main_keymap} main"
            ))?;
            child.expect("\x1b[?1004l")?;
            child.expect("\x1b[?1004h")?;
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

            let pid = fs::read_to_string(ctx.temp_dir.path().join("focus_pid"))?;
            let pid = Pid::from_raw(pid.trim().parse()?);
            for count in 1..=3 {
                signal::kill(pid, Signal::SIGUSR1)?;
                wait_for_file_contents(
                    &ctx.temp_dir.path().join("focus_signals"),
                    &"handled\n".repeat(count),
                )
                .await?;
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

            signal::kill(pid, Signal::SIGUSR1)?;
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
    let pid = fs::read_to_string(ctx.temp_dir.path().join("focus_pid"))?;
    signal::kill(Pid::from_raw(pid.trim().parse()?), Signal::SIGUSR1)?;
    child.expect(SHELL_PROMPT)?;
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

#[tokio::test]
async fn test_signal_delivery_to_shell() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Get shell PID
    child.send_line("echo \"SHELL_PID:$$:\"")?;
    let output = child.expect(Regex(r"SHELL_PID:(\d+):"))?;
    let matches: Vec<_> = output.matches().collect();
    let full_match = String::from_utf8_lossy(matches[0]);
    let shell_pid: u32 = full_match
        .strip_prefix("SHELL_PID:")
        .unwrap()
        .strip_suffix(":")
        .unwrap()
        .parse()?;
    child.expect(Regex(SHELL_PROMPT))?;

    // Send SIGUSR2 to trigger watcher restart
    let shell_pid_nix = Pid::from_raw(i32::try_from(shell_pid).expect("shell PID too large"));
    signal::kill(shell_pid_nix, Signal::SIGUSR2)?;

    // Give time for signal processing and watcher restart
    sleep(SIGNAL_PROCESSING_TIME).await;

    // Shell should still be responsive after signal
    child.send_line("echo 'After signal'")?;
    child.expect(Regex("After signal"))?;
    child.expect(Regex(SHELL_PROMPT))?;

    Ok(())
}

/// Redraws and restarts run from a zle -F handler, which runs only while zle
/// waits for input. A signal runs its trap wherever it lands, even while zle
/// draws the prompt, and a reset-prompt from there loses output or crashes the
/// shell. So the watcher never signals the shell, and the traps for signals from
/// outside leave the work to the handler, which zsh does not let a trap add.
#[tokio::test]
async fn test_redraws_and_restarts_run_from_zle_handler() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;
    let shell = Pid::from_raw(shell_value(&mut child, "$$")?.parse()?);
    let redraws = ctx.temp_dir.path().join("redraws");
    let restarts = ctx.temp_dir.path().join("restarts");
    run_quietly(
        &mut child,
        &format!(
            "functions[_safe_reset_prompt]=\"print -r -- \\${{(j: :)funcstack}} >> '{}'\"$'\\n'$functions[_safe_reset_prompt]; \
             functions[_start_git_watcher]=\"print -r -- \\${{(j: :)funcstack}} >> '{}'\"$'\\n'$functions[_start_git_watcher]",
            redraws.display(),
            restarts.display()
        ),
    )?;

    let signals = ctx.temp_dir.path().join("signals");
    run_quietly(
        &mut child,
        &format!(
            "functions -c TRAPUSR1 _gpw_test_usr1; \
             TRAPUSR1() {{ (( _gpw_redraw_now )) || print -r -- outside >> '{}'; _gpw_test_usr1 }}",
            signals.display()
        ),
    )?;

    signal::kill(shell, Signal::SIGUSR2)?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("SIGUSR2 did not restart the watcher")?;
    let restarts = fs::read_to_string(restarts)?;
    assert!(
        !restarts.is_empty()
            && restarts
                .lines()
                .all(|line| line.contains("_gpw_notify_handler")),
        "{restarts:?}"
    );
    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    let handlers = fs::read_to_string(handlers)?;
    assert_eq!(
        handlers.matches("_gpw_notify_handler").count(),
        1,
        "{handlers:?}"
    );

    for cause in ["change", "signal"] {
        if redraws.exists() {
            fs::remove_file(&redraws)?;
        }
        if cause == "signal" {
            signal::kill(shell, Signal::SIGUSR1)?;
        }
        let start = tokio::time::Instant::now();
        let mut writes = 0;
        let logged = loop {
            // The restarted fswatch may not watch the tree yet, so keep changing it.
            if cause == "change" && start.elapsed() >= WATCHER_RESTART_TIME * writes {
                writes += 1;
                fs::write(
                    ctx.test_repo_path.join("changed.txt"),
                    format!("{writes}\n"),
                )?;
            }
            read_pending_output(&mut child)?;
            match fs::read_to_string(&redraws) {
                Ok(contents) if !contents.is_empty() => break contents,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            if start.elapsed() > PROCESS_POLL_TIMEOUT {
                return Err(anyhow!("The {cause} did not redraw the prompt"));
            }
            sleep(POLL_INTERVAL).await;
        };
        assert!(
            logged
                .lines()
                .all(|line| line.contains("_gpw_notify_handler")),
            "{cause}: {logged:?}"
        );
        if cause == "change" {
            assert!(!signals.exists(), "The watcher signalled the shell");
        }
    }
    Ok(())
}

fn log_redraws(path: &Path) -> String {
    format!(
        "functions[_safe_reset_prompt]=\"print -r -- redraw >> '{}'\"$'\\n'$functions[_safe_reset_prompt]",
        path.display()
    )
}

/// Requests that pile up while a widget runs all ask for the same redraw, so
/// however many there are, the handler redraws once.
#[tokio::test]
async fn test_a_backlog_of_redraw_requests_redraws_once() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(
        &mut child,
        &format!(
            "{}; backlog() {{ print -nu $_gpw_notify_fd -- ${{(l:12288::.:)}} }}; \
             bindkey -e; zle -N backlog; bindkey '^]' backlog",
            log_redraws(&redraws)
        ),
    )?;

    child.send("\x1d")?;
    let start = tokio::time::Instant::now();
    while !redraws.exists() {
        read_pending_output(&mut child)?;
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("The backlog did not redraw the prompt"));
        }
        sleep(POLL_INTERVAL).await;
    }
    sleep(SIGNAL_PROCESSING_TIME).await;
    read_pending_output(&mut child)?;
    let logged = fs::read_to_string(&redraws)?;
    assert_eq!(logged.lines().count(), 1, "{logged:?}");
    Ok(())
}

/// What was requested while a command ran is on the prompt drawn once it ends,
/// so redrawing that prompt for it is a repeat.
#[tokio::test]
async fn test_requests_made_during_a_command_do_not_redraw_the_next_prompt() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let shell = shell_pid(&mut child)?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(&mut child, &log_redraws(&redraws))?;

    run_quietly(&mut child, "print -nu $_gpw_notify_fd .")?;
    sleep(SIGNAL_PROCESSING_TIME).await;
    read_pending_output(&mut child)?;
    assert!(
        !redraws.exists(),
        "A request made during a command redrew the next prompt"
    );

    // Control: the same log records a redraw made at the prompt.
    signal::kill(shell, Signal::SIGUSR1)?;
    let start = tokio::time::Instant::now();
    while !redraws.exists() {
        read_pending_output(&mut child)?;
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!("SIGUSR1 did not redraw the prompt"));
        }
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

/// A restart that a signal asks for during a command waits for the zle -F
/// handler, which runs once zle waits for input again.
#[tokio::test]
async fn test_restart_requested_during_a_command_happens_afterwards() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;

    run_quietly(&mut child, "kill -USR2 $$")?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("The restart asked for during a command never happened")?;
    Ok(())
}

/// A zle -F handler, unlike a trap, does not keep the user's ZERR trap from
/// running for each failing statement of the restart it carries out, such as the
/// query for a global gitignore that is not set.
#[tokio::test]
async fn test_restart_for_a_signal_never_runs_the_users_zerr_trap() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let log = ctx.temp_dir.path().join("zerr.log");
    let prelude = format!(
        "TRAPZERR() {{ print -r -- \"status $? in ${{funcstack[2,-1]}}\" >> \"{}\" }}\n",
        log.display()
    );
    let mut child =
        ctx.get_zsh_child_with(None, false, &[("GIT_CONFIG_GLOBAL", "/dev/null")], &prelude)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;
    let shell = shell_pid(&mut child)?;

    signal::kill(shell, Signal::SIGUSR2)?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("SIGUSR2 did not restart the watcher")?;

    assert!(
        !log.exists(),
        "The restart ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

/// zle calls a handler again at once for as long as its descriptor reports an
/// error, so one whose pipe is closed has to go, and the watcher has to get a new
/// pipe. Where zle watches descriptors with select, as on macOS, the handler is
/// never called for it, and the next prompt replaces the pipe. The new pipe
/// replaces the old one outright: nothing of it stays open, and the restart it
/// makes answers a restart that was waiting.
#[tokio::test]
async fn test_notify_handler_does_not_spin_when_its_pipe_is_closed() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;
    let redraws = ctx.temp_dir.path().join("redraws");
    run_quietly(
        &mut child,
        &format!(
            "{}; open_fds() {{ local -a open=(/dev/fd/*(N)); print ${{#open}} }}; \
             close_pipe() {{ kill -USR2 $$; exec {{_gpw_notify_fd}}>&- }}; \
             bindkey -e; zle -N close_pipe; bindkey '^]' close_pipe",
            log_redraws(&redraws)
        ),
    )?;
    let open_before = shell_value(&mut child, "$(open_fds)")?;

    child.send("\x1d")?;
    sleep(SIGNAL_PROCESSING_TIME).await;
    read_pending_output(&mut child)?;
    child.send_line("")?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("The watcher kept its closed pipe")?;
    sleep(SIGNAL_PROCESSING_TIME).await;
    read_pending_output(&mut child)?;
    assert!(
        !redraws.exists(),
        "The handler redrew the prompt for its closed pipe: {}",
        fs::read_to_string(&redraws)
            .unwrap_or_default()
            .lines()
            .count()
    );
    assert_eq!(shell_value(&mut child, "$_gpw_restart_pending")?, "0");
    assert_eq!(shell_value(&mut child, "$(open_fds)")?, open_before);
    Ok(())
}

/// Where zle never calls the handler for a closed pipe, as on macOS, the precmd
/// hook that drains the pipe finds it and gives the watcher a new one. The hooks
/// after it still run, even under `POSIX_BUILTINS`, where a failed redirection of
/// a special builtin abandons the hook.
async fn closed_pipe_is_replaced_at_the_next_prompt(option: &str) -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;
    let hook_log = ctx.temp_dir.path().join("late-hook.log");
    run_quietly(
        &mut child,
        &format!(
            "{option}; open_fds() {{ local -a open=(/dev/fd/*(N)); print ${{#open}} }}; \
             late_hook() {{ print -r -- ran >> '{}' }}; precmd_functions+=(late_hook)",
            hook_log.display()
        ),
    )?;
    let open_before = shell_value(&mut child, "$(open_fds)")?;

    run_quietly(
        &mut child,
        &format!(
            "rm -f '{}'; kill -USR2 $$; zle -F $_gpw_notify_fd; exec {{_gpw_notify_fd}}>&-",
            hook_log.display()
        ),
    )?;
    assert_eq!(
        fs::read_to_string(&hook_log).unwrap_or_default(),
        "ran\n",
        "A precmd hook after the drain did not run"
    );
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("The watcher kept its closed pipe")?;
    assert_eq!(shell_value(&mut child, "$_gpw_restart_pending")?, "0");
    assert_eq!(shell_value(&mut child, "$(open_fds)")?, open_before);
    Ok(())
}

#[tokio::test]
async fn test_closed_pipe_is_replaced_at_the_next_prompt() -> Result<()> {
    closed_pipe_is_replaced_at_the_next_prompt("true").await
}

#[tokio::test]
async fn test_closed_pipe_is_replaced_at_the_next_prompt_under_posix_builtins() -> Result<()> {
    closed_pipe_is_replaced_at_the_next_prompt("setopt POSIX_BUILTINS").await
}

/// A SIGUSR2 that arrives while the precmd hook drains the pipe leaves its
/// request there, and the drain takes it with the rest, so the drain has to ask
/// for the restart again.
#[tokio::test]
async fn test_restart_requested_while_the_pipe_drains_still_happens() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let initial = wait_for_fswatch_to_start(&mut child).await?;

    run_quietly(
        &mut child,
        "sysread() { if (( _gpw_test_inject )); then _gpw_test_inject=0; kill -USR2 $$; fi; \
         builtin sysread \"$@\" }; _gpw_test_inject=1",
    )?;
    wait_for_watcher_restart(&mut child, initial)
        .await
        .context("The restart asked for while the pipe drained never happened")?;
    Ok(())
}

/// A shell started by one that loaded the plugin under `ALL_EXPORT` inherits the
/// numbers of descriptors it does not have.
#[tokio::test]
async fn test_pipe_descriptors_from_the_environment_are_ignored() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child_with(
        None,
        false,
        &[("_gpw_notify_fd", "14"), ("_gpw_idle_fd", "15")],
        "",
    )?;
    wait_for_fswatch_to_start(&mut child).await?;

    let handlers = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(&mut child, &format!("zle -F -L > '{}'", handlers.display()))?;
    let handlers = fs::read_to_string(handlers)?;
    assert!(handlers.contains("_gpw_notify_handler"), "{handlers:?}");
    Ok(())
}

#[tokio::test]
async fn test_gitignore_change_handling() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for initial watcher to start
    let initial_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Verify fswatch is running
    assert!(is_fswatch_running(initial_pid), "fswatch should be running");

    // Modify .gitignore directly
    let gitignore = ctx.test_repo_path.join(".gitignore");
    fs::write(&gitignore, "*.log\n")?;

    // Wait for watcher to restart and be fully running after gitignore change
    let current_pid = wait_for_fswatch_to_start(&mut child).await?;

    let mut sys = System::new().context("Failed to initialize process monitoring")?;
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    assert!(
        sys.process(sysinfo::Pid::from(current_pid as usize))
            .is_some(),
        "Watcher should be running after gitignore change"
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
    let initial_pid = get_watcher_pid(&mut child)?;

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
    let new_pid = get_watcher_pid(&mut child)?;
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

    // The disowned child may not have exec'd fswatch yet when its PID is set.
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
    child.send_line("echo \"Outside repo PID: '$_git_prompt_watcher_pid'\"")?;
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
async fn test_watcher_restart_runs_no_exit_hooks_in_reader() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let log = ctx.temp_dir.path().join("exit-hooks.log");
    let prelude = format!(
        "_gpw_test_exit_hook() {{ print -r -- \"hook subshell=$ZSH_SUBSHELL\" >> \"{0}\" }}\n\
         zshexit_functions+=(_gpw_test_exit_hook)\n\
         zshexit() {{ print -r -- \"zshexit subshell=$ZSH_SUBSHELL\" >> \"{0}\" }}\n",
        log.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let reader: i32 = shell_value(&mut child, "$_git_prompt_reader_pid")?.parse()?;

    signal::kill(shell, Signal::SIGUSR2)?;
    wait_for_shell_exit(Pid::from_raw(reader))
        .await
        .context("Old reader should exit when the watcher restarts")?;
    wait_for_process_termination(watcher_pid).await?;

    assert!(
        !log.exists(),
        "Exit hooks ran in a subshell: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    let new_watcher = wait_for_fswatch_to_start(&mut child).await?;
    assert_ne!(new_watcher, watcher_pid, "Watcher should have restarted");

    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    assert_eq!(
        fs::read_to_string(&log)?,
        "zshexit subshell=0\nhook subshell=0\n",
        "Exit hooks should run once, in the shell itself"
    );

    Ok(())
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

    // Nothing in the shell runs after a signal kills it, so the reader
    // subprocess is what has to notice and reap the watcher.
    let terminated = wait_for_process_termination(watcher_pid).await.is_ok();
    assert!(terminated, "Watcher should be terminated when shell exits");

    Ok(())
}

/// A terminal that closes sends escalating signals, and one can kill the shell
/// partway through stopping the watcher in its exit hook. Whichever process it
/// has signalled by then, fswatch must not be left running with nothing to reap
/// it.
#[tokio::test]
async fn test_watcher_reaped_when_shell_dies_while_stopping_it() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let shell = shell_pid(&mut child)?;
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;
    let watcher = Pid::from_raw(i32::try_from(watcher_pid)?);
    let reader: i32 = shell_value(&mut child, "$_git_prompt_reader_pid")?.parse()?;

    child.send_line(
        "functions -c _gpw_kill_if_child _gpw_test_kill; \
         _gpw_kill_if_child() { _gpw_test_kill \"$@\"; kill -KILL $$ }; _stop_git_watcher",
    )?;
    wait_for_shell_exit_reading(&mut child, shell).await?;

    // Where nothing reaps orphans, as under Docker's PID 1, a killed fswatch
    // stays a zombie, which counts as stopped here.
    let stopped = wait_for_shell_exit(watcher).await;
    if stopped.is_err() {
        let _ = signal::kill(watcher, Signal::SIGKILL);
    }
    stopped.context("fswatch outlived a shell killed while stopping it")?;

    // The reader goes on until the dead shell is reaped, which dropping the
    // session does.
    drop(child);
    wait_for_shell_exit(Pid::from_raw(reader))
        .await
        .context("The reader should exit once the shell is gone")?;
    Ok(())
}

/// A reader that is terminated skips its cleanup, so a shell killed right after
/// it signals the reader must already have removed the temporary files.
#[tokio::test]
async fn test_temporary_files_removed_when_shell_dies_after_signalling_reader() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;
    let shell = shell_pid(&mut child)?;
    wait_for_fswatch_to_start(&mut child).await?;
    let pipe_dir = PathBuf::from(shell_value(&mut child, "$_git_prompt_pipe_dir")?);
    let filter_file = PathBuf::from(shell_value(&mut child, "$_git_prompt_filter_file")?);
    assert!(pipe_dir.exists() && filter_file.exists());

    child.send_line(
        "functions -c _gpw_kill_if_child _gpw_test_kill; \
         _gpw_kill_if_child() { _gpw_test_kill \"$@\"; [[ $2 == TERM ]] && kill -KILL $$ }; \
         _stop_git_watcher",
    )?;
    wait_for_shell_exit_reading(&mut child, shell).await?;
    drop(child);

    let start = tokio::time::Instant::now();
    while pipe_dir.exists() || filter_file.exists() {
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            let _ = fs::remove_dir_all(&pipe_dir);
            let _ = fs::remove_file(&filter_file);
            return Err(anyhow!("The temporary files outlived the shell"));
        }
        sleep(POLL_INTERVAL).await;
    }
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
                "source \"$GPW_PLUGIN_PATH\"; kill -{name} $$; print SURVIVED"
            ))
            .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
            .current_dir(&outside)
            .output()
            .context("Failed to run zsh")?;
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("SURVIVED"),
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

    // Give time for the watcher to be stopped
    sleep(PROCESS_CLEANUP_DELAY).await;
    sleep(SIGNAL_PROCESSING_TIME).await;

    // Original watcher should be stopped
    assert!(
        !is_fswatch_running(initial_pid),
        "Original watcher should be stopped when leaving repo"
    );

    Ok(())
}

/// Zsh that records every git invocation the plugin makes, so a test can assert
/// whether the plugin forked git at all.
fn git_logging_prelude(log: &Path) -> String {
    format!(
        "git() {{ print -r -- \"$*\" >> \"{}\"; command git \"$@\"; }}\n",
        log.display()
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

#[tokio::test]
async fn test_no_git_fork_outside_repository() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let log = ctx.temp_dir.path().join("git-calls.log");
    let prelude = format!("{}{}", git_logging_prelude(&log), archived_prelude(&ctx)?);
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
    let prelude = git_logging_prelude(&log);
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
    child.send_line("echo \"WATCHERPID:'$_git_prompt_watcher_pid':\"")?;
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
async fn test_watcher_starts_under_no_unset_without_a_work_tree() -> Result<()> {
    let ctx = TestContext::new()?;
    // A bare repository has no work tree, so Git answers with one line only.
    let bare = ctx.temp_dir.path().join("bare.git");
    Repository::init_bare(&bare)?;
    let mut child = ctx.get_zsh_child_with(Some(&bare), false, &[], "setopt NO_UNSET\n")?;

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
    let watcher_pid = get_watcher_pid(&mut child)?;

    // Verify watcher is running
    let mut sys = System::new().context("Failed to initialize process monitoring")?;
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    assert!(
        sys.process(sysinfo::Pid::from(watcher_pid as usize))
            .is_some(),
        "Watcher should be running"
    );

    // Check jobs output - should be completely empty (no jobs at all)
    child.send_line("jobs")?;
    child.expect(Regex("test>"))?;

    // Start a background job to verify jobs command works
    child.send_line("sleep 10 &")?;
    child.expect(Regex("test>"))?;

    // Now jobs should show exactly one job (the sleep command) but still not fswatch
    child.send_line("jobs")?;
    let output = child.expect(Regex("test>"))?;
    let jobs_output = String::from_utf8_lossy(output.before());

    // Should contain sleep but not fswatch
    assert!(
        jobs_output.contains("sleep"),
        "jobs should show background sleep: {jobs_output}"
    );
    assert!(
        !jobs_output.contains("fswatch"),
        "fswatch should not appear in jobs output: {jobs_output}"
    );

    // Kill the sleep job
    child.send_line("kill %1")?;
    child.expect(Regex("test>"))?;

    Ok(())
}

#[tokio::test]
async fn test_large_gitignore_file_handling() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let mut child = ctx.get_zsh_child(None, false)?;

    // Wait for initial watcher to start
    let _watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Create a large .gitignore file
    let large_gitignore_path = ctx.test_repo_path.join(".gitignore");
    let large_content = (0..1000).fold(String::new(), |mut acc, i| {
        use std::fmt::Write;
        writeln!(&mut acc, "pattern{i}").unwrap();
        acc
    });
    fs::write(&large_gitignore_path, large_content)?;

    // Give fswatch time to detect the change and restart
    sleep(FSWATCH_DETECTION_DELAY).await;

    // Wait a bit more for the signal processing
    sleep(WATCHER_RESTART_TIME).await;

    // The watcher should have restarted and still be running
    let new_pid = get_watcher_pid(&mut child)?;
    // Don't require PID to be different - the important thing is that it's still running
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
    let final_pid = get_watcher_pid(&mut child)?;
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
    let current_pid = get_watcher_pid(&mut child)?;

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
    let new_pid = get_watcher_pid(&mut child)?;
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

    // Start watcher
    let watcher_pid = wait_for_fswatch_to_start(&mut child).await?;

    // Give time for processing
    sleep(FSWATCH_DETECTION_DELAY).await;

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
    let reader = Pid::from_raw(shell_value(&mut child, "$_git_prompt_reader_pid")?.parse()?);

    run_quietly(&mut child, "( exit )")?;

    assert!(
        process_running(watcher)?,
        "An exit in a subshell stopped the shell's watcher"
    );
    assert!(
        process_running(reader)?,
        "An exit in a subshell stopped the shell's reader"
    );

    child.send_line("exit")?;
    child.expect(expectrl::Eof)?;
    wait_for_process_termination(watcher_pid).await?;
    wait_for_shell_exit(reader)
        .await
        .context("Reader should exit with its shell")?;

    Ok(())
}

/// A failed mktemp must end the setup. Going on with empty paths would make a
/// root shell create a FIFO at /pipe.
fn assert_watcher_not_started_when_mktemp_fails(failing: &str) -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let log = ctx.temp_dir.path().join("mkfifo.log");
    // macOS's mktemp -t ignores TMPDIR, so only a function makes it fail everywhere.
    let prelude = format!(
        "mktemp() {{ {failing} && return 1; command mktemp \"$@\" }}\n\
         mkfifo() {{ print -r -- \"$*\" >> '{}'; return 1 }}\n",
        log.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    assert_eq!(shell_value(&mut child, "$_git_prompt_watcher_pid")?, "");
    assert!(
        !log.exists(),
        "The setup went on without temporary files: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

#[tokio::test]
async fn test_watcher_not_started_when_filter_file_cannot_be_created() -> Result<()> {
    assert_watcher_not_started_when_mktemp_fails("[[ $1 != -d ]]")
}

#[tokio::test]
async fn test_watcher_not_started_when_pipe_directory_cannot_be_created() -> Result<()> {
    assert_watcher_not_started_when_mktemp_fails("[[ $1 == -d ]]")
}

#[tokio::test]
async fn test_command_substitution_cd_into_repository_returns() -> Result<()> {
    let ctx = TestContext::new()?;
    let _repo = ctx.create_test_repo()?;
    let other_path = ctx.temp_dir.path().join("other_repo");
    Repository::init(&other_path)?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = ctx.get_zsh_child(Some(&outside), false)?;
    run_quietly(
        &mut child,
        &format!("x=$(cd '{}' && print hi)", other_path.display()),
    )?;
    assert_eq!(shell_value(&mut child, "$x")?, "hi");
    Ok(())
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

async fn wait_for_lookup_pid(session: &mut OsSession) -> Result<()> {
    let start = tokio::time::Instant::now();
    while start.elapsed() < PROCESS_POLL_TIMEOUT {
        if !shell_value(session, "$_gpw_archived_pid")?.is_empty() {
            return Ok(());
        }
        sleep(ARCHIVED_POLL_INTERVAL).await;
    }
    Err(anyhow!("The shell never read the lookup's PID"))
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

/// The archived lookup's fd handlers, leaving out the watcher's redraw channel,
/// which lasts as long as the shell. Read through a file because a pipe would
/// run the builtin in a subshell.
fn fd_handlers(ctx: &TestContext, session: &mut OsSession) -> Result<String> {
    let path = ctx.temp_dir.path().join("fd-handlers");
    run_quietly(session, &format!("zle -F -L > '{}'", path.display()))?;
    Ok(fs::read_to_string(path)?
        .split_inclusive('\n')
        .filter(|line| !line.trim_end().ends_with(" _gpw_notify_handler"))
        .collect())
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
    // The gated lookup cannot answer, so only the job's report of its target
    // can take the old marker down.
    let start = tokio::time::Instant::now();
    loop {
        let state = archived_state(&mut child, &mut String::new())?;
        assert_eq!(state.status, "pending");
        if state.var.is_none() {
            break;
        }
        if start.elapsed() > PROCESS_POLL_TIMEOUT {
            return Err(anyhow!(
                "The previous remote's marker outlived its branch: {state:?}"
            ));
        }
        sleep(ARCHIVED_POLL_INTERVAL).await;
    }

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

#[tokio::test]
async fn test_archived_marker_not_redrawn_when_respawn_finds_same_target() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let head = repo.head()?.peel_to_commit()?;
    repo.branch("feature", &head, false)?;

    let mut child = archived_child(&ctx, None, false)?;
    let before = wait_for_archived_status(&mut child, "archived").await?;
    // The watcher redraws too; stop it so that only the lookup can.
    run_quietly(
        &mut child,
        "_stop_git_watcher; functions -c TRAPUSR1 _gpw_test_usr1; typeset -gi redraws=0; \
         TRAPUSR1() { (( ++redraws )); _gpw_test_usr1 }",
    )?;

    run_quietly(&mut child, "git checkout -q feature")?;
    let after = wait_for_archived(
        &mut child,
        "archived",
        before.generation + 1,
        &mut String::new(),
    )
    .await?;
    assert_eq!(after.var.as_deref(), Some("origin"));
    assert_eq!(
        shell_value(&mut child, "$redraws")?,
        "0",
        "A lookup that finds the same target should not redraw the prompt"
    );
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
    let first = wait_for_archived_status(&mut child, "archived").await?;

    change_directory(&mut child, &outside)?;
    let away = archived_state(&mut child, &mut String::new())?;
    assert_eq!(away.var, None, "Leaving should clear the marker at once");
    assert_eq!(away.generation, first.generation);

    change_directory(&mut child, &ctx.test_repo_path)?;
    let again = wait_for_archived(
        &mut child,
        "archived",
        first.generation + 1,
        &mut String::new(),
    )
    .await?;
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

/// A directory of links to everything on PATH except gh, which GitHub's
/// Ubuntu runners install in /usr/bin alongside the tools the plugin needs.
fn path_without_gh(ctx: &TestContext) -> Result<PathBuf> {
    let dir = ctx.temp_dir.path().join("no-gh-bin");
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
            if name != "gh" && !link.exists() && fs::symlink_metadata(&link).is_err() {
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
    let bin = path_without_gh(&ctx)?;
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
    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!((state.status.as_str(), state.var), ("off", None));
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
    assert_eq!(fd_handlers(&ctx, &mut child)?, "");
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
    assert!(
        fd_handlers(&ctx, &mut child)?.contains("_gpw_archived_handler"),
        "A pending lookup should have a zle -F handler"
    );

    release_gh(&ctx)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    assert_eq!(fd_handlers(&ctx, &mut child)?, "");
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

/// The whole sequence runs as one command line, so zle never runs the handler
/// that would read the lookup's PID, and the exit hook has to find it itself.
#[tokio::test]
async fn test_archived_lookup_killed_on_shell_exit() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, Some(&outside), false)?;
    child.send_line(format!(
        "cd '{}'; _gpw_archived_poll; \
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

    // The stubborn lookup survived SIGTERM and now answers "true" for the
    // repository the shell has left.
    release_gh(&ctx)?;
    wait_for_gh_event(&ctx, &mut child, "answering").await?;
    wait_for_shell_exit(gh).await?;

    let state = archived_state(&mut child, &mut String::new())?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    assert_eq!(fd_handlers(&ctx, &mut child)?, "");
    Ok(())
}

/// A watcher restart forks a new reader while the lookup is in flight; the
/// reader's exit at the next restart must not take the lookup with it.
#[tokio::test]
async fn test_watcher_restart_keeps_archived_lookup() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;

    let mut child = archived_child(&ctx, None, false)?;
    let shell = shell_pid(&mut child)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;
    wait_for_lookup_pid(&mut child).await?;

    let mut watcher = wait_for_fswatch_to_start(&mut child).await?;
    for _ in 0..2 {
        let reader: i32 = shell_value(&mut child, "$_git_prompt_reader_pid")?.parse()?;
        signal::kill(shell, Signal::SIGUSR2)?;
        wait_for_shell_exit(Pid::from_raw(reader)).await?;
        wait_for_process_termination(watcher).await?;
        watcher = wait_for_fswatch_to_start(&mut child).await?;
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
             print -r -- \"gen=$_gpw_archived_generation\""
        ))
        .env("GPW_PLUGIN_PATH", &ctx.plugin_path)
        .env("GPW_REPO", &ctx.test_repo_path)
        .env("GPW_TEMP_DIR", ctx.temp_dir.path())
        .current_dir(&outside)
        .output()
        .context("Failed to run zsh")?;
    assert_eq!(String::from_utf8_lossy(&output.stdout), "gen=0\n");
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
    wait_for_lookup_pid(&mut child).await?;

    run_quietly(&mut child, "source \"$GPW_PLUGIN_PATH\"")?;
    wait_for_shell_exit(gh)
        .await
        .context("Sourcing the plugin again should kill the old lookup")?;
    assert_eq!(
        shell_value(&mut child, "${(@M)precmd_functions:#_gpw_archived_poll}")?,
        "_gpw_archived_poll"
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
    wait_for_lookup_pid(&mut child).await?;
    let watcher = wait_for_fswatch_to_start(&mut child).await?;
    let reader: i32 = shell_value(&mut child, "$_git_prompt_reader_pid")?.parse()?;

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
        process_running(Pid::from_raw(reader))?,
        "A subshell cd killed the reader"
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
async fn test_archived_lookup_runs_gh_binary_not_function() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let prelude = format!(
        "{}gh() {{ print -r -- 'lazy-loading gh completions...'; command gh \"$@\" }}\n",
        archived_prelude(&ctx)?
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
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

/// A loader that has `local_traps` set, as zsh-defer and `emulate -L zsh` do,
/// discards the traps defined while it sources the plugin, and a SIGUSR1 sent
/// to the shell then kills it.
#[tokio::test]
async fn test_redraw_trap_survives_loader_with_local_traps() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let prelude = format!(
        "{}source() {{ emulate -L zsh; builtin source \"$@\" }}\n",
        archived_prelude(&ctx)?
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;

    wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(shell_value(&mut child, "$+functions[TRAPUSR1]")?, "1");
    assert_eq!(shell_value(&mut child, "$+functions[TRAPUSR2]")?, "1");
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

    let first = wait_for_archived_status(&mut child, "archived").await?;
    change_directory(&mut child, &other_path)?;
    change_directory(&mut child, &ctx.test_repo_path)?;
    wait_for_archived(
        &mut child,
        "archived",
        first.generation + 1,
        &mut String::new(),
    )
    .await?;

    assert!(
        !log.exists(),
        "The plugin ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

/// gh fails for a repository it cannot find, and its status must not reach the
/// user's ZERR trap, whether the lookup runs where its spawn keeps that trap out
/// or in a plain subshell.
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
    run_quietly(
        &mut child,
        "( _gpw_archived_query </dev/null >/dev/null 2>&1 )",
    )?;
    assert!(
        !log.exists(),
        "The lookup ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}

/// Without MONITOR the lookup leads no process group, so stopping it signals
/// only the lookup itself, which has to pass that on to gh.
#[tokio::test]
async fn test_superseded_archived_lookup_is_killed_without_monitor() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let prelude = format!("{}unsetopt monitor\n", archived_prelude(&ctx)?);
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;

    change_directory(&mut child, &outside)?;
    wait_for_shell_exit(gh)
        .await
        .context("Leaving the repository should kill its lookup")?;
    Ok(())
}

/// A child that exits while zle draws the prompt interrupts the write, which
/// zsh does not restart, and the prompt is lost. So the lookup outlives its
/// answer until zle, idle at last, acknowledges it, and is reaped before the
/// answer takes effect.
#[tokio::test]
async fn test_archived_lookup_exits_only_once_zle_acknowledges_it() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/archived.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;

    let mut child = archived_child(&ctx, Some(&outside), false)?;
    let reaped = ctx.temp_dir.path().join("job-state");
    run_quietly(
        &mut child,
        &format!(
            "functions -c _gpw_archived_finish _gpw_test_finish; \
             _gpw_archived_finish() {{ kill -0 $pid 2>/dev/null && print -r -- alive >> '{0}' \
             || print -r -- reaped >> '{0}'; _gpw_test_finish \"$@\" }}",
            reaped.display()
        ),
    )?;
    child.send_line(format!(
        "cd '{}'; _gpw_archived_poll; \
         until [[ -s $GPW_TEMP_DIR/gh-calls.log ]]; do sleep 0.01; done; sleep 0.3; \
         _gpw_archived_take_pid; kill -0 $_gpw_archived_pid && print -r -- \"@@J\"\"OB:$_gpw_archived_pid:\"",
        ctx.test_repo_path.display()
    ))?;
    let found = child.expect(Regex(r"@@JOB:(\d+):"))?;
    let job: i32 = String::from_utf8_lossy(found.get(1).context("No lookup PID")?).parse()?;
    child.expect(Regex(SHELL_PROMPT))?;

    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    assert!(!process_running(Pid::from_raw(job))?);
    assert_eq!(
        fs::read_to_string(reaped)?.trim(),
        "reaped",
        "The lookup should be reaped before its answer takes effect"
    );
    Ok(())
}

/// A SIGUSR1 meant for the shell reaches the lookup too when it is broadcast to
/// every zsh, and must neither end the lookup before gh answers nor count as the
/// acknowledgement.
#[tokio::test]
async fn test_stray_signal_does_not_end_the_lookup_before_gh_answers() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let mut child = archived_child(&ctx, None, false)?;
    wait_for_gh_event(&ctx, &mut child, "start").await?;
    wait_for_lookup_pid(&mut child).await?;
    let job = Pid::from_raw(shell_value(&mut child, "$_gpw_archived_pid")?.parse()?);

    signal::kill(job, Signal::SIGUSR1)?;
    sleep(SIGNAL_PROCESSING_TIME).await;
    assert!(
        process_running(job)?,
        "A stray SIGUSR1 ended the lookup while gh ran"
    );

    release_gh(&ctx)?;
    let state = wait_for_archived_status(&mut child, "archived").await?;
    assert_eq!(state.var.as_deref(), Some("origin"));
    Ok(())
}

/// Signals meant for the shell reach the lookup too when they are broadcast to
/// every zsh. They must not end the lookup's wait for gh, or stopping the lookup
/// without MONITOR could not pass the stop on to gh.
#[tokio::test]
async fn test_stray_signals_do_not_keep_a_stopped_lookup_from_killing_gh() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let outside = ctx.temp_dir.path().join("non_git");
    fs::create_dir_all(&outside)?;
    let prelude = format!("{}unsetopt monitor\n", archived_prelude(&ctx)?);
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    let gh = wait_for_gh_event(&ctx, &mut child, "start").await?;
    wait_for_lookup_pid(&mut child).await?;
    let job = Pid::from_raw(shell_value(&mut child, "$_gpw_archived_pid")?.parse()?);

    for stray in [Signal::SIGUSR1, Signal::SIGUSR2] {
        signal::kill(job, stray)?;
    }
    sleep(SIGNAL_PROCESSING_TIME).await;

    change_directory(&mut child, &outside)?;
    wait_for_shell_exit(gh)
        .await
        .context("Stopping the lookup after stray signals should kill its gh")?;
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

/// The lookup may exit between the plugin finding it and signalling it, and
/// that is not an error to report through the user's ZERR trap.
#[tokio::test]
async fn test_stopping_an_exited_lookup_never_runs_the_users_zerr_trap() -> Result<()> {
    let ctx = TestContext::new()?;
    let repo = ctx.create_test_repo()?;
    set_remote(&repo, "origin", "https://github.com/acme/gated.git")?;
    let log = ctx.temp_dir.path().join("zerr.log");
    let prelude = format!(
        "{}TRAPZERR() {{ print -r -- \"status $? in ${{funcstack[2,-1]}}\" >> \"{}\" }}\n",
        archived_prelude(&ctx)?,
        log.display()
    );
    let mut child = ctx.get_zsh_child_with(None, false, &[], &prelude)?;
    wait_for_gh_event(&ctx, &mut child, "start").await?;
    wait_for_lookup_pid(&mut child).await?;

    run_quietly(
        &mut child,
        "functions -c _gpw_ppid_of _gpw_test_ppid_of; \
         _gpw_ppid_of() { _gpw_test_ppid_of \"$@\"; kill -KILL -- -$1; sleep 0.5 }",
    )?;
    run_quietly(&mut child, "_gpw_archived_cancel")?;

    assert!(
        !log.exists(),
        "The plugin ran the user's ZERR trap: {}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    Ok(())
}
