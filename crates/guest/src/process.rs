// SPDX-License-Identifier: Apache-2.0

//! Child processes with a timeout and bounded output capture.
//!
//! Every external tool (docker, openshell, openshell-gateway, systemctl)
//! runs through [`Cmd`]: stdin is closed, stdout and stderr are captured up
//! to a limit (excess is drained and reported as an error), and the child is
//! killed when the timeout expires or the future is dropped.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _};

/// Default maximum captured stdout.
pub const DEFAULT_MAX_STDOUT: usize = 16 * 1024 * 1024;
/// Maximum captured stderr.
pub const MAX_STDERR: usize = 256 * 1024;

/// A command to run.
pub struct Cmd {
    program: PathBuf,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    clear_env: bool,
    cwd: Option<PathBuf>,
    timeout: Duration,
    max_stdout: usize,
    stdin: Option<std::fs::File>,
}

/// Environment values may be credentials (`provider create`), so only the
/// variable names are shown.
impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env_names: Vec<_> = self.env.iter().map(|(k, _)| k).collect();
        f.debug_struct("Cmd")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env_names", &env_names)
            .field("clear_env", &self.clear_env)
            .field("cwd", &self.cwd)
            .field("timeout", &self.timeout)
            .field("stdin_file", &self.stdin.is_some())
            .finish()
    }
}

/// Result of a finished command.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    /// Exit status was success.
    pub success: bool,
    /// Exit code, if the process exited normally.
    pub code: Option<i32>,
    /// Captured stdout.
    pub stdout: Vec<u8>,
    /// Captured stderr.
    pub stderr: Vec<u8>,
}

impl CmdOutput {
    /// Stdout as UTF-8.
    pub fn stdout_str(&self) -> anyhow::Result<&str> {
        std::str::from_utf8(&self.stdout).map_err(|_| anyhow!("command output is not UTF-8"))
    }

    /// The last part of stderr (lossy UTF-8, at most 600 bytes), for error
    /// messages. Callers that may see secrets in stderr must redact it.
    pub fn stderr_excerpt(&self) -> String {
        let s = String::from_utf8_lossy(&self.stderr);
        let s = s.trim();
        if s.len() <= 600 {
            return s.to_string();
        }
        let mut start = s.len() - 600;
        while !s.is_char_boundary(start) {
            start += 1;
        }
        format!("...{}", &s[start..])
    }
}

impl Cmd {
    /// A new command with a 120 s timeout.
    pub fn new(program: impl AsRef<Path>) -> Self {
        Self {
            program: program.as_ref().to_path_buf(),
            args: Vec::new(),
            env: Vec::new(),
            clear_env: false,
            cwd: None,
            timeout: Duration::from_secs(120),
            max_stdout: DEFAULT_MAX_STDOUT,
            stdin: None,
        }
    }

    /// Feeds `file` (from its current offset) to the child's stdin instead
    /// of closing stdin.
    pub fn stdin_file(mut self, file: std::fs::File) -> Self {
        self.stdin = Some(file);
        self
    }

    /// Adds an argument.
    pub fn arg(mut self, a: impl AsRef<OsStr>) -> Self {
        self.args.push(a.as_ref().to_os_string());
        self
    }

    /// Adds arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_os_string()));
        self
    }

    /// Sets an environment variable.
    pub fn env(mut self, k: impl AsRef<OsStr>, v: impl AsRef<OsStr>) -> Self {
        self.env
            .push((k.as_ref().to_os_string(), v.as_ref().to_os_string()));
        self
    }

    /// Starts from an empty environment.
    pub fn clear_env(mut self) -> Self {
        self.clear_env = true;
        self
    }

    /// Sets the working directory.
    pub fn cwd(mut self, dir: impl AsRef<Path>) -> Self {
        self.cwd = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Sets the timeout.
    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// Sets the stdout capture limit.
    pub fn max_stdout(mut self, n: usize) -> Self {
        self.max_stdout = n;
        self
    }

    /// The program's file name, for messages.
    pub fn name(&self) -> String {
        self.program
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.program.display().to_string())
    }

    /// Runs the command and returns its output (any exit status).
    pub async fn output(mut self) -> anyhow::Result<CmdOutput> {
        let name = self.name();
        let stdin = match self.stdin.take() {
            Some(f) => Stdio::from(f),
            None => Stdio::null(),
        };
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.args(&self.args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if self.clear_env {
            cmd.env_clear();
        }
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        if let Some(dir) = &self.cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to start {name}"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;
        let max_stdout = self.max_stdout;
        let run = async move {
            let (out, err, status) = tokio::join!(
                read_bounded(stdout, max_stdout),
                read_bounded(stderr, MAX_STDERR),
                child.wait()
            );
            let status = status.with_context(|| format!("waiting for {name}"))?;
            let (stdout, out_truncated) = out?;
            let (stderr, _) = err?;
            if out_truncated {
                bail!("{name} produced more than {max_stdout} bytes of output");
            }
            Ok(CmdOutput {
                success: status.success(),
                code: status.code(),
                stdout,
                stderr,
            })
        };
        match tokio::time::timeout(self.timeout, run).await {
            Ok(r) => r,
            Err(_) => bail!(
                "{} timed out after {} s",
                self.name(),
                self.timeout.as_secs()
            ),
        }
    }

    /// Runs the command and fails unless it exits successfully. The error
    /// includes an excerpt of stderr only when `show_stderr` is true.
    pub async fn run_checked(self, show_stderr: bool) -> anyhow::Result<CmdOutput> {
        let name = self.name();
        let out = self.output().await?;
        if !out.success {
            if show_stderr {
                bail!(
                    "{name} failed (exit {:?}): {}",
                    out.code,
                    out.stderr_excerpt()
                );
            }
            bail!("{name} failed (exit {:?})", out.code);
        }
        Ok(out)
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(
    mut r: R,
    max: usize,
) -> anyhow::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() + n > max {
            truncated = true;
            let room = max - buf.len();
            buf.extend_from_slice(&chunk[..room]);
        } else if !truncated {
            buf.extend_from_slice(&chunk[..n]);
        }
    }
    Ok((buf, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captures_and_checks() {
        let out = Cmd::new("/bin/sh")
            .args(["-c", "echo out; echo err >&2; exit 3"])
            .output()
            .await
            .unwrap();
        assert!(!out.success);
        assert_eq!(out.code, Some(3));
        assert_eq!(out.stdout_str().unwrap(), "out\n");
        assert_eq!(out.stderr_excerpt(), "err");
        let e = Cmd::new("/bin/sh")
            .args(["-c", "echo hidden >&2; exit 1"])
            .run_checked(false)
            .await
            .unwrap_err()
            .to_string();
        assert!(!e.contains("hidden"));
        let e = Cmd::new("/bin/sh")
            .args(["-c", "echo shown >&2; exit 1"])
            .run_checked(true)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("shown"));
    }

    #[test]
    fn debug_hides_environment_values() {
        let c = Cmd::new("/bin/true")
            .arg("provider")
            .env("GITHUB_TOKEN", "ghp_secret_value");
        let d = format!("{c:?}");
        assert!(d.contains("GITHUB_TOKEN"));
        assert!(!d.contains("ghp_secret_value"));
    }

    #[tokio::test]
    async fn stdin_from_file() {
        let tmp = crate::testing::TempDir::new("stdin");
        let p = tmp.path().join("in");
        std::fs::write(&p, b"piped bytes").unwrap();
        let out = Cmd::new("/bin/cat")
            .stdin_file(std::fs::File::open(&p).unwrap())
            .output()
            .await
            .unwrap();
        assert_eq!(out.stdout_str().unwrap(), "piped bytes");
    }

    #[tokio::test]
    async fn env_is_cleared_and_set() {
        let out = Cmd::new("/bin/sh")
            .args(["-c", "echo \"$FOO-$HOME\""])
            .clear_env()
            .env("FOO", "bar")
            .output()
            .await
            .unwrap();
        assert_eq!(out.stdout_str().unwrap(), "bar-\n");
    }

    #[tokio::test]
    async fn timeout_and_output_limit() {
        let e = Cmd::new("/bin/sh")
            .args(["-c", "sleep 5"])
            .timeout(Duration::from_millis(200))
            .output()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("timed out"));
        let e = Cmd::new("/bin/sh")
            .args(["-c", "head -c 100000 /dev/zero"])
            .max_stdout(1000)
            .output()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("more than 1000 bytes"));
    }
}
