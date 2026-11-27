// SPDX-License-Identifier: Apache-2.0

//! Waiting for the boot measurements to become final (design section 2).
//!
//! systemd-pcrphase measures the `ready` boot phase into PCR 11 when
//! `systemd-pcrphase.service` (a oneshot with `RemainAfterExit=yes`)
//! becomes active. attestd waits for that before it reads PCR 8 or serves
//! evidence, so every quote sees the final PCR 11. If systemd skipped the
//! unit because its conditions failed (not a measured UKI boot), nothing
//! will ever be measured and the wait ends; the verifier then fails the
//! boot claims on the golden PCRs. A failed or missing unit is fatal.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::config::BootWait;

/// The unit that measures the `ready` phase.
pub const PCRPHASE_UNIT: &str = "systemd-pcrphase.service";

const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// One poll result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Poll {
    /// Boot measurements are final.
    Ready(String),
    /// Not yet; the string says why.
    Wait(String),
    /// Will never become ready.
    Fail(String),
}

/// Blocks until the boot is ready per `mode`, or fails after `timeout`.
/// `systemctl` is the configured binary (`--systemctl-bin`), never looked
/// up through `PATH`.
pub fn wait_ready(mode: BootWait, timeout: Duration, systemctl: &Path) -> anyhow::Result<()> {
    let probe: fn(&Path) -> anyhow::Result<Poll> = match mode {
        BootWait::Skip => {
            tracing::info!("boot readiness wait disabled (relying on unit ordering)");
            return Ok(());
        }
        BootWait::Pcrphase => probe_pcrphase,
        BootWait::SystemRunning => probe_system_running,
    };
    let deadline = Instant::now() + timeout;
    let mut last = String::new();
    loop {
        match probe(systemctl)? {
            Poll::Ready(why) => {
                tracing::info!(%why, "boot measurements are final");
                return Ok(());
            }
            Poll::Fail(why) => anyhow::bail!("boot will not become ready: {why}"),
            Poll::Wait(why) => {
                if why != last {
                    tracing::info!(%why, "waiting for boot readiness");
                    last = why;
                }
            }
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "timed out after {}s waiting for boot readiness ({last})",
            timeout.as_secs()
        );
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn run_systemctl(systemctl: &Path, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(systemctl)
        .args(args)
        .output()
        .map_err(|e| anyhow::anyhow!("running {}: {e}", systemctl.display()))?;
    // `is-system-running` exits non-zero for every state but `running`, so
    // only stdout is interpreted.
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn probe_pcrphase(systemctl: &Path) -> anyhow::Result<Poll> {
    let text = run_systemctl(
        systemctl,
        &[
            "show",
            "--property=LoadState,ActiveState,SubState,Result,ConditionResult,ConditionTimestampMonotonic",
            PCRPHASE_UNIT,
        ],
    )?;
    Ok(parse_pcrphase_show(&text))
}

fn probe_system_running(systemctl: &Path) -> anyhow::Result<Poll> {
    Ok(parse_system_running(&run_systemctl(
        systemctl,
        &["is-system-running"],
    )?))
}

/// Interprets `systemctl show` output for [`PCRPHASE_UNIT`].
pub fn parse_pcrphase_show(text: &str) -> Poll {
    let props: HashMap<&str, &str> = text
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let get = |k: &str| props.get(k).copied().unwrap_or("");
    let load = get("LoadState");
    let active = get("ActiveState");
    if load != "loaded" {
        return Poll::Fail(format!(
            "{PCRPHASE_UNIT} is not loaded (LoadState={load:?}); use --boot-wait none or system-running on images without it"
        ));
    }
    let condition_checked = get("ConditionTimestampMonotonic")
        .parse::<u64>()
        .map(|t| t > 0)
        .unwrap_or(false);
    match active {
        "active" => Poll::Ready(format!("{PCRPHASE_UNIT} is active")),
        "failed" => Poll::Fail(format!("{PCRPHASE_UNIT} failed (Result={})", get("Result"))),
        "inactive" if condition_checked && get("ConditionResult") == "no" => Poll::Ready(format!(
            "{PCRPHASE_UNIT} was skipped by its conditions: not a measured UKI boot, nothing will be measured"
        )),
        other => Poll::Wait(format!("{PCRPHASE_UNIT} is {other}/{}", get("SubState"))),
    }
}

/// Interprets `systemctl is-system-running` output.
pub fn parse_system_running(text: &str) -> Poll {
    match text.trim() {
        s @ ("running" | "degraded") => Poll::Ready(format!("system is {s}")),
        s @ ("initializing" | "starting") => Poll::Wait(format!("system is {s}")),
        s => Poll::Fail(format!("system is {s:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcrphase_states() {
        let active = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nConditionResult=yes\nConditionTimestampMonotonic=123\n";
        assert!(matches!(parse_pcrphase_show(active), Poll::Ready(_)));
        let activating = "LoadState=loaded\nActiveState=activating\nSubState=start\nConditionResult=yes\nConditionTimestampMonotonic=123\n";
        assert!(matches!(parse_pcrphase_show(activating), Poll::Wait(_)));
        // Not started yet: condition not evaluated.
        let pending = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nConditionResult=no\nConditionTimestampMonotonic=0\n";
        assert!(matches!(parse_pcrphase_show(pending), Poll::Wait(_)));
        // Skipped by its conditions (this is what a non-UKI host shows).
        let skipped = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nConditionResult=no\nConditionTimestampMonotonic=10725308\n";
        assert!(matches!(parse_pcrphase_show(skipped), Poll::Ready(_)));
        let failed = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nConditionResult=yes\nConditionTimestampMonotonic=5\n";
        assert!(matches!(parse_pcrphase_show(failed), Poll::Fail(_)));
        let missing = "LoadState=not-found\nActiveState=inactive\nConditionResult=no\nConditionTimestampMonotonic=0\n";
        assert!(matches!(parse_pcrphase_show(missing), Poll::Fail(_)));
        assert!(matches!(parse_pcrphase_show(""), Poll::Fail(_)));
    }

    #[test]
    fn system_running_states() {
        assert!(matches!(parse_system_running("running\n"), Poll::Ready(_)));
        assert!(matches!(parse_system_running("degraded\n"), Poll::Ready(_)));
        assert!(matches!(parse_system_running("starting\n"), Poll::Wait(_)));
        assert!(matches!(
            parse_system_running("initializing"),
            Poll::Wait(_)
        ));
        assert!(matches!(parse_system_running("stopping"), Poll::Fail(_)));
        assert!(matches!(parse_system_running("offline"), Poll::Fail(_)));
        assert!(matches!(parse_system_running(""), Poll::Fail(_)));
    }

    #[test]
    fn uses_the_configured_systemctl() {
        let tmp = crate::testutil::TestDir::new("boot-systemctl");
        let ready = crate::live::tests::script(
            tmp.path(),
            "ready-systemctl",
            "printf 'LoadState=loaded\\nActiveState=active\\nSubState=exited\\nConditionResult=yes\\nConditionTimestampMonotonic=1\\n'",
        );
        wait_ready(BootWait::Pcrphase, Duration::from_secs(5), &ready).unwrap();
        let failed = crate::live::tests::script(
            tmp.path(),
            "failed-systemctl",
            "printf 'LoadState=loaded\\nActiveState=failed\\nResult=exit-code\\n'",
        );
        let e = wait_ready(BootWait::Pcrphase, Duration::from_secs(5), &failed).unwrap_err();
        assert!(e.to_string().contains("failed"), "{e}");
        let running = crate::live::tests::script(tmp.path(), "running", "echo running");
        wait_ready(BootWait::SystemRunning, Duration::from_secs(5), &running).unwrap();
        let missing = tmp.path().join("no-such-systemctl");
        assert!(wait_ready(BootWait::Pcrphase, Duration::from_secs(5), &missing).is_err());
    }

    #[test]
    fn skip_returns_immediately() {
        wait_ready(
            BootWait::Skip,
            Duration::from_secs(1),
            Path::new("/nonexistent/systemctl"),
        )
        .unwrap();
    }
}
