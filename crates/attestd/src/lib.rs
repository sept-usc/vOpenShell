// SPDX-License-Identifier: Apache-2.0

//! vopenshell attestation daemon.
//!
//! Responsibilities (design section 2):
//! - at start: wait until the boot measurements are final
//!   (`systemd-pcrphase` `ready`, configurable), require PCR 8 == zero,
//!   generate the boot ID (16 random bytes), resolve the release ID, the
//!   owner key and access mode and the pinned supervisor image, then append
//!   GENESIS and OWNER_KEY;
//! - serve the JSON-lines API of `vopenshell_protocol::attestd_api` on
//!   [`vopenshell_protocol::attestd_api::ATTESTD_SOCKET`];
//! - authorize each append by writer (token bound to the service's peer
//!   uid; the endpoint is an unprivileged user on gce), phase (one
//!   deployment per boot) and the ledger rules
//!   (`vopenshell_protocol::tracker::LedgerTracker`), parse the typed body,
//!   extend PCR 8 and read it back to confirm the new head;
//! - read the `live` record itself ([`live`]; the endpoint has no Docker
//!   access), classified and masked default-deny from the ledger, and
//!   assemble evidence under the ledger lock: rd, the TEE report or quote
//!   (SEV-SNP report on gcp-snp, TDX quote on gcp-tdx), then the vTPM
//!   quote.
//!
//! Fail closed: any platform error during append or evidence is returned as
//! an error; an extend whose read-back mismatches is fatal (the daemon
//! records nothing further and exits non-zero so `OnFailure=` fires).
//! There is no fallback to an unendorsed AK and no fake platform outside
//! `--platform mock --allow-mock`.

pub mod auth;
pub mod boot;
pub mod config;
pub mod error;
pub mod evidence;
pub mod ledger;
pub mod live;
pub mod platform;
pub mod server;

#[cfg(test)]
pub(crate) mod testutil;

use std::sync::Arc;

use vopenshell_protocol::ledger::LEDGER_INITIAL;
use vopenshell_protocol::{
    Base64Bytes, BootId, EventBody, EventKind, FaultBody, GenesisBody, OwnerKeyBody, Writer,
};

use crate::auth::TokenTable;
use crate::config::Config;
use crate::ledger::Ledger;
use crate::platform::AttestationPlatform;
use crate::server::AppState;

/// attestd version recorded in GENESIS.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Installs a `tracing` subscriber on stderr (env filter `VOPENSHELL_LOG`,
/// default `info`). Logs never contain tokens; event bodies are not logged.
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("VOPENSHELL_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

/// A fresh boot ID: 16 bytes from the OS CSPRNG. attestd starts once per
/// boot (PCR 8 must be zero), so this identifies the boot's ledger.
pub fn new_boot_id() -> anyhow::Result<BootId> {
    Ok(BootId(auth::random_bytes::<16>()?))
}

/// Sends `READY=1` to `NOTIFY_SOCKET`, for a `Type=notify` unit. The
/// appliance unit is `Type=exec` (its `ExecStartPost=` waits for the
/// socket instead), so systemd sets no `NOTIFY_SOCKET` and this is a no-op
/// there.
pub fn notify_ready() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let target = target.to_string_lossy().into_owned();
    let result = (|| -> std::io::Result<()> {
        let sock = UnixDatagram::unbound()?;
        let addr = match target.strip_prefix('@') {
            Some(name) => SocketAddr::from_abstract_name(name.as_bytes())?,
            None => SocketAddr::from_pathname(&target)?,
        };
        sock.send_to_addr(b"READY=1", &addr)?;
        Ok(())
    })();
    if let Err(e) = result {
        tracing::warn!(error = %e, "sd_notify READY=1 failed");
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| anyhow::anyhow!("worker task failed: {e}"))?
}

/// Builds the boot ledger: GENESIS then OWNER_KEY. If OWNER_KEY cannot be
/// appended after GENESIS, a FAULT is attempted before giving up.
pub fn start_ledger(
    platform: &dyn AttestationPlatform,
    boot_id: BootId,
    release_id: String,
    owner: &platform::OwnerConfig,
) -> anyhow::Result<Ledger> {
    let mut ledger = Ledger::new();
    let genesis = EventBody::Genesis(GenesisBody {
        boot_id,
        platform: platform.kind(),
        release_id,
        pcr8_start: LEDGER_INITIAL,
        attestd_version: VERSION.to_string(),
    })
    .to_value()?;
    ledger
        .append(platform, Writer::Attestd, EventKind::Genesis, genesis)
        .map_err(|e| anyhow::anyhow!("appending GENESIS: {e}"))?;
    let owner_body = EventBody::OwnerKey(OwnerKeyBody {
        owner_pubkey_b64: Base64Bytes::new(owner.owner_pubkey.to_vec()),
        access: owner.access,
    })
    .to_value()?;
    if let Err(e) = ledger.append(platform, Writer::Attestd, EventKind::OwnerKey, owner_body) {
        if !e.is_fatal() {
            let fault = EventBody::Fault(FaultBody {
                writer: Writer::Attestd,
                reason: "attestd could not record OWNER_KEY".into(),
            })
            .to_value()?;
            let _ = ledger.append(platform, Writer::Attestd, EventKind::Fault, fault);
        }
        anyhow::bail!("appending OWNER_KEY: {e}");
    }
    Ok(ledger)
}

/// Resolves when SIGTERM or SIGINT arrives.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot listen for SIGTERM");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Runs the daemon until a fatal error or shutdown signal.
pub async fn run(config: Config) -> anyhow::Result<()> {
    if let Ok(kernel_boot_id) = platform::read_kernel_boot_id() {
        tracing::info!(kernel_boot_id = %kernel_boot_id, "starting vopenshell-attestd {VERSION}");
    }

    // Owner settings, release ID and boot readiness come first: until
    // GENESIS is written nothing has touched PCR 8, so a failed start can
    // simply be retried.
    let c = config.clone();
    let platform: Arc<dyn AttestationPlatform> = blocking(move || platform::open(&c)).await?;
    tracing::info!(platform = %platform.kind(), "platform opened");

    let (mode, timeout, systemctl) = (
        config.boot_wait,
        config.boot_wait_timeout,
        config.systemctl.clone(),
    );
    blocking(move || boot::wait_ready(mode, timeout, &systemctl)).await?;

    let p = Arc::clone(&platform);
    let pcr8 = blocking(move || p.read_ledger_pcr()).await?;
    if pcr8 != LEDGER_INITIAL {
        tracing::error!(pcr8 = %pcr8, "FAULT: PCR 8 is not zero at start; refusing to run");
        anyhow::bail!("FAULT: PCR 8 is {pcr8} at start, expected all zero");
    }

    let release_id = platform::release_id(&config)?;
    let owner = platform::owner_config(&config).await?;
    let mut live = config.live.clone();
    live.supervisor_image_id = config.supervisor.resolve()?;
    match &live.supervisor_image_id {
        Some(id) => tracing::info!(supervisor_image_id = %id, "supervisor image pinned"),
        None => tracing::warn!(
            "no supervisor image pinned: every supervisor container is classified unknown, \
             so no READBACK can be recorded"
        ),
    }
    let boot_id = new_boot_id()?;
    let uids = config.writer_uids()?;
    let allowed_uids = uids.allowed();
    let socket_group = uids.endpoint_owner.map(|(_, gid)| gid);
    let tokens = TokenTable::create(&config.token_dir, uids)?;
    tracing::info!(boot_id = %boot_id, release_id = %release_id, access = %owner.access,
        "recording GENESIS and OWNER_KEY");

    let p = Arc::clone(&platform);
    let ledger = blocking(move || start_ledger(&*p, boot_id, release_id, &owner)).await?;

    let listener = server::bind(&config.socket, socket_group)?;
    let state = Arc::new(AppState::new(
        ledger,
        platform,
        tokens,
        boot_id,
        allowed_uids,
        live,
    ));
    tracing::info!(socket = %config.socket.display(), "serving");
    notify_ready();
    server::serve(state, listener, &config.socket, shutdown_signal()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::mock::MockPlatform;
    use crate::testutil::{self, TestDir};
    use vopenshell_protocol::{AccessMode, Phase, replay};

    fn owner() -> platform::OwnerConfig {
        platform::OwnerConfig {
            owner_pubkey: testutil::owner_key().verifying_key().to_bytes(),
            access: AccessMode::Public,
        }
    }

    #[test]
    fn start_ledger_records_genesis_and_owner() {
        let p = MockPlatform::new(None).unwrap();
        let boot_id = new_boot_id().unwrap();
        let l = start_ledger(&p, boot_id, "rel".into(), &owner()).unwrap();
        assert_eq!(l.phase(), Phase::OwnerKey);
        assert_eq!(l.boot_id(), Some(boot_id));
        assert_eq!(l.access(), Some(AccessMode::Public));
        let out = replay(l.events()).unwrap();
        assert_eq!(out.head, p.read_ledger_pcr().unwrap());
        let EventBody::Genesis(g) = EventBody::from_ledger_event(&l.events()[0]).unwrap() else {
            panic!("GENESIS expected");
        };
        assert_eq!(g.release_id, "rel");
        assert_eq!(g.attestd_version, VERSION);
        assert_ne!(new_boot_id().unwrap(), boot_id);
    }

    /// Fails every extend after the first one, cleanly (PCR 8 unchanged).
    #[derive(Debug)]
    struct FailAfterFirst {
        inner: MockPlatform,
        extends: std::sync::atomic::AtomicUsize,
    }

    impl AttestationPlatform for FailAfterFirst {
        fn kind(&self) -> vopenshell_protocol::Platform {
            self.inner.kind()
        }
        fn read_ledger_pcr(&self) -> anyhow::Result<vopenshell_protocol::Digest32> {
            self.inner.read_ledger_pcr()
        }
        fn extend_ledger_pcr(
            &self,
            d: &vopenshell_protocol::Digest32,
        ) -> anyhow::Result<vopenshell_protocol::Digest32> {
            let n = self
                .extends
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Extend 0 is GENESIS, 1 is OWNER_KEY (fails), 2 is FAULT.
            anyhow::ensure!(n != 1, "injected OWNER_KEY failure");
            self.inner.extend_ledger_pcr(d)
        }
        fn ak_public_sha256(&self) -> vopenshell_protocol::Digest32 {
            self.inner.ak_public_sha256()
        }
        fn collect_evidence(
            &self,
            rd: &vopenshell_protocol::Digest64,
        ) -> anyhow::Result<platform::PlatformEvidence> {
            self.inner.collect_evidence(rd)
        }
    }

    #[test]
    fn start_ledger_faults_when_owner_key_fails() {
        let p = FailAfterFirst {
            inner: MockPlatform::new(None).unwrap(),
            extends: std::sync::atomic::AtomicUsize::new(0),
        };
        let err = start_ledger(&p, new_boot_id().unwrap(), "r".into(), &owner()).unwrap_err();
        assert!(err.to_string().contains("OWNER_KEY"), "{err:#}");
        // GENESIS and FAULT reached PCR 8.
        assert_eq!(p.extends.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_ne!(p.read_ledger_pcr().unwrap(), LEDGER_INITIAL);
    }

    #[tokio::test]
    async fn run_refuses_an_unresolvable_supervisor_pin() {
        let dir = TestDir::new("run-pin");
        let socket = dir.path().join("run").join("attestd.sock");
        let owner_b64 =
            Base64Bytes::new(testutil::owner_key().verifying_key().to_bytes().to_vec()).to_b64();
        let list = dir.path().join("images.tsv");
        std::fs::write(
            &list,
            format!(
                "sandbox.tar {} openshell/sandbox:vos1 sha256:{}\n",
                "ab".repeat(32),
                "cd".repeat(32)
            ),
        )
        .unwrap();
        let args = <config::Args as clap::Parser>::try_parse_from(vec![
            "vopenshell-attestd".to_string(),
            "--platform".into(),
            "mock".into(),
            "--allow-mock".into(),
            "--mock-owner-key".into(),
            owner_b64,
            "--mock-access".into(),
            "restricted".into(),
            "--images-list".into(),
            list.display().to_string(),
            "--socket".into(),
            socket.display().to_string(),
            "--token-dir".into(),
            dir.path().join("run").display().to_string(),
            "--release-file".into(),
            dir.path().join("none.json").display().to_string(),
        ])
        .unwrap();
        let config = Config::from_args(args).unwrap();
        // The list does not name the supervisor image: attestd stops
        // before GENESIS.
        let e = run(config).await.unwrap_err();
        assert!(e.to_string().contains("image list"), "{e:#}");
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn run_mock_end_to_end() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let dir = TestDir::new("run");
        let socket = dir.path().join("run").join("attestd.sock");
        let uid = nix::unistd::getuid().as_raw();
        let owner_b64 =
            Base64Bytes::new(testutil::owner_key().verifying_key().to_bytes().to_vec()).to_b64();
        let args = <config::Args as clap::Parser>::try_parse_from(vec![
            "vopenshell-attestd".to_string(),
            "--platform".into(),
            "mock".into(),
            "--allow-mock".into(),
            "--mock-owner-key".into(),
            owner_b64,
            "--mock-access".into(),
            "restricted".into(),
            "--supervisor-image-id".into(),
            testutil::supervisor_image(),
            "--mock-allow-uid".into(),
            uid.to_string(),
            "--socket".into(),
            socket.display().to_string(),
            "--token-dir".into(),
            dir.path().join("run").display().to_string(),
            "--mock-state-dir".into(),
            dir.path().join("state").display().to_string(),
            "--release-file".into(),
            dir.path().join("none.json").display().to_string(),
        ])
        .unwrap();
        let config = Config::from_args(args).unwrap();
        let task = tokio::spawn(run(config));
        // Wait for the socket.
        let mut stream = None;
        for _ in 0..200 {
            if let Ok(s) = tokio::net::UnixStream::connect(&socket).await {
                stream = Some(s);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut c = BufReader::new(stream.expect("attestd socket"));
        c.get_mut()
            .write_all(b"{\"op\":\"status\"}\n")
            .await
            .unwrap();
        let mut line = Vec::new();
        c.read_until(b'\n', &mut line).await.unwrap();
        let st: vopenshell_protocol::StatusResponse =
            vopenshell_protocol::attestd_api::decode_response(&line).unwrap();
        assert_eq!(st.phase, Phase::OwnerKey);
        assert_eq!(st.access, Some(AccessMode::Restricted));
        assert!(!st.deploy_open);
        assert_eq!(st.serving_sandbox, None);
        // The endpoint token works.
        let token = std::fs::read_to_string(dir.path().join("run").join(auth::ENDPOINT_TOKEN_FILE))
            .unwrap();
        let req = serde_json::json!({
            "op": "append",
            "kind": "ENDPOINT_KEY",
            "body": {"spki_sha256": testutil::spki_hash()},
            "token": token.trim(),
        });
        c.get_mut()
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        c.read_until(b'\n', &mut line).await.unwrap();
        let r: vopenshell_protocol::AppendResponse =
            vopenshell_protocol::attestd_api::decode_response(&line).unwrap();
        assert_eq!(r.seq, 2);
        assert!(
            dir.path()
                .join("state")
                .join(platform::mock::SIGNER_PUB_FILE)
                .exists()
        );
        task.abort();
    }
}
