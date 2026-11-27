// SPDX-License-Identifier: Apache-2.0

//! vopenshell in-CVM services.
//!
//! - [`endpoint`]: the only network-facing process. TLS on :443 with a
//!   per-boot key whose SPKI hash is recorded as ENDPOINT_KEY; serves
//!   evidence (through attestd), accepts the boot's one deployment while
//!   the ledger is open for it (the uploaded image, streamed to the
//!   controller), and, once the deployment is closed, proxies `/agent/<sandbox>[--<service>]/...` to the gateway
//!   service routes of the one sandbox (restricted access mode requires
//!   call signatures by a caller key the deployment lists, the owner key
//!   only if listed; public mode takes none).
//! - [`controller`]: from boot until the deployment is closed. Generates
//!   the per-boot gateway PKI with EKUs, configures and starts the gateway,
//!   writes GATEWAY_READY, then runs the deployment (ADMIT, IMAGE, the
//!   providers and the sandbox, READBACK, and the close step, which
//!   destroys the provisioning identity, then CLOSED); then it exits.
//!
//! Secrets (provider credentials, private keys) are never logged, never
//! written to the ledger, and kept only in memory or tmpfs until handed to
//! OpenShell, or destroyed. A failure
//! before ADMIT records nothing; any later failure appends FAULT and stops.
//!
//! Shared helpers: [`attestd_client`] (attestd UDS client), [`facts`]
//! (ledger facts and the ledger tracker, recovered from attestd),
//! [`deploy_check`] (the pre-ADMIT authorization used by both processes),
//! [`ipc`] (endpoint <-> controller protocol), [`docker`] and [`process`]
//! (child processes), [`der`] (minimal X.509 reader), [`redact`],
//! [`secrets`] (zeroizing guard).
//!
//! The endpoint runs as an unprivileged user with no Docker or systemd
//! access; attestd reads the `live` record itself (`vopenshell_protocol::live`)
//! and the controller obtains it from attestd for READBACK.

pub mod attestd_client;
pub mod controller;
pub mod deploy_check;
pub mod der;
pub mod docker;
pub mod endpoint;
pub mod facts;
pub mod ipc;
pub mod process;
pub mod redact;
pub mod secrets;

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
pub(crate) mod testing;

/// Installs a `tracing` subscriber (env filter `VOPENSHELL_LOG`, default
/// `info`), writing to stderr (journald in the appliance).
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("VOPENSHELL_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

/// Current Unix time in seconds (0 if the clock is before 1970).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fills `buf` from the operating system CSPRNG.
pub fn os_random(buf: &mut [u8]) -> anyhow::Result<()> {
    use rand::TryRng as _;
    rand::rngs::SysRng
        .try_fill_bytes(buf)
        .map_err(|e| anyhow::anyhow!("OS random generator failed: {e}"))
}

/// Writes `data` to `path` with mode 0600, failing if the file exists.
pub fn write_private_file(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("create {}: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| anyhow::anyhow!("sync {}: {e}", path.display()))?;
    Ok(())
}

/// Creates `path` (missing parents with mode 0700) or accepts an existing
/// one, and leaves it a private directory: `path` itself must be a real
/// directory (a symlink is refused, since it could redirect keys or the
/// upload elsewhere) owned by the effective uid and not writable by group
/// or others; its mode is then set to 0700.
pub fn create_private_dir(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| anyhow::anyhow!("mkdir {}: {e}", path.display()))?;
        }
        Err(e) => return Err(anyhow::anyhow!("stat {}: {e}", path.display())),
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()))?;
    if !meta.file_type().is_dir() {
        anyhow::bail!("{} is not a directory (or is a symlink)", path.display());
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        anyhow::bail!(
            "{} is owned by uid {}, expected {euid}",
            path.display(),
            meta.uid()
        );
    }
    if meta.mode() & 0o022 != 0 {
        anyhow::bail!(
            "{} is writable by group or others (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        );
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| anyhow::anyhow!("chmod {}: {e}", path.display()))?;
    Ok(())
}

/// Overwrites a regular file with zeros (same length), syncs, and removes
/// it. Returns `Ok(false)` if the file did not exist.
pub fn shred_file(path: &std::path::Path) -> anyhow::Result<bool> {
    use std::io::Write as _;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(anyhow::anyhow!("stat {}: {e}", path.display())),
    };
    if meta.file_type().is_file() {
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
        let zeros = vec![0u8; len.clamp(1, 1 << 20)];
        let mut left = len;
        while left > 0 {
            let n = left.min(zeros.len());
            f.write_all(&zeros[..n])
                .map_err(|e| anyhow::anyhow!("overwrite {}: {e}", path.display()))?;
            left -= n;
        }
        f.sync_all()
            .map_err(|e| anyhow::anyhow!("sync {}: {e}", path.display()))?;
    }
    std::fs::remove_file(path).map_err(|e| anyhow::anyhow!("remove {}: {e}", path.display()))?;
    Ok(true)
}

/// Shreds every regular file under `dir` (recursively) and removes the
/// tree. Returns `Ok(false)` if `dir` did not exist.
pub fn shred_tree(dir: &std::path::Path) -> anyhow::Result<bool> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(anyhow::anyhow!("stat {}: {e}", dir.display())),
    };
    if !meta.file_type().is_dir() {
        return shred_file(dir);
    }
    shred_children(dir)?;
    std::fs::remove_dir(dir).map_err(|e| anyhow::anyhow!("rmdir {}: {e}", dir.display()))?;
    Ok(true)
}

/// Shreds everything under the directory `dir` ([`shred_tree`] on each
/// entry) and keeps `dir` itself, with its inode: a mount on it in another
/// mount namespace (a unit's `InaccessiblePaths=` mask) is detached when
/// the directory is removed. Returns `Ok(false)` if `dir` did not exist;
/// fails if it is not a directory (or is a symbolic link).
pub fn shred_dir_contents(dir: &std::path::Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => anyhow::bail!("{} is not a directory (or is a symlink)", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(anyhow::anyhow!("stat {}: {e}", dir.display())),
    }
    shred_children(dir)?;
    Ok(true)
}

/// True if `dir` is an empty directory. False if it does not exist, is not
/// a directory, is a symbolic link or has an entry.
pub fn dir_is_empty(dir: &std::path::Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => Ok(std::fs::read_dir(dir)
            .map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?
            .next()
            .is_none()),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::anyhow!("stat {}: {e}", dir.display())),
    }
}

fn shred_children(dir: &std::path::Path) -> anyhow::Result<()> {
    for entry in
        std::fs::read_dir(dir).map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| anyhow::anyhow!("read {}: {e}", dir.display()))?;
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| anyhow::anyhow!("stat {}: {e}", path.display()))?;
        if ft.is_dir() {
            shred_tree(&path)?;
        } else {
            shred_file(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_and_shredding() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = testing::TempDir::new("lib");
        let dir = tmp.path().join("a/b");
        create_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let f = dir.join("k");
        write_private_file(&f, b"secret").unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // create_new refuses to overwrite.
        assert!(write_private_file(&f, b"x").is_err());
        assert!(shred_file(&f).unwrap());
        assert!(!f.exists());
        assert!(!shred_file(&f).unwrap());
        write_private_file(&dir.join("x"), b"1").unwrap();
        assert!(shred_tree(&tmp.path().join("a")).unwrap());
        assert!(!tmp.path().join("a").exists());
    }

    #[test]
    fn shredding_contents_keeps_the_directory() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = testing::TempDir::new("lib-contents");
        let dir = tmp.path().join("home");
        // Absent: nothing to shred, and not an empty directory.
        assert!(!shred_dir_contents(&dir).unwrap());
        assert!(!dir_is_empty(&dir).unwrap());
        create_private_dir(&dir.join("a/b")).unwrap();
        write_private_file(&dir.join("a/b/k"), b"secret").unwrap();
        write_private_file(&dir.join("top"), b"secret").unwrap();
        let ino = std::fs::metadata(&dir).unwrap().ino();
        assert!(!dir_is_empty(&dir).unwrap());
        assert!(shred_dir_contents(&dir).unwrap());
        assert!(dir_is_empty(&dir).unwrap());
        assert_eq!(std::fs::metadata(&dir).unwrap().ino(), ino);
        // Not a directory: refused, and not empty.
        let file = tmp.path().join("file");
        write_private_file(&file, b"x").unwrap();
        assert!(shred_dir_contents(&file).is_err());
        assert!(!dir_is_empty(&file).unwrap());
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(shred_dir_contents(&link).is_err());
        assert!(!dir_is_empty(&link).unwrap());
    }

    #[test]
    fn private_dir_refuses_symlinks_and_shared_dirs() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = testing::TempDir::new("privdir");
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("upload");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = create_private_dir(&link).unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
        // A file in place of the directory.
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(create_private_dir(&file).is_err());
        // A group-writable directory is not taken over.
        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(create_private_dir(&shared).is_err());
        // An existing 0755 directory of ours becomes 0700.
        let mine = tmp.path().join("mine");
        std::fs::create_dir(&mine).unwrap();
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&mine).unwrap();
        assert_eq!(
            std::fs::metadata(&mine).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn os_random_fills() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        os_random(&mut a).unwrap();
        os_random(&mut b).unwrap();
        assert_ne!(a, b);
    }
}
