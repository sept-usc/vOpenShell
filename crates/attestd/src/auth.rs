// SPDX-License-Identifier: Apache-2.0

//! Peer and writer authorization.
//!
//! The peer uid comes from `SO_PEERCRED` (`UnixStream::peer_cred`). A peer
//! must be an allowed uid to use the socket at all ([`check_peer`]). A
//! writer identity needs both:
//! - a per-service token attestd wrote at start (`endpoint.token`,
//!   `controller.token` in the token directory, mode 0600, 32 random bytes
//!   as lowercase hex; compared in constant time with `subtle`), and
//! - a peer uid that belongs to that service ([`WriterUids`]): on gce the
//!   endpoint runs as its own unprivileged user and the controller as
//!   root, so a leaked token is useless from the other service's uid. The
//!   endpoint token file is owned by the endpoint's user; the controller
//!   token stays root-only.
//!
//! `append`, `evidence` (endpoint), `ledger` and `live` (controller) need a
//! writer identity; `status` needs an allowed uid only.
//!
//! [`Writer::Attestd`] is never assigned to a peer: GENESIS and OWNER_KEY
//! can only come from attestd's own start-up.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::Path;

use subtle::ConstantTimeEq as _;
use vopenshell_protocol::Writer;

/// File name of the endpoint's writer token.
pub const ENDPOINT_TOKEN_FILE: &str = "endpoint.token";
/// File name of the controller's writer token.
pub const CONTROLLER_TOKEN_FILE: &str = "controller.token";

/// The peer uids that may act as each writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterUids {
    /// uids accepted with the endpoint token.
    pub endpoint: Vec<u32>,
    /// uids accepted with the controller token.
    pub controller: Vec<u32>,
    /// `(uid, gid)` of the endpoint's user when it is not attestd's own:
    /// the endpoint token file is given to it and the socket's group is
    /// its group.
    pub endpoint_owner: Option<(u32, u32)>,
}

impl WriterUids {
    /// Both writers as root only (tests).
    pub fn root_only() -> Self {
        Self {
            endpoint: vec![0],
            controller: vec![0],
            endpoint_owner: None,
        }
    }

    /// Every uid that may connect: the union of both writers' uids.
    pub fn allowed(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .endpoint
            .iter()
            .chain(&self.controller)
            .copied()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// Resolves a user given by name or numeric uid to `(uid, gid)`.
pub fn resolve_user(user: &str) -> anyhow::Result<(u32, u32)> {
    let found = if !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) {
        let uid: u32 = user
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid uid {user:?}"))?;
        nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
    } else {
        nix::unistd::User::from_name(user)
    }
    .map_err(|e| anyhow::anyhow!("looking up user {user:?}: {e}"))?
    .ok_or_else(|| anyhow::anyhow!("user {user:?} does not exist"))?;
    Ok((found.uid.as_raw(), found.gid.as_raw()))
}

/// Per-service tokens and the uids allowed to present them.
#[derive(Clone)]
pub struct TokenTable {
    endpoint: String,
    controller: String,
    uids: WriterUids,
}

impl std::fmt::Debug for TokenTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenTable(<redacted>)")
    }
}

/// `N` bytes from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    use rand::TryRng as _;
    let mut out = [0u8; N];
    rand::rngs::SysRng
        .try_fill_bytes(&mut out)
        .map_err(|e| anyhow::anyhow!("OS random number generator failed: {e}"))?;
    Ok(out)
}

/// Ensures `dir` exists, is a directory owned by this process's effective
/// uid, and is not writable by group or others (so nobody else can plant
/// or swap tokens or the socket). If missing, it is created with mode 0750
/// and group `group` (the endpoint's group on gce), like the appliance's
/// tmpfiles.d entry (`0750 root vopenshell-endpoint`): the unprivileged
/// endpoint must traverse it to reach its own token file and the sockets,
/// and nobody else needs access. An existing directory's mode and group
/// are left alone.
pub fn ensure_private_dir(dir: &Path, group: Option<u32>) -> anyhow::Result<()> {
    if !dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(dir)
            .map_err(|e| anyhow::anyhow!("creating {}: {e}", dir.display()))?;
        if let Some(gid) = group {
            std::os::unix::fs::chown(dir, None, Some(gid))
                .map_err(|e| anyhow::anyhow!("setting the group of {}: {e}", dir.display()))?;
        }
        // The umask may have cleared fewer bits than intended.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750))
            .map_err(|e| anyhow::anyhow!("setting the mode of {}: {e}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| anyhow::anyhow!("inspecting {}: {e}", dir.display()))?;
    anyhow::ensure!(
        meta.file_type().is_dir(),
        "{} is not a directory",
        dir.display()
    );
    let euid = nix::unistd::geteuid().as_raw();
    anyhow::ensure!(
        meta.uid() == euid,
        "{} is owned by uid {}, expected {euid}",
        dir.display(),
        meta.uid()
    );
    anyhow::ensure!(
        meta.mode() & 0o022 == 0,
        "{} is writable by group or others (mode {:o})",
        dir.display(),
        meta.mode() & 0o7777
    );
    Ok(())
}

/// Writes `contents` to `dir/name` with mode 0600 through a temporary file
/// and a rename, so readers never see a partial file and a stale file's
/// mode is never reused.
fn write_private_file(dir: &Path, name: &str, contents: &[u8]) -> anyhow::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let path = dir.join(name);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => anyhow::bail!("removing {}: {e}", tmp.display()),
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| anyhow::anyhow!("creating {}: {e}", tmp.display()))?;
    f.write_all(contents)
        .and_then(|()| f.sync_all())
        .map_err(|e| anyhow::anyhow!("writing {}: {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| anyhow::anyhow!("renaming to {}: {e}", path.display()))?;
    Ok(())
}

impl TokenTable {
    /// Generates fresh tokens and writes them to `dir` (see
    /// [`ensure_private_dir`]; files 0600). Overwrites stale files. The
    /// endpoint token file is given to `uids.endpoint_owner` if set.
    pub fn create(dir: &Path, uids: WriterUids) -> anyhow::Result<Self> {
        ensure_private_dir(dir, uids.endpoint_owner.map(|(_, gid)| gid))?;
        let table = Self {
            endpoint: hex::encode(random_bytes::<32>()?),
            controller: hex::encode(random_bytes::<32>()?),
            uids,
        };
        write_private_file(dir, ENDPOINT_TOKEN_FILE, table.endpoint.as_bytes())?;
        if let Some((uid, gid)) = table.uids.endpoint_owner {
            let path = dir.join(ENDPOINT_TOKEN_FILE);
            std::os::unix::fs::chown(&path, Some(uid), Some(gid))
                .map_err(|e| anyhow::anyhow!("giving {} to uid {uid}: {e}", path.display()))?;
        }
        write_private_file(dir, CONTROLLER_TOKEN_FILE, table.controller.as_bytes())?;
        Ok(table)
    }

    /// Builds a table from known values, accepted from uid 0 only (tests).
    pub fn from_values(endpoint: String, controller: String) -> Self {
        Self {
            endpoint,
            controller,
            uids: WriterUids::root_only(),
        }
    }

    /// Replaces the accepted uids.
    pub fn with_uids(mut self, uids: WriterUids) -> Self {
        self.uids = uids;
        self
    }

    /// The accepted uids.
    pub fn uids(&self) -> &WriterUids {
        &self.uids
    }

    /// Identifies the writer from its token and the peer uid. Both token
    /// comparisons always run, in constant time per token; the token is
    /// accepted only from a uid of its service.
    pub fn identify(&self, token: Option<&str>, peer_uid: u32) -> anyhow::Result<Writer> {
        let token = token.ok_or_else(|| anyhow::anyhow!("this request requires a writer token"))?;
        let t = token.as_bytes();
        let is_endpoint = t.ct_eq(self.endpoint.as_bytes());
        let is_controller = t.ct_eq(self.controller.as_bytes());
        let (writer, uids) = if bool::from(is_endpoint) {
            (Writer::Endpoint, &self.uids.endpoint)
        } else if bool::from(is_controller) {
            (Writer::Controller, &self.uids.controller)
        } else {
            anyhow::bail!("unknown writer token")
        };
        anyhow::ensure!(
            uids.contains(&peer_uid),
            "the {writer} token is not accepted from uid {peer_uid}"
        );
        Ok(writer)
    }
}

/// Checks that the peer uid may use the socket at all.
pub fn check_peer(peer_uid: u32, allowed_uids: &[u32]) -> anyhow::Result<()> {
    anyhow::ensure!(
        allowed_uids.contains(&peer_uid),
        "peer uid {peer_uid} is not allowed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;

    #[test]
    fn identify_tokens() {
        let t = TokenTable::from_values("e".repeat(64), "c".repeat(64));
        assert_eq!(
            t.identify(Some(&"e".repeat(64)), 0).unwrap(),
            Writer::Endpoint
        );
        assert_eq!(
            t.identify(Some(&"c".repeat(64)), 0).unwrap(),
            Writer::Controller
        );
        assert!(t.identify(None, 0).is_err());
        assert!(t.identify(Some(""), 0).is_err());
        assert!(t.identify(Some(&"e".repeat(63)), 0).is_err());
        assert!(t.identify(Some(&"x".repeat(64)), 0).is_err());
        assert_eq!(format!("{t:?}"), "TokenTable(<redacted>)");
    }

    #[test]
    fn tokens_are_bound_to_service_uids() {
        let uids = WriterUids {
            endpoint: vec![990],
            controller: vec![0],
            endpoint_owner: Some((990, 990)),
        };
        assert_eq!(uids.allowed(), vec![0, 990]);
        let t = TokenTable::from_values("e".repeat(64), "c".repeat(64)).with_uids(uids);
        let (e, c) = ("e".repeat(64), "c".repeat(64));
        assert_eq!(t.identify(Some(&e), 990).unwrap(), Writer::Endpoint);
        assert_eq!(t.identify(Some(&c), 0).unwrap(), Writer::Controller);
        // The endpoint's uid cannot use the controller token, root cannot
        // use the endpoint token.
        let err = t.identify(Some(&c), 990).unwrap_err().to_string();
        assert!(err.contains("not accepted from uid 990"), "{err}");
        assert!(t.identify(Some(&e), 0).is_err());
        assert!(t.identify(Some(&e), 1000).is_err());
    }

    #[test]
    fn endpoint_token_is_given_to_the_endpoint_user() {
        let dir = TestDir::new("tokens-owner");
        let sub = dir.path().join("run");
        let me = (
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        );
        let uids = WriterUids {
            endpoint: vec![me.0],
            controller: vec![0],
            endpoint_owner: Some(me),
        };
        TokenTable::create(&sub, uids).unwrap();
        let meta = fs::metadata(sub.join(ENDPOINT_TOKEN_FILE)).unwrap();
        assert_eq!((meta.uid(), meta.gid()), me);
        assert_eq!(meta.mode() & 0o777, 0o600);
        // The directory attestd created is 0750 with the endpoint's group
        // (what tmpfiles.d creates on the appliance).
        let meta = fs::metadata(&sub).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o750);
        assert_eq!(meta.gid(), me.1);
    }

    #[test]
    fn user_resolution() {
        assert_eq!(resolve_user("0").unwrap(), (0, 0));
        assert_eq!(resolve_user("root").unwrap().0, 0);
        assert!(resolve_user("vos-no-such-user-xyz").is_err());
        assert!(resolve_user("").is_err());
    }

    #[test]
    fn peer_check() {
        assert!(check_peer(0, &[0]).is_ok());
        assert!(check_peer(1000, &[0]).is_err());
        assert!(check_peer(1000, &[0, 1000]).is_ok());
    }

    #[test]
    fn create_writes_private_token_files() {
        let dir = TestDir::new("tokens");
        let sub = dir.path().join("run");
        let t = TokenTable::create(&sub, WriterUids::root_only()).unwrap();
        assert_eq!(fs::metadata(&sub).unwrap().mode() & 0o7777, 0o750);
        for (name, writer) in [
            (ENDPOINT_TOKEN_FILE, Writer::Endpoint),
            (CONTROLLER_TOKEN_FILE, Writer::Controller),
        ] {
            let path = sub.join(name);
            let meta = fs::metadata(&path).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600, "{name}");
            let value = fs::read_to_string(&path).unwrap();
            assert_eq!(value.len(), 64);
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            assert_eq!(t.identify(Some(&value), 0).unwrap(), writer);
        }
        // A second start overwrites with fresh tokens.
        let old = fs::read_to_string(sub.join(ENDPOINT_TOKEN_FILE)).unwrap();
        let t2 = TokenTable::create(&sub, WriterUids::root_only()).unwrap();
        let new = fs::read_to_string(sub.join(ENDPOINT_TOKEN_FILE)).unwrap();
        assert_ne!(old, new);
        assert!(t2.identify(Some(&old), 0).is_err());
    }

    #[test]
    fn refuses_group_writable_dir() {
        let dir = TestDir::new("tokens-perm");
        let sub = dir.path().join("run");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(TokenTable::create(&sub, WriterUids::root_only()).is_err());
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(TokenTable::create(&sub, WriterUids::root_only()).is_ok());
        // A file in place of the directory is refused.
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(ensure_private_dir(&file, None).is_err());
    }
}
