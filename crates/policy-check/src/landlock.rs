// SPDX-License-Identifier: Apache-2.0

//! Landlock path rules over the authored policy of a sandbox.
//!
//! Goal: the filesystem access Landlock grants never exceeds what a caller
//! concludes from the policy YAML plus the additions upstream makes and
//! the verifier lists. [`check_landlock`] applies these rules to the
//! policy as the owner wrote it (the admitted policy, before upstream adds
//! anything); run it after [`crate::admitted_policy`], which applies
//! upstream's own path checks. It needs no image: the rules about image
//! symlinks are the guest controller's.
//!
//! - **P1.** `landlock.compatibility` is `hard_requirement`. With
//!   `best_effort` (the default, also for `landlock: {}` or no `landlock`
//!   section) upstream drops the whole filesystem ruleset when one rule
//!   cannot be applied, and the sandbox runs without it.
//! - **P2.** Every authored path is absolute and equals upstream's
//!   `normalize_path` of itself (no trailing `/`, `//`, `/.` or `..`), so
//!   the path the verifier shows is the path Landlock opens. `/.` is
//!   refused like `/`.
//! - **P3.** No `read_write` path is `/`.
//! - **P4.** No authored path is beneath `/proc` or `/sys` (their magic
//!   links, such as `/proc/self/root`, lead anywhere; `/proc` and `/sys`
//!   themselves may be listed). Beneath `/dev` only [`DEV_PATHS`].
//! - **P5.** No authored path is at or beneath [`OPENSHELL_ROOT`] or
//!   [`SUPERVISOR_CA_ROOT`], which the sandbox runtime manages, or
//!   [`DOCKER_MTAB`], which Docker replaces when it creates the container.
//! - **P6.** Let RW be the effective read-write set: the authored
//!   `read_write` paths, upstream's baseline read-write additions when the
//!   sandbox is networked ([`baseline_read_write_additions`]) and the
//!   working directory W when `include_workdir` is in effect and W is
//!   known. No authored `read_only` path is equal to or beneath a path of
//!   RW; no authored path, nor W, is strictly beneath a path of RW (the
//!   workload controls what lies beneath a read-write path, for example a
//!   symlink that a later Landlock preparation would follow); no baseline
//!   read-only addition of a networked sandbox
//!   ([`baseline_read_only_additions`]) is equal to or beneath a path of
//!   RW (upstream would add it, and the verifier list it, as read-only
//!   while the read-write grant makes it writable: authored
//!   `read_write: [/var]` with network rules gets read-only `/var/log`);
//!   and the runtime's
//!   read-only CA material ([`SUPERVISOR_CA_MATERIAL`]) is not beneath a
//!   path of RW.
//! - **X2.** When `include_workdir` is in effect (authored, or because the
//!   policy has no filesystem section) and W is known, W equals an authored
//!   `read_write` path: the working directory adds nothing to what the
//!   policy lists. W is known from READBACK: the guest controller and the
//!   verifier check it there.
//!
//! These rules read only the policy text. Nothing checks the image, so a
//! symbolic link in it can make a listed path lead elsewhere: they do not
//! bind a malicious image (design D.11.3).
//!
//! "Networked" is what [`crate::compare`] uses to strip the baseline: the
//! authored `network_policies` are not empty or an attached provider adds a
//! network rule. "Beneath" is component-wise (`/data2` is not beneath
//! `/data`).

use openshell_policy_schema::{
    LandlockCompatibility, LandlockPolicy, PolicyDocument, normalize_path,
};

use crate::diag::{Q, Violations};
use crate::upstream::MAX_FILESYSTEM_PATHS;
use crate::{BASELINE_READ_ONLY, BASELINE_READ_WRITE};

/// The paths beneath `/dev` a policy may name (P4): device nodes and the
/// pseudo-terminal and shared-memory directories a workload needs.
pub const DEV_PATHS: [&str; 8] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/pts",
    "/dev/shm",
];
/// Upstream's control directory in every sandbox, which its baseline
/// ruleset never grants (P5).
pub const OPENSHELL_ROOT: &str = "/.openshell";
/// Where upstream's sandbox runtime installs the supervisor CA (P5).
pub const SUPERVISOR_CA_ROOT: &str = "/run/openshell-supervisor-ca";
/// Where Docker's init layer (moby `initlayer.Setup`, also with the
/// containerd image store) puts a symbolic link to `/proc/mounts` when it
/// creates a container, replacing whatever the image has there unless it
/// is a directory (P5). Landlock follows the link when it opens a policy
/// path, so a rule for it would land on the procfs file
/// `/proc/<pid>/mounts`, beneath `/proc`, whatever the policy text shows;
/// only the image could tell, and the client and the verifier cannot see
/// it. Docker 29.1.3: an image without `/etc/mtab`, or with a regular
/// file there, runs with `/etc/mtab -> /proc/mounts`.
pub const DOCKER_MTAB: &str = "/etc/mtab";
/// The CA material the sandbox runtime adds to every ruleset as read-only
/// (P6).
pub const SUPERVISOR_CA_MATERIAL: &str = "/run/openshell-supervisor-ca/material";
/// Longest working directory [`check_landlock`] takes, in bytes.
pub const MAX_WORKDIR_BYTES: usize = 1024;

/// Where a path of the effective read-write set comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwOrigin {
    /// An authored `read_write` path.
    Authored,
    /// Upstream's baseline read-write addition for a networked sandbox.
    Baseline,
    /// The working directory (`include_workdir`).
    Workdir,
}

impl RwOrigin {
    fn text(self) -> &'static str {
        match self {
            Self::Authored => "listed read-write",
            Self::Baseline => "added read-write by upstream for networked sandboxes",
            Self::Workdir => "the working directory",
        }
    }
}

/// What [`check_landlock`] found in an accepted policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockFacts {
    /// `include_workdir` in effect: as authored, or true when the policy has
    /// no filesystem section.
    pub include_workdir: bool,
    /// The sandbox is networked (module docs).
    pub networked: bool,
    /// The authored `read_only` paths, in policy order.
    pub read_only: Vec<String>,
    /// The authored `read_write` paths, in policy order.
    pub read_write: Vec<String>,
    /// Upstream's baseline read-write additions ([`BASELINE_READ_WRITE`]
    /// not listed); empty unless networked.
    pub baseline_read_write: Vec<String>,
    /// Upstream's baseline read-only candidates ([`BASELINE_READ_ONLY`] not
    /// listed); empty unless networked. Upstream adds each one that exists
    /// in its supervisor container.
    pub baseline_read_only: Vec<String>,
    /// The working directory, when `include_workdir` is in effect and the
    /// caller gave it (it then equals an authored `read_write` path).
    pub workdir: Option<String>,
}

impl LandlockFacts {
    /// The effective read-write set RW with each path's origin: authored,
    /// then baseline, then the working directory.
    pub fn effective_read_write(&self) -> Vec<(&str, RwOrigin)> {
        self.read_write
            .iter()
            .map(|p| (p.as_str(), RwOrigin::Authored))
            .chain(
                self.baseline_read_write
                    .iter()
                    .map(|p| (p.as_str(), RwOrigin::Baseline)),
            )
            .chain(self.workdir.iter().map(|p| (p.as_str(), RwOrigin::Workdir)))
            .collect()
    }
}

/// True if `path` is strictly beneath `base`, component-wise. Both are
/// absolute and normalized.
pub fn is_beneath(path: &str, base: &str) -> bool {
    if base == "/" {
        return path.len() > 1 && path.starts_with('/');
    }
    path.len() > base.len() && path.starts_with(base) && path.as_bytes()[base.len()] == b'/'
}

/// True if `path` is `base` or strictly beneath it.
pub fn is_at_or_beneath(path: &str, base: &str) -> bool {
    path == base || is_beneath(path, base)
}

/// Upstream's baseline read-write additions for a networked sandbox with
/// these authored lists (`enrich_proto_baseline_paths_with` in
/// `crates/openshell-supervisor/src/lib.rs` at the pinned commit): each of
/// [`BASELINE_READ_WRITE`] that is neither a `read_write` nor a
/// `read_only` path, in upstream's order. (Upstream also skips a path
/// missing from its supervisor container; `/tmp` and `/dev/null` are
/// always there.)
pub fn baseline_read_write_additions(read_only: &[String], read_write: &[String]) -> Vec<String> {
    BASELINE_READ_WRITE
        .iter()
        .filter(|b| !read_only.iter().chain(read_write).any(|p| p == *b))
        .map(|b| b.to_string())
        .collect()
}

/// Upstream's baseline read-only candidates for a networked sandbox with
/// these authored lists: each of [`BASELINE_READ_ONLY`] that is neither a
/// `read_only` nor a `read_write` path, in upstream's order. Upstream adds
/// the ones that exist in its supervisor container.
pub fn baseline_read_only_additions(read_only: &[String], read_write: &[String]) -> Vec<String> {
    BASELINE_READ_ONLY
        .iter()
        .filter(|b| !read_only.iter().chain(read_write).any(|p| p == *b))
        .map(|b| b.to_string())
        .collect()
}

/// `include_workdir` in effect for the policy YAML: as authored, or true
/// when the policy has no filesystem section (upstream's default).
pub fn include_workdir_effective(yaml: &str) -> Result<bool, String> {
    Ok(crate::parse(yaml)?
        .effective_filesystem_policy()
        .include_workdir)
}

/// Whether upstream treats the sandbox as networked: the authored
/// `network_policies` are not empty, or `networked_by_providers` (an
/// attached provider adds a network rule). When the caller cannot know the
/// providers' rules, `true` is the stricter assumption for
/// [`check_landlock`].
pub fn networked(yaml: &str, networked_by_providers: bool) -> Result<bool, String> {
    Ok(networked_by_providers || !crate::parse(yaml)?.network_policies.is_empty())
}

/// Applies P1 to P6 and X2 (module docs) to the authored policy `yaml`.
///
/// - `networked_by_providers`: an attached provider adds a network rule
///   (the verifier knows it from READBACK, the guest controller from the
///   provider profiles). Pass `true` when unknown: it is stricter.
/// - `workdir`: the working directory W (the image's normalized `WORKDIR`,
///   `/sandbox` when it is empty or `/`), when known; it must be absolute,
///   normalized and at most [`MAX_WORKDIR_BYTES`] bytes without control
///   characters. Without it, X2 and the rules about W are not applied, and
///   [`LandlockFacts::include_workdir`] says whether a caller that learns W
///   later must apply them.
///
/// Returns what it found, or the violations (at most three listed, the
/// others counted, as for the crate's other checks).
pub fn check_landlock(
    yaml: &str,
    networked_by_providers: bool,
    workdir: Option<&str>,
) -> Result<LandlockFacts, String> {
    check_document(&crate::parse(yaml)?, networked_by_providers, workdir)
}

fn check_document(
    doc: &PolicyDocument,
    networked_by_providers: bool,
    workdir: Option<&str>,
) -> Result<LandlockFacts, String> {
    // P1.
    if !matches!(
        doc.landlock,
        Some(LandlockPolicy {
            compatibility: LandlockCompatibility::HardRequirement
        })
    ) {
        return Err(
            "landlock.compatibility must be hard_requirement: with best_effort (the default, also with `landlock: {}` or no landlock section) upstream runs the sandbox without its filesystem rules when one of them cannot be applied"
                .into(),
        );
    }
    if let Some(w) = workdir
        && (w.len() > MAX_WORKDIR_BYTES
            || w.chars().any(char::is_control)
            || !w.starts_with('/')
            || normalize_path(w) != w
            || w.split('/').any(|c| c == ".."))
    {
        return Err(format!(
            "the working directory {:?} is not an absolute, normalized path of at most {MAX_WORKDIR_BYTES} bytes",
            Q(w)
        ));
    }
    let fs = doc.effective_filesystem_policy();
    let total = fs.read_only.len() + fs.read_write.len();
    if total > MAX_FILESYSTEM_PATHS {
        return Err(format!(
            "too many filesystem paths ({total} > {MAX_FILESYSTEM_PATHS})"
        ));
    }
    let authored = || {
        fs.read_only
            .iter()
            .map(|p| ("read_only", p.as_str()))
            .chain(fs.read_write.iter().map(|p| ("read_write", p.as_str())))
    };

    // P2, first: the other rules compare normalized paths.
    let mut v = Violations::new();
    for (field, p) in authored() {
        if !p.starts_with('/') || p.split('/').any(|c| c == "..") {
            v.push(format_args!(
                "{field} path {:?} is not absolute or contains ..",
                Q(p)
            ));
        } else if normalize_path(p) != p {
            v.push(format_args!(
                "{field} path {:?} is not normalized (write {:?})",
                Q(p),
                Q(&normalize_path(p))
            ));
        }
    }
    v.refused("the policy's filesystem paths are refused")?;

    let networked = networked_by_providers || !doc.network_policies.is_empty();
    let (baseline_read_write, baseline_read_only) = if networked {
        (
            baseline_read_write_additions(&fs.read_only, &fs.read_write),
            baseline_read_only_additions(&fs.read_only, &fs.read_write),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let facts = LandlockFacts {
        include_workdir: fs.include_workdir,
        networked,
        read_only: fs.read_only.clone(),
        read_write: fs.read_write.clone(),
        baseline_read_write,
        baseline_read_only,
        workdir: workdir.filter(|_| fs.include_workdir).map(str::to_string),
    };
    let mut v = Violations::new();
    path_rules(&facts, &mut v);
    // X2.
    if let Some(w) = &facts.workdir
        && !facts.read_write.iter().any(|p| p == w)
    {
        v.push(format_args!(
            "include_workdir is in effect{} and the working directory {:?} is not a read_write path: list it under read_write or set include_workdir: false",
            if doc.filesystem_policy.is_none() {
                " (the policy has no filesystem_policy section)"
            } else {
                ""
            },
            Q(w)
        ));
    }
    v.refused("the policy's Landlock filesystem rules are refused")?;
    Ok(facts)
}

/// P3 to P6 over `facts` (module docs).
fn path_rules(facts: &LandlockFacts, v: &mut Violations) {
    let authored = || {
        facts
            .read_only
            .iter()
            .map(|p| ("read_only", p.as_str()))
            .chain(facts.read_write.iter().map(|p| ("read_write", p.as_str())))
    };
    let rw = facts.effective_read_write();
    for (field, p) in authored() {
        // P3.
        if field == "read_write" && p == "/" {
            v.push(format_args!(
                "read_write / grants write access to the whole filesystem"
            ));
        }
        // P4.
        if is_beneath(p, "/proc") || is_beneath(p, "/sys") {
            v.push(format_args!(
                "{field} path {:?} is beneath /proc or /sys (only /proc and /sys themselves may be listed)",
                Q(p)
            ));
        }
        if is_beneath(p, "/dev") && !DEV_PATHS.contains(&p) {
            v.push(format_args!(
                "{field} path {:?} is beneath /dev and not one of {}",
                Q(p),
                DEV_PATHS.join(", ")
            ));
        }
        // P5.
        for root in [OPENSHELL_ROOT, SUPERVISOR_CA_ROOT] {
            if is_at_or_beneath(p, root) {
                v.push(format_args!(
                    "{field} path {:?} is at or beneath {root}, which the sandbox runtime manages",
                    Q(p)
                ));
            }
        }
        if is_at_or_beneath(p, DOCKER_MTAB) {
            v.push(format_args!(
                "{field} path {:?} is at or beneath {DOCKER_MTAB}, which Docker replaces with a link to /proc/mounts when it creates the container (unless the image has a directory there)",
                Q(p)
            ));
        }
        // P6, authored paths.
        for &(q, origin) in &rw {
            if field == "read_only" && p == q {
                v.push(format_args!(
                    "read_only path {:?} is also {} ({:?})",
                    Q(p),
                    origin.text(),
                    Q(q)
                ));
            } else if is_beneath(p, q) {
                v.push(format_args!(
                    "{field} path {:?} is beneath {:?}, {}",
                    Q(p),
                    Q(q),
                    origin.text()
                ));
            }
        }
    }
    // P6, the working directory, upstream's read-only additions and the CA
    // material.
    for &(q, origin) in &rw {
        if let Some(w) = &facts.workdir
            && is_beneath(w, q)
        {
            v.push(format_args!(
                "the working directory {:?} is beneath {:?}, {}",
                Q(w),
                Q(q),
                origin.text()
            ));
        }
        for b in &facts.baseline_read_only {
            if b == q {
                v.push(format_args!(
                    "upstream adds {b} read-only for networked sandboxes, but it is also {} ({:?}), which makes it writable",
                    origin.text(),
                    Q(q)
                ));
            } else if is_beneath(b, q) {
                v.push(format_args!(
                    "upstream adds {b} read-only for networked sandboxes, but it is beneath {:?}, {}, which makes it writable",
                    Q(q),
                    origin.text()
                ));
            }
        }
        if is_beneath(SUPERVISOR_CA_MATERIAL, q) {
            v.push(format_args!(
                "{:?}, {}, contains {SUPERVISOR_CA_MATERIAL}, which the sandbox runtime adds read-only",
                Q(q),
                origin.text()
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HARD: &str = "landlock:\n  compatibility: hard_requirement\n";
    const NET: &str = "network_policies:\n  api:\n    endpoints:\n      - host: api.example.com\n        port: 443\n";

    /// A version 1 policy with `fs` (a `filesystem_policy` section body, or
    /// nothing), `landlock` and `extra`.
    fn policy(fs: Option<&str>, landlock: &str, extra: &str) -> String {
        let fs = fs.map_or(String::new(), |f| format!("filesystem_policy:\n{f}"));
        format!("version: 1\n{fs}{landlock}{extra}")
    }

    fn fs(include: bool, ro: &[&str], rw: &[&str]) -> String {
        let list = |l: &[&str]| {
            l.iter()
                .map(|p| format!("'{p}'"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "  include_workdir: {include}\n  read_only: [{}]\n  read_write: [{}]\n",
            list(ro),
            list(rw)
        )
    }

    fn refused(yaml: &str, networked: bool, workdir: Option<&str>, want: &str) {
        let e = check_landlock(yaml, networked, workdir).unwrap_err();
        assert!(e.contains(want), "want {want:?} in {e:?}\n{yaml}");
    }

    /// Every example policy passes with the images' working directory, and
    /// the facts are what the examples say. An example policy with
    /// `network_middlewares` is refused for them before any path rule.
    #[test]
    fn example_policies_pass() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
        let mut checked = 0;
        for example in std::fs::read_dir(dir).unwrap() {
            let example = example.unwrap().path();
            let Ok(files) = std::fs::read_dir(&example) else {
                continue;
            };
            for f in files {
                let f = f.unwrap().path();
                let name = f.file_name().unwrap().to_str().unwrap().to_string();
                if !(name.starts_with("policy") && name.ends_with(".yaml")) {
                    continue;
                }
                let yaml = std::fs::read_to_string(&f).unwrap();
                let doc = openshell_policy_schema::parse_policy(&yaml).unwrap();
                if !doc.network_middlewares.is_empty() {
                    let e = check_landlock(&yaml, true, Some("/sandbox")).unwrap_err();
                    assert!(e.starts_with("network_middlewares "), "{e}");
                    continue;
                }
                // Most examples write their working directory /sandbox; one
                // that sets `include_workdir: false` (dealpulse, WORKDIR
                // /app read-only) records no working directory.
                let include_workdir = include_workdir_effective(&yaml).unwrap();
                for networked in [false, true] {
                    let workdir = if include_workdir { "/sandbox" } else { "/app" };
                    let facts = check_landlock(&yaml, networked, Some(workdir))
                        .unwrap_or_else(|e| panic!("{}: {e}", f.display()));
                    assert_eq!(facts.include_workdir, include_workdir, "{}", f.display());
                    if include_workdir {
                        assert_eq!(facts.workdir.as_deref(), Some("/sandbox"));
                        assert!(facts.read_write.contains(&"/sandbox".to_string()));
                    } else {
                        assert_eq!(facts.workdir, None, "{}", f.display());
                    }
                }
                let facts = check_landlock(&yaml, false, None).unwrap();
                assert_eq!(facts.workdir, None);
                checked += 1;
            }
        }
        assert!(checked >= 5, "{checked} example policies");
    }

    #[test]
    fn p1_hard_requirement() {
        let f = fs(true, &["/usr"], &["/sandbox"]);
        check_landlock(&policy(Some(&f), HARD, ""), false, Some("/sandbox")).unwrap();
        let want = "landlock.compatibility must be hard_requirement";
        refused(&policy(Some(&f), "", ""), false, None, want);
        refused(&policy(Some(&f), "landlock: {}\n", ""), false, None, want);
        refused(
            &policy(Some(&f), "landlock:\n  compatibility: best_effort\n", ""),
            false,
            None,
            want,
        );
    }

    #[test]
    fn p2_normalized_paths() {
        for bad in ["/usr/", "//usr", "/usr//lib", "/usr/./lib", "/.", "/usr/."] {
            let y = policy(Some(&fs(false, &[bad], &[])), HARD, "");
            refused(&y, false, None, "is not normalized");
        }
        let y = policy(Some(&fs(false, &["/."], &[])), HARD, "");
        refused(&y, false, None, r#"(write "/")"#);
        for bad in ["usr", "/etc/../root", "/.."] {
            let y = policy(Some(&fs(false, &[], &[bad])), HARD, "");
            refused(&y, false, None, "is not absolute or contains ..");
        }
        // Several violations are listed together, within bounds.
        let y = policy(
            Some(&fs(false, &["/a/", "/b/", "/c/", "/d/"], &[])),
            HARD,
            "",
        );
        refused(&y, false, None, "(and 1 more)");
    }

    #[test]
    fn p3_to_p5_locations() {
        let rw = |p: &str| policy(Some(&fs(false, &[], &[p])), HARD, "");
        let ro = |p: &str| policy(Some(&fs(false, &[p], &[])), HARD, "");
        refused(&rw("/"), false, None, "read_write / grants write access");
        check_landlock(&ro("/"), false, None).unwrap();
        for bad in [
            "/proc/self/root",
            "/proc/1",
            "/sys/kernel",
            "/proc/self/ns/net",
        ] {
            refused(&ro(bad), false, None, "is beneath /proc or /sys");
        }
        check_landlock(&ro("/proc"), false, None).unwrap();
        check_landlock(&ro("/sys"), false, None).unwrap();
        check_landlock(&ro("/procs"), false, None).unwrap();
        for bad in [
            "/dev/fd",
            "/dev/sda",
            "/dev/pts/0",
            "/dev/shm/x",
            "/dev/stdin",
        ] {
            refused(&ro(bad), false, None, "is beneath /dev and not one of");
        }
        for ok in DEV_PATHS {
            check_landlock(&rw(ok), false, None).unwrap();
        }
        for bad in [
            "/.openshell",
            "/.openshell/channel",
            "/run/openshell-supervisor-ca",
            "/run/openshell-supervisor-ca/x",
            "/run/openshell-supervisor-ca/material",
        ] {
            refused(&ro(bad), false, None, "which the sandbox runtime manages");
        }
        check_landlock(&ro("/run"), false, None).unwrap();
        check_landlock(&ro("/.openshell2"), false, None).unwrap();
        // Docker's /etc/mtab link to /proc/mounts, whatever the image has.
        for bad in [ro("/etc/mtab"), rw("/etc/mtab"), ro("/etc/mtab/x")] {
            refused(
                &bad,
                false,
                None,
                "is at or beneath /etc/mtab, which Docker replaces with a link to /proc/mounts",
            );
        }
        check_landlock(&ro("/etc"), false, None).unwrap();
        check_landlock(&ro("/etc/mtab2"), false, None).unwrap();
        check_landlock(&rw("/etc/mtab.d"), false, None).unwrap();
        // A read-write /run contains the runtime's read-only CA material.
        refused(
            &rw("/run"),
            false,
            None,
            "contains /run/openshell-supervisor-ca/material",
        );
    }

    #[test]
    fn p6_read_write_subtrees() {
        // ro equal to or beneath an authored rw path.
        let y = policy(Some(&fs(false, &["/data"], &["/data"])), HARD, "");
        refused(
            &y,
            false,
            None,
            r#"read_only path "/data" is also listed read-write"#,
        );
        let y = policy(Some(&fs(false, &["/data/ref"], &["/data"])), HARD, "");
        refused(
            &y,
            false,
            None,
            r#"read_only path "/data/ref" is beneath "/data", listed read-write"#,
        );
        // rw beneath rw.
        let y = policy(Some(&fs(false, &[], &["/data", "/data/x"])), HARD, "");
        refused(
            &y,
            false,
            None,
            r#"read_write path "/data/x" is beneath "/data""#,
        );
        // Component-wise: /data2 is not beneath /data.
        let y = policy(Some(&fs(false, &["/data2"], &["/data"])), HARD, "");
        check_landlock(&y, true, None).unwrap();

        // ro /tmp/cache with network rules: upstream adds rw /tmp.
        let y = policy(Some(&fs(false, &["/tmp/cache"], &[])), HARD, NET);
        refused(
            &y,
            false,
            None,
            r#"read_only path "/tmp/cache" is beneath "/tmp", added read-write by upstream for networked sandboxes"#,
        );
        // The same through a provider's rule, and not without either.
        let y = policy(Some(&fs(false, &["/tmp/cache"], &[])), HARD, "");
        refused(&y, true, None, "added read-write by upstream");
        let facts = check_landlock(&y, false, None).unwrap();
        assert!(!facts.networked && facts.baseline_read_write.is_empty());
        // Listing /tmp read-only keeps upstream from adding it read-write.
        let y = policy(Some(&fs(false, &["/tmp", "/tmp/cache"], &[])), HARD, NET);
        let facts = check_landlock(&y, false, None).unwrap();
        assert_eq!(facts.baseline_read_write, ["/dev/null"]);

        // Authored rw /var without network rules passes; with them upstream
        // adds read-only /var/log beneath it.
        let y = policy(Some(&fs(false, &[], &["/var"])), HARD, "");
        check_landlock(&y, false, None).unwrap();
        let y = policy(Some(&fs(false, &[], &["/var"])), HARD, NET);
        refused(
            &y,
            false,
            None,
            r#"upstream adds /var/log read-only for networked sandboxes, but it is beneath "/var", listed read-write"#,
        );
        // Listing /var/log keeps upstream from adding it (it is then an
        // authored path beneath /var, refused as such).
        let y = policy(Some(&fs(false, &["/var/log"], &["/var"])), HARD, NET);
        refused(
            &y,
            false,
            None,
            r#"read_only path "/var/log" is beneath "/var""#,
        );
        // rw /dev with network rules: upstream's /dev/urandom beneath it.
        let y = policy(Some(&fs(false, &[], &["/dev"])), HARD, NET);
        refused(&y, false, None, "upstream adds /dev/urandom read-only");
    }

    #[test]
    fn x2_working_directory() {
        // WORKDIR /data with ro /data: not listed read-write, and read-only
        // equal to the working directory.
        let y = policy(Some(&fs(true, &["/data"], &["/sandbox"])), HARD, "");
        let e = check_landlock(&y, false, Some("/data")).unwrap_err();
        assert!(
            e.contains(r#"read_only path "/data" is also the working directory"#),
            "{e}"
        );
        assert!(
            e.contains(r#"the working directory "/data" is not a read_write path"#),
            "{e}"
        );
        // Listed read-write: accepted.
        let y = policy(Some(&fs(true, &[], &["/data"])), HARD, "");
        let facts = check_landlock(&y, false, Some("/data")).unwrap();
        assert_eq!(facts.workdir.as_deref(), Some("/data"));
        assert_eq!(
            facts.effective_read_write(),
            [("/data", RwOrigin::Authored), ("/data", RwOrigin::Workdir)]
        );
        // Beneath a read-write path: refused (X2 and P6).
        let y = policy(Some(&fs(true, &[], &["/srv"])), HARD, "");
        let e = check_landlock(&y, false, Some("/srv/app")).unwrap_err();
        assert!(
            e.contains(r#"the working directory "/srv/app" is beneath "/srv""#),
            "{e}"
        );
        // include_workdir false skips X2 and the working directory.
        let y = policy(Some(&fs(false, &["/data"], &["/sandbox"])), HARD, "");
        let facts = check_landlock(&y, false, Some("/data")).unwrap();
        assert!(!facts.include_workdir && facts.workdir.is_none());
        assert!(!include_workdir_effective(&y).unwrap());
        // No filesystem section: include_workdir is in effect and nothing is
        // listed read-write.
        let y = policy(None, HARD, "");
        assert!(include_workdir_effective(&y).unwrap());
        refused(
            &y,
            false,
            Some("/sandbox"),
            "(the policy has no filesystem_policy section)",
        );
        let facts = check_landlock(&y, false, None).unwrap();
        assert!(facts.include_workdir && facts.workdir.is_none());
        // A working directory that is not absolute and normalized.
        let y = policy(Some(&fs(true, &[], &["/sandbox"])), HARD, "");
        for bad in ["sandbox", "/sandbox/", "/a//b", "/a/../b", "/a\nb", ""] {
            refused(&y, false, Some(bad), "is not an absolute, normalized path");
        }
        let long = format!("/{}", "a".repeat(MAX_WORKDIR_BYTES));
        refused(
            &y,
            false,
            Some(&long),
            "is not an absolute, normalized path",
        );
    }

    /// The ledger tracker every ledger reader gets decides `include_workdir`
    /// with [`include_workdir_effective`].
    #[test]
    fn ledger_tracker_has_the_include_workdir_rule() {
        use vopenshell_protocol::LedgerTracker;
        let t = crate::ledger_tracker();
        assert_eq!(
            t,
            LedgerTracker::new().with_include_workdir_rule(include_workdir_effective)
        );
        assert_ne!(t, LedgerTracker::new());
        let rule = t.include_workdir_rule().unwrap();
        assert!(rule(&policy(None, HARD, "")).unwrap());
        assert!(rule(&policy(Some(&fs(true, &[], &["/sandbox"])), HARD, "")).unwrap());
        assert!(!rule(&policy(Some(&fs(false, &[], &["/sandbox"])), HARD, "")).unwrap());
        let e = rule("version: 1\nunknown_section: {}\n").unwrap_err();
        assert!(e.contains("does not parse"), "{e}");
        // parse_ledger replays with that tracker and returns it.
        let parsed = crate::parse_ledger(&[]).unwrap();
        assert_eq!(parsed.tracker, crate::ledger_tracker());
    }

    #[test]
    fn helpers() {
        assert!(is_beneath("/a/b", "/a"));
        assert!(is_beneath("/a", "/"));
        assert!(!is_beneath("/", "/"));
        assert!(!is_beneath("/a", "/a"));
        assert!(!is_beneath("/ab", "/a"));
        assert!(!is_beneath("/a", "/a/b"));
        assert!(is_at_or_beneath("/a", "/a"));
        let s = |l: &[&str]| l.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(
            baseline_read_write_additions(&[], &[]),
            ["/tmp", "/dev/null"]
        );
        assert_eq!(
            baseline_read_write_additions(&s(&["/tmp"]), &s(&["/dev/null"])),
            Vec::<String>::new()
        );
        assert_eq!(
            baseline_read_only_additions(&s(&["/usr", "/lib"]), &s(&["/etc"])),
            ["/app", "/var/log", "/proc", "/dev/urandom"]
        );
        let y = policy(None, HARD, NET);
        assert!(networked(&y, false).unwrap());
        assert!(!networked(&policy(None, HARD, ""), false).unwrap());
        assert!(networked(&policy(None, HARD, ""), true).unwrap());
        assert!(networked("version: [", false).is_err());
        // More paths than upstream accepts are refused before any rule.
        let many: Vec<String> = (0..=MAX_FILESYSTEM_PATHS)
            .map(|i| format!("/p{i}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let y = policy(Some(&fs(false, &many, &[])), HARD, "");
        refused(&y, false, None, "too many filesystem paths (257 > 256)");
    }
}
