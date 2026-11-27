// SPDX-License-Identifier: Apache-2.0

//! Docker CLI operations used by the controller (load, tag, inspect, list
//! containers). Nothing pulls: images arrive only as tars the controller
//! checked before ADMIT.
//!
//! OpenShell's Docker driver labels its containers; the label keys below
//! come from upstream `openshell-core::driver_utils` and
//! `openshell-driver-docker` (pinned commit).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use serde_json::Value;

use crate::process::Cmd;

pub use vopenshell_protocol::live::{
    LABEL_ISOLATION_ROLE, LABEL_MANAGED_BY, ROLE_SUPERVISOR, container_label,
};

/// `openshell.ai/sandbox-name`.
pub const LABEL_SANDBOX_NAME: &str = "openshell.ai/sandbox-name";
/// Role of the workload container.
pub const ROLE_SANDBOX: &str = "sandbox";

/// Docker CLI wrapper.
#[derive(Debug, Clone)]
pub struct DockerCli {
    /// `docker` binary.
    pub bin: PathBuf,
}

/// One line of `docker load` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadedRef {
    /// `Loaded image ID: sha256:...`.
    Id(String),
    /// `Loaded image: name:tag`.
    Name(String),
}

/// Parses `docker load` output. At least one line must name an image.
pub fn parse_load_output(stdout: &str) -> anyhow::Result<Vec<LoadedRef>> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(id) = line.strip_prefix("Loaded image ID:") {
            out.push(LoadedRef::Id(id.trim().to_string()));
        } else if let Some(name) = line.strip_prefix("Loaded image:") {
            out.push(LoadedRef::Name(name.trim().to_string()));
        }
    }
    if out.is_empty() {
        bail!("docker load reported no image");
    }
    Ok(out)
}

/// True if `docker image inspect` stderr says that the image does not
/// exist (Docker 29: `Error response from daemon: No such image: <ref>`;
/// some clients print `Error: No such image: <ref>`).
fn is_no_such_image(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr).contains("No such image")
}

/// Checks a Docker image or container ID of the form `sha256:<64 hex>`.
pub fn check_sha256_id(id: &str) -> anyhow::Result<()> {
    vopenshell_protocol::deploy::parse_sha256_ref(id)
        .map(|_| ())
        .map_err(|_| anyhow!("unexpected image ID format: {id:?}"))
}

impl DockerCli {
    /// A wrapper for `bin`.
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    fn cmd(&self) -> Cmd {
        Cmd::new(&self.bin).timeout(Duration::from_secs(60))
    }

    /// IDs of all containers (`docker ps -aq --no-trunc`), optionally
    /// filtered by `label=value` pairs.
    pub async fn container_ids(&self, labels: &[(&str, &str)]) -> anyhow::Result<Vec<String>> {
        let mut cmd = self.cmd().args(["ps", "-a", "-q", "--no-trunc"]);
        for (k, v) in labels {
            cmd = cmd.arg("--filter").arg(format!("label={k}={v}"));
        }
        let out = cmd.run_checked(true).await?;
        Ok(vopenshell_protocol::live::parse_container_ids(
            out.stdout_str()?,
        )?)
    }

    /// The container IDs a full `docker ps` argument list prints (for
    /// example one of `vopenshell_protocol::LiveScope::ps_commands`). The
    /// arguments must start with `ps` and ask for full IDs only.
    pub async fn container_ids_with(&self, args: &[String]) -> anyhow::Result<Vec<String>> {
        if args.first().map(String::as_str) != Some("ps")
            || !args.iter().any(|a| a == "-q")
            || !args.iter().any(|a| a == "--no-trunc")
        {
            bail!("not a docker ps listing of full container IDs");
        }
        let out = self.cmd().args(args).run_checked(true).await?;
        Ok(vopenshell_protocol::live::parse_container_ids(
            out.stdout_str()?,
        )?)
    }

    /// `docker container inspect` of `ids` (empty input gives an empty list).
    pub async fn inspect_containers(&self, ids: &[String]) -> anyhow::Result<Vec<Value>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let out = self
            .cmd()
            .args(["container", "inspect"])
            .args(ids)
            .run_checked(true)
            .await?;
        let v: Value = serde_json::from_slice(&out.stdout).context("docker inspect JSON")?;
        let arr = v
            .as_array()
            .ok_or_else(|| anyhow!("docker inspect did not return an array"))?;
        if arr.len() != ids.len() {
            bail!(
                "docker inspect returned {} objects for {} IDs",
                arr.len(),
                ids.len()
            );
        }
        Ok(arr.clone())
    }

    /// `docker image inspect <reference>`.
    pub async fn image_inspect(&self, reference: &str) -> anyhow::Result<Value> {
        let out = self
            .cmd()
            .args(["image", "inspect", "--", reference])
            .run_checked(true)
            .await?;
        let v: Value = serde_json::from_slice(&out.stdout).context("docker image inspect JSON")?;
        match v.as_array().map(Vec::as_slice) {
            Some([one]) => Ok(one.clone()),
            _ => bail!("docker image inspect {reference}: expected one object"),
        }
    }

    /// The immutable ID of an image reference.
    pub async fn image_id(&self, reference: &str) -> anyhow::Result<String> {
        let v = self.image_inspect(reference).await?;
        let id = v
            .get("Id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("image {reference} has no Id"))?;
        check_sha256_id(id)?;
        Ok(id.to_string())
    }

    /// Like [`Self::image_id`], but `None` when Docker reports that the
    /// image does not exist. Any other failure (daemon unreachable,
    /// timeout, malformed output) is an error, so a failed lookup is never
    /// mistaken for a missing image.
    pub async fn image_id_opt(&self, reference: &str) -> anyhow::Result<Option<String>> {
        let out = self
            .cmd()
            .args(["image", "inspect", "--format", "{{.Id}}", "--", reference])
            .output()
            .await?;
        if !out.success {
            if is_no_such_image(&out.stderr) {
                return Ok(None);
            }
            bail!(
                "docker image inspect {reference} failed (exit {:?}): {}",
                out.code,
                out.stderr_excerpt()
            );
        }
        let id = out.stdout_str()?.trim();
        check_sha256_id(id)?;
        Ok(Some(id.to_string()))
    }

    /// `docker load` reading the image tar from `tar` on stdin (the caller
    /// passes an already open, unlinked file, so nothing can swap the bytes
    /// by path after they were hashed); returns the parsed output lines.
    /// The error carries no `docker` stderr (it may name the image).
    pub async fn load(&self, tar: std::fs::File) -> anyhow::Result<Vec<LoadedRef>> {
        let out = Cmd::new(&self.bin)
            .timeout(Duration::from_secs(900))
            .arg("load")
            .stdin_file(tar)
            .run_checked(false)
            .await?;
        parse_load_output(out.stdout_str()?)
    }

    /// `docker tag <source> <target>`.
    pub async fn tag(&self, source: &str, target: &str) -> anyhow::Result<()> {
        self.cmd()
            .args(["tag", source, target])
            .run_checked(true)
            .await?;
        Ok(())
    }
}

/// A string field of a JSON object path, or an error.
pub fn json_str<'a>(v: &'a Value, path: &[&str]) -> anyhow::Result<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .ok_or_else(|| anyhow!("missing field {}", path.join(".")))?;
    }
    cur.as_str()
        .ok_or_else(|| anyhow!("field {} is not a string", path.join(".")))
}

/// A boolean field of a JSON object path, or an error.
pub fn json_bool(v: &Value, path: &[&str]) -> anyhow::Result<bool> {
    let mut cur = v;
    for p in path {
        cur = cur
            .get(*p)
            .ok_or_else(|| anyhow!("missing field {}", path.join(".")))?;
    }
    cur.as_bool()
        .ok_or_else(|| anyhow!("field {} is not a boolean", path.join(".")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TempDir, write_script};

    #[test]
    fn load_output_parsing() {
        let refs = parse_load_output(
            "Loaded image: demo:1\nLoaded image ID: sha256:abc\nsomething else\n",
        )
        .unwrap();
        assert_eq!(
            refs,
            vec![
                LoadedRef::Name("demo:1".into()),
                LoadedRef::Id("sha256:abc".into())
            ]
        );
        assert!(parse_load_output("nothing\n").is_err());
        assert!(check_sha256_id(&format!("sha256:{}", "a".repeat(64))).is_ok());
        assert!(check_sha256_id("sha256:ABC").is_err());
    }

    #[tokio::test]
    async fn cli_wrappers_with_fake_docker() {
        let tmp = TempDir::new("docker");
        let id1 = "a".repeat(64);
        let id2 = "b".repeat(64);
        let bin = write_script(
            tmp.path(),
            "docker",
            &format!(
                r#"case "$1" in
  ps) echo {id2}; echo {id1} ;;
  container) echo '[{{"Id":"{id1}"}},{{"Id":"{id2}"}}]' ;;
  image)
    if [ "$3" = "--format" ]; then
      case "$6" in
        missing) echo "Error: No such image: missing" >&2; exit 1 ;;
        broken) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;;
        *) echo sha256:{id1} ;;
      esac
    else echo '[{{"Id":"sha256:{id1}"}}]'; fi ;;
  *) exit 1 ;;
esac"#
            ),
        );
        let d = DockerCli::new(bin);
        let ids = d.container_ids(&[("k", "v")]).await.unwrap();
        assert_eq!(ids, vec![id1.clone(), id2.clone()]);
        assert_eq!(d.inspect_containers(&ids).await.unwrap().len(), 2);
        assert!(d.inspect_containers(&ids[..1]).await.is_err());
        assert_eq!(d.image_id("x").await.unwrap(), format!("sha256:{id1}"));
        assert_eq!(
            d.image_id_opt("x").await.unwrap(),
            Some(format!("sha256:{id1}"))
        );
        // Only "No such image" means absent; any other failure is an error.
        assert_eq!(d.image_id_opt("missing").await.unwrap(), None);
        let e = d.image_id_opt("broken").await.unwrap_err();
        assert!(e.to_string().contains("Cannot connect"), "{e}");
        assert!(d.tag("a", "b").await.is_err());
    }
}
