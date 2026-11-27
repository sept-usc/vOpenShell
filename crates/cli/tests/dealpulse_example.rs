// SPDX-License-Identifier: Apache-2.0
//
// examples/dealpulse passes the client's own checks before anything is
// signed (`DeployPlan::check_local`: the request rules, vOpenShell's policy
// rules, upstream OpenShell's sandbox-create rules and the Landlock path
// rules), both as committed (placeholder bucket) and with a bucket name
// filled in as the README describes.

use std::path::Path;

#[test]
fn dealpulse_example_passes_local_checks() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tmp = std::env::temp_dir().join(format!("vos-dealpulse-example-{}", std::process::id()));
    for bucket in ["REPLACE_ME_BUCKET", "my-project-dealpulse-public"] {
        // deploy.toml names the tar as ../../out/images/dealpulse-vos1.tar.
        let root = tmp.join(bucket);
        let dir = root.join("examples/dealpulse");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(root.join("out/images")).unwrap();
        std::fs::write(root.join("out/images/dealpulse-vos1.tar"), b"tar").unwrap();
        for f in ["deploy.toml", "policy.yaml"] {
            let text = std::fs::read_to_string(repo.join("examples/dealpulse").join(f)).unwrap();
            std::fs::write(dir.join(f), text.replace("REPLACE_ME_BUCKET", bucket)).unwrap();
        }
        let cfg = vopenshell_cli::config::DeployConfig::load(&dir.join("deploy.toml")).unwrap();
        let plan = cfg.to_plan(None, &[7u8; 32]).unwrap();
        plan.check_local().unwrap();
        // The image's working directory is /sandbox (Dockerfile.vos); /app
        // stays read-only.
        let yaml = std::fs::read_to_string(dir.join("policy.yaml")).unwrap();
        let facts = vopenshell_policy_check::check_landlock(&yaml, true, Some("/sandbox")).unwrap();
        assert!(facts.include_workdir);
        assert_eq!(facts.read_write, ["/sandbox", "/tmp", "/dev/null"]);
        assert!(facts.read_only.contains(&"/app".to_string()));
    }
    std::fs::remove_dir_all(&tmp).unwrap();
}
