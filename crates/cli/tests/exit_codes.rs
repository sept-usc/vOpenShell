// SPDX-License-Identifier: Apache-2.0

//! Exit codes of the `vopenshell` binary for command-line errors: usage
//! errors exit 3 (2 means NOT_READY), `--help` and `--version` exit 0.

use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vopenshell"))
        .args(args)
        .env(
            "VOPENSHELL_HOME",
            std::env::temp_dir().join("vos-cli-exit-codes"),
        )
        .output()
        .expect("run vopenshell");
    (
        out.status.code().expect("exit code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn usage_errors_exit_3() {
    let (code, _, err) = run(&["verify", "--endpoint", "h"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("--owner-pub"), "{err}");
    let (code, _, _) = run(&["no-such-command"]);
    assert_eq!(code, 3);
    let (code, _, _) = run(&[]);
    assert_eq!(code, 3);
    // A call timeout of 0 or over the endpoint's 3600 s, refused before
    // anything is read or sent.
    for (t, why) in [("0", "at least 1 second"), ("3601", "at most 3600 seconds")] {
        let (code, _, err) = run(&[
            "call",
            "--endpoint",
            "127.0.0.1:1",
            "--manifest",
            "/nonexistent/m.json",
            "--owner-pub",
            "AAAA",
            "--timeout",
            t,
            "GET",
            "/agent/demo/",
        ]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("--timeout") && err.contains(why), "{err}");
    }
}

#[test]
fn help_and_version_exit_0() {
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("Exit codes"), "{out}");
    let (code, out, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("vopenshell "), "{out}");
}
