// SPDX-License-Identifier: Apache-2.0

//! `vopenshell call`: verify at stage deployed, then call one route of the
//! sandbox's agent at `/agent/<sandbox>[--<service>]/<path>` over the
//! attested channel. The response body is written to stdout as it arrives
//! (`--json` reads it whole first, at most 16 MiB). On a terminal its
//! control characters are shown escaped ([`TerminalText`]), so the agent
//! cannot rewrite the verification summary printed before it; redirected
//! or piped, stdout gets the bytes as they are.
//!
//! [`TerminalText`]: crate::output::TerminalText

use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use vopenshell_client::bytes::Bytes;
use vopenshell_client::call::{
    AgentCall, CallBody, CallTimeout, MAX_AGENT_RESPONSE_BYTES, call_auth, check_target, start_call,
};
use vopenshell_client::keys::SigningKey;
use vopenshell_protocol::AccessMode;
use vopenshell_protocol::endpoint_api::AGENT_PREFIX;
use vopenshell_verifier::Stage;

use crate::output::{
    TerminalText, clean, print_json, render_call_summary, render_session, render_tree, session_json,
};
use crate::{
    Ctx, EXIT_AGENT_STATUS, ExpectArgs, TrustArgs, exit_for, policy_expectation_note,
    verify_options,
};

/// Maximum request body read from stdin (`--data @-`), which is held in
/// memory to be hashed before it is sent; a file (`--data @FILE`) is
/// streamed instead, within the route's limit.
const MAX_STDIN_BYTES: u64 = 64 * 1024 * 1024;

/// Arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct CallArgs {
    /// Endpoint: `https://HOST[:PORT]` or `HOST[:PORT]` (default port 443).
    #[arg(long, value_name = "URL")]
    pub endpoint: String,
    /// Expected owner public key (base64 or file). Defaults to the public
    /// key of `--owner-key`; required with `--caller-key`.
    #[arg(long, value_name = "KEY")]
    pub owner_pub: Option<String>,
    /// Owner private key, to sign calls: in restricted mode only if the
    /// deployment lists the owner key as a caller. In public access mode it
    /// is not used (calls are not signed).
    #[arg(long, value_name = "FILE", conflicts_with = "caller_key")]
    pub owner_key: Option<PathBuf>,
    /// Caller private key (restricted access mode), to sign calls as a
    /// listed caller; the call names the key in `x-vos-key`. Needs
    /// `--owner-pub`.
    #[arg(long, value_name = "FILE", requires = "owner_pub")]
    pub caller_key: Option<PathBuf>,
    /// Trust inputs.
    #[command(flatten)]
    pub trust: TrustArgs,
    /// Expectations.
    #[command(flatten)]
    pub expect: ExpectArgs,
    /// Reuse a verification of this endpoint saved by an earlier command
    /// for at most SECS seconds (0, the default: verify every time). The
    /// saved evidence is appraised again with today's inputs over a
    /// connection pinned to the key it binds; after a reboot the pinned
    /// connection fails and the command verifies afresh. A FAULT or a
    /// change outside the machine (a raised TCB minimum, a withdrawn
    /// release) is seen only once the saved PASS is older than SECS; a 503
    /// answer forgets it.
    #[arg(long, value_name = "SECS", default_value_t = 0)]
    pub reuse_verification: u64,
    /// HTTP method.
    pub method: String,
    /// Request target `/agent/<sandbox>[--<service>]/<path>[?query]`: the
    /// sandbox and route to call and the path its agent sees.
    pub path: String,
    /// Request body; `@FILE` streams a file (hashed first, and again while
    /// it is sent), `@-` reads stdin (at most 64 MiB).
    #[arg(long, short = 'd', value_name = "DATA")]
    pub data: Option<String>,
    /// Extra request header `NAME: VALUE` (repeatable).
    #[arg(long = "header", short = 'H', value_name = "HEADER")]
    pub headers: Vec<String>,
    /// Print the response status and headers before the body.
    #[arg(long, short = 'i')]
    pub include: bool,
    /// Seconds the whole call may take once it is sent, the response body
    /// included: 1 to 3600, the endpoint's own limit for one call
    /// (default 300).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<CallTimeout>,
}

/// Checks the agent path: `/agent/<sandbox>[--<service>][/<path>][?query]`.
/// The route is part of the signed path, so a call is bound to one route.
pub fn agent_path(p: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        p.starts_with(AGENT_PREFIX),
        "PATH must be {AGENT_PREFIX}<sandbox>/<path> (got {p:?})"
    );
    Ok(p.to_string())
}

fn read_data(d: &str) -> anyhow::Result<CallBody> {
    match d.strip_prefix('@') {
        Some("-") => {
            let mut buf = Vec::new();
            std::io::stdin()
                .take(MAX_STDIN_BYTES + 1)
                .read_to_end(&mut buf)?;
            anyhow::ensure!(
                buf.len() as u64 <= MAX_STDIN_BYTES,
                "stdin body exceeds {MAX_STDIN_BYTES} bytes; send a file with --data @FILE"
            );
            Ok(CallBody::Bytes(Bytes::from(buf)))
        }
        Some(path) => CallBody::file(std::path::Path::new(path)),
        None => Ok(CallBody::Bytes(Bytes::from(d.as_bytes().to_vec()))),
    }
}

fn parse_header(h: &str) -> anyhow::Result<(String, String)> {
    let (k, v) = h
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("header must be NAME: VALUE (got {h:?})"))?;
    let k = k.trim();
    vopenshell_client::http::HeaderName::from_bytes(k.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid header name {k:?}"))?;
    Ok((k.to_string(), v.trim().to_string()))
}

/// The keys of a command that talks to agents: the expected owner key,
/// and the key that signs (the owner's or a caller's), if any.
#[derive(Debug)]
pub struct AgentKeys {
    /// The expected owner public key.
    pub owner: [u8; 32],
    /// The signing key.
    pub key: Option<SigningKey>,
}

impl AgentKeys {
    /// Loads the keys of `--owner-pub`, `--owner-key` and `--caller-key`.
    pub fn load(
        owner_pub: Option<&str>,
        owner_key: Option<&std::path::Path>,
        caller_key: Option<&std::path::Path>,
    ) -> anyhow::Result<Self> {
        let owner_key = owner_key
            .map(vopenshell_client::keys::load_signing_key)
            .transpose()?;
        let caller_key = caller_key
            .map(vopenshell_client::keys::load_signing_key)
            .transpose()?;
        let owner = match (owner_pub, &owner_key) {
            (Some(p), Some(k)) => {
                let p = vopenshell_client::keys::parse_public_key(p)?;
                anyhow::ensure!(
                    p == k.verifying_key().to_bytes(),
                    "--owner-pub and --owner-key do not match"
                );
                p
            }
            (Some(p), None) => vopenshell_client::keys::parse_public_key(p)?,
            (None, Some(k)) => k.verifying_key().to_bytes(),
            (None, None) => anyhow::bail!("give --owner-pub (expected owner) or --owner-key"),
        };
        Ok(Self {
            owner,
            key: owner_key.or(caller_key),
        })
    }

    /// Refuses, before anything is fetched, an expected access mode that
    /// needs a signature when no key is given; notes what a key does in
    /// public mode.
    pub fn check_access(&self, expect: &ExpectArgs) -> anyhow::Result<()> {
        match (expect.access()?, &self.key) {
            (Some(AccessMode::Restricted), None) => anyhow::bail!(
                "restricted access: agent calls must be signed with a listed caller key; give --caller-key (or --owner-key if the deployment lists the owner)"
            ),
            (Some(AccessMode::Public), Some(key)) => eprintln!("{}", public_key_note(self, key)),
            _ => {}
        }
        Ok(())
    }

    /// Verifies `endpoint` at stage deployed; the verifier checks that the
    /// access mode accepts the signing key (claim access.callers).
    pub async fn verify(
        &self,
        endpoint: &str,
        trust: &TrustArgs,
        expect: &ExpectArgs,
        reuse_secs: u64,
        ctx: &Ctx,
    ) -> anyhow::Result<(
        vopenshell_client::VerifyOptions,
        vopenshell_client::VerifiedSession,
    )> {
        let state = ctx.state()?;
        let mut opts = verify_options(endpoint, self.owner, trust, expect, Stage::Deployed)?;
        opts.policy.caller_pubkey = self.key.as_ref().map(|k| k.verifying_key().to_bytes());
        let session = vopenshell_client::verify_endpoint_reusing(&opts, &state, reuse_secs).await?;
        Ok((opts, session))
    }
}

/// What a key given in public access mode does: nothing, calls are not
/// signed (the owner key no more than a caller key).
fn public_key_note(keys: &AgentKeys, key: &SigningKey) -> &'static str {
    if key.verifying_key().to_bytes() == keys.owner {
        "note: public access: calls are not signed; the owner key is not used"
    } else {
        "note: public access: calls are not signed; the caller key is not used"
    }
}

/// Prints why nothing was sent on a session that did not pass and returns
/// the verdict's exit code; `None` if it passed.
pub fn refuse_unverified(
    session: &vopenshell_client::VerifiedSession,
    expect: &ExpectArgs,
    what: &str,
    ctx: &Ctx,
) -> anyhow::Result<Option<ExitCode>> {
    if session.passed() {
        return Ok(None);
    }
    let warnings: Vec<String> = policy_expectation_note(session.access, expect)
        .into_iter()
        .collect();
    if ctx.json {
        print_json(&serde_json::json!({
            "called": false,
            "verification": session_json(session),
            "warnings": warnings,
        }))?;
    } else {
        eprint!(
            "{}",
            render_tree(&session.tree, Some("deployed"), &ctx.style)
        );
        eprint!("{}", render_session(session, &ctx.style));
        // A FAIL can also come from a local input, such as a caller key
        // the boot does not accept (claim access.callers).
        eprintln!("{what}: not sent, verification did not pass (see the claims above)");
    }
    Ok(Some(exit_for(session.tree.verdict)))
}

/// Verifies at stage deployed, then sends the call on the attested channel
/// and prints the response body.
pub async fn run(args: CallArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let keys = AgentKeys::load(
        args.owner_pub.as_deref(),
        args.owner_key.as_deref(),
        args.caller_key.as_deref(),
    )?;
    let mut call = AgentCall {
        method: args.method.to_ascii_uppercase(),
        path: agent_path(&args.path)?,
        body: match &args.data {
            Some(d) => read_data(d)?,
            None => CallBody::Bytes(Bytes::new()),
        },
        headers: args
            .headers
            .iter()
            .map(|h| parse_header(h))
            .collect::<anyhow::Result<_>>()?,
    };
    vopenshell_client::call::validate_call(&call)?;
    keys.check_access(&args.expect)?;
    let (opts, mut session) = keys
        .verify(
            &args.endpoint,
            &args.trust,
            &args.expect,
            args.reuse_verification,
            ctx,
        )
        .await?;
    let reused = session
        .notes
        .iter()
        .any(|n| n.starts_with("verification reused"));
    if session.verified_tracker().is_ok() {
        // Per-caller isolation: the deployment's sandbox name stands for
        // the caller key's own sandbox (before the call is signed).
        let (path, rewritten) = vopenshell_client::call::resolve_agent_path(&session, &call.path)?;
        if rewritten && !ctx.json {
            eprintln!(
                "note: {} -> {path}: your key's own sandbox on this boot",
                call.path
            );
        }
        call.path = path;
    }
    let mut status = None;
    let code = call_and_print(
        &args,
        &mut session,
        &call,
        keys.key.as_ref(),
        &mut status,
        ctx,
    )
    .await;
    if status == Some(503) {
        forget_after_503(&opts.endpoint, reused, ctx);
    }
    code
}

/// After a 503 answer: a closed deployment answers 503 once it has a FAULT,
/// so the saved verification of `endpoint` is forgotten and the next
/// command verifies afresh. With or without `--reuse-verification`: a PASS
/// an earlier command saved would otherwise still be reused by a later one.
/// `reused` (this command reused the saved verification) only adds a note.
pub fn forget_after_503(endpoint: &vopenshell_client::Endpoint, reused: bool, ctx: &Ctx) {
    let forgotten = ctx
        .state()
        .and_then(|state| vopenshell_client::forget_verification(&state, endpoint));
    if let Err(e) = forgotten {
        eprintln!("note: saved verification not removed: {e:#}");
    } else if reused && !ctx.json {
        eprintln!("note: 503 on a reused verification; the next command verifies afresh");
    }
}

/// Sends the call if the session passed and prints the outcome.
async fn call_and_print(
    args: &CallArgs,
    session: &mut vopenshell_client::VerifiedSession,
    call: &AgentCall,
    key: Option<&SigningKey>,
    status: &mut Option<u16>,
    ctx: &Ctx,
) -> anyhow::Result<ExitCode> {
    if let Some(code) = refuse_unverified(session, &args.expect, "call", ctx)? {
        return Ok(code);
    }
    // Bind the call, its summary and the policy note to the target route,
    // and decide the authentication from the verified ledger, before
    // anything is sent.
    let target = check_target(session, call)?;
    let sandbox = target.sandbox.clone();
    let warnings: Vec<String> = policy_expectation_note(session.access, &args.expect)
        .into_iter()
        .collect();
    let auth = call_auth(session.verified_tracker()?, key);
    if !ctx.json {
        let auth_text = match &auth {
            Ok(a) => a.to_string(),
            Err(e) => format!("not sent: {e:#}"),
        };
        eprint!(
            "{}",
            render_call_summary(session, &sandbox, &auth_text, &ctx.style)
        );
        for note in &warnings {
            eprintln!("{note}");
        }
    }
    let auth = auth.map_err(|e| anyhow::anyhow!("not sent: {e:#}"))?;
    let timeout = args.timeout.unwrap_or_default();
    let resp = start_call(session, call, key, timeout).await?;
    *status = Some(resp.status.as_u16());
    let answer = Answer {
        sandbox: &sandbox,
        auth: &auth,
        warnings: &warnings,
    };
    print_response(args, session, resp, &answer, ctx).await
}

/// What `call --json` prints with the response.
struct Answer<'a> {
    sandbox: &'a str,
    auth: &'a vopenshell_client::call::CallAuth,
    warnings: &'a [String],
}

/// Prints the response of a sent call.
async fn print_response(
    args: &CallArgs,
    session: &vopenshell_client::VerifiedSession,
    mut resp: vopenshell_client::call::CallResponse,
    answer: &Answer<'_>,
    ctx: &Ctx,
) -> anyhow::Result<ExitCode> {
    let status = resp.status;
    let ok = status.is_success();
    if ctx.json {
        let headers: serde_json::Map<String, serde_json::Value> = resp
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    serde_json::Value::String(String::from_utf8_lossy(v.as_bytes()).into_owned()),
                )
            })
            .collect();
        let buffered = resp.collect(MAX_AGENT_RESPONSE_BYTES).await?;
        let body = match std::str::from_utf8(&buffered.body) {
            Ok(s) => serde_json::json!({ "body": s }),
            Err(_) => serde_json::json!({
                "body_b64": vopenshell_protocol::bytes::b64_encode(&buffered.body)
            }),
        };
        print_json(&serde_json::json!({
            "called": true,
            "sandbox": answer.sandbox,
            "auth": answer.auth.to_string(),
            "verification": session_json(session),
            "warnings": answer.warnings,
            "response": {
                "status": status.as_u16(),
                "headers": headers,
                "content": body,
            }
        }))?;
    } else {
        let mut out = std::io::stdout().lock();
        if args.include {
            writeln!(out, "HTTP/1.1 {status}")?;
            for (k, v) in &resp.headers {
                writeln!(
                    out,
                    "{k}: {}",
                    clean(&String::from_utf8_lossy(v.as_bytes()))
                )?;
            }
            writeln!(out)?;
            out.flush()?;
        }
        // On a terminal the body is shown escaped, so it cannot rewrite
        // the summary on stderr above it.
        let mut terminal = out.is_terminal().then(TerminalText::default);
        drop(out);
        // Each part as it arrives.
        while let Some(chunk) = resp.next_chunk().await? {
            let mut out = std::io::stdout().lock();
            match terminal.as_mut() {
                Some(t) => out.write_all(t.push(&chunk).as_bytes())?,
                None => out.write_all(&chunk)?,
            }
            out.flush()?;
        }
        if let Some(t) = terminal.as_mut() {
            let mut out = std::io::stdout().lock();
            out.write_all(t.finish().as_bytes())?;
            out.flush()?;
        }
        if !ok {
            eprintln!("call: the agent answered {status}");
        }
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_AGENT_STATUS)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a 503 forgot the saved verification only when the
    /// command itself had `--reuse-verification`, so a PASS saved by an
    /// earlier command survived a 503 to a call without the option and was
    /// reused by the next call with it.
    #[test]
    fn a_503_forgets_the_saved_verification() {
        let dir = std::env::temp_dir().join(format!("vos-cli-503-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ctx = Ctx {
            json: true,
            state_dir: Some(dir.clone()),
            style: crate::output::Style::plain(),
        };
        let endpoint = vopenshell_client::Endpoint::parse("vm.example:8443").unwrap();
        let other = vopenshell_client::Endpoint::parse("other.example:8443").unwrap();
        let state = ctx.state().unwrap();
        state
            .save_verification(&endpoint.authority(), b"saved")
            .unwrap();
        state
            .save_verification(&other.authority(), b"saved")
            .unwrap();
        forget_after_503(&endpoint, false, &ctx);
        assert!(
            state
                .load_verification(&endpoint.authority())
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .load_verification(&other.authority())
                .unwrap()
                .is_some()
        );
        // Nothing saved: nothing to do.
        forget_after_503(&endpoint, true, &ctx);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paths_and_headers() {
        assert_eq!(agent_path("/agent/demo/x").unwrap(), "/agent/demo/x");
        assert_eq!(agent_path("/agent/demo").unwrap(), "/agent/demo");
        assert_eq!(
            agent_path("/agent/demo--api/x").unwrap(),
            "/agent/demo--api/x"
        );
        // The sandbox must be named: no prefixing of bare paths any more.
        for bad in ["/", "/run?q=1", "/agent", "run"] {
            assert!(agent_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_header("Content-Type: application/json").unwrap(),
            ("Content-Type".to_string(), "application/json".to_string())
        );
        assert!(parse_header("no colon").is_err());
        assert!(parse_header("bad name: x").is_err());
        assert_eq!(
            read_data("plain").unwrap(),
            CallBody::Bytes(Bytes::from_static(b"plain"))
        );
        assert!(read_data("@/nonexistent/file").is_err());
        // A file is hashed, not read into the call.
        let dir = std::env::temp_dir().join(format!("vos-cli-data-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("body.bin");
        std::fs::write(&f, b"file body").unwrap();
        match read_data(&format!("@{}", f.display())).unwrap() {
            CallBody::File(fb) => {
                assert_eq!(fb.len, 9);
                assert_eq!(fb.sha256, vopenshell_protocol::sha256(b"file body"));
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_mode_notes_what_a_key_does() {
        let owner = SigningKey::from_bytes(&[1; 32]);
        let caller = SigningKey::from_bytes(&[2; 32]);
        let keys = AgentKeys {
            owner: owner.verifying_key().to_bytes(),
            key: Some(owner.clone()),
        };
        // The owner key is not used either.
        let note = public_key_note(&keys, &owner);
        assert!(note.contains("the owner key is not used"), "{note}");
        // A caller key is not used.
        let note = public_key_note(&keys, &caller);
        assert!(note.contains("the caller key is not used"), "{note}");
    }
}
