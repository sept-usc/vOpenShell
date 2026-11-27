// SPDX-License-Identifier: Apache-2.0

//! `vopenshell session` and `vopenshell term`: verify at stage deployed, then
//! open a WebSocket session (design D.10) on a route declared with
//! `websocket`, over the attested channel.
//!
//! - `session` connects it to stdin and stdout: each stdin line becomes a
//!   text message and each text message is written as a line; binary
//!   messages are written as they are. On a terminal both are shown with
//!   their control characters escaped ([`TerminalText`], as `call` shows a
//!   body), so the agent cannot rewrite the verification summary printed
//!   before them; redirected or piped, stdout gets the bytes as they are.
//!   A line must be UTF-8 and at most [`MAX_MESSAGE_BYTES`] long (the
//!   largest message; a longer one is an error, read no further than
//!   that). With `--binary`, stdin's bytes go as binary messages. The
//!   end of stdin sends a Close; the command ends when the session closes.
//! - `term` needs a sandbox its owner declared interactive and a terminal
//!   on stdin: the terminal is put in raw mode (and restored on exit),
//!   keystrokes go as binary messages, the remote output is written as it
//!   arrives, and the window size is sent at the start and on every
//!   SIGWINCH as `{"type":"resize","cols":N,"rows":N}`, each N clamped to
//!   1..=1000 (a wider or taller window is reported as 1000).
//!
//! In restricted mode a session is authorized once, by the signature of a
//! listed caller key on its upgrade (the owner key only if listed); in
//! public mode nothing authorizes it (no signature is sent).
//!
//! [`TerminalText`]: crate::output::TerminalText

use std::io::{IsTerminal as _, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use futures_util::{SinkExt as _, StreamExt as _};
use vopenshell_client::bytes::Bytes;
use vopenshell_client::call::CallAuth;
use vopenshell_client::session::{
    MAX_MESSAGE_BYTES, OPEN_TIMEOUT, SessionKind, SessionRefused, WsStream, open_session,
    resize_message,
};
use vopenshell_client::tokio_tungstenite::tungstenite::Message;
use vopenshell_client::tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::commands::call::{AgentKeys, agent_path, forget_after_503, refuse_unverified};
use crate::output::{TerminalText, clean, render_call_summary};
use crate::{Ctx, ExpectArgs, TrustArgs, policy_expectation_note};

/// How long `session` waits for the agent's answer to its Close.
const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Arguments of `session` and `term`.
#[derive(Debug, Clone, clap::Args)]
pub struct SessionArgs {
    /// Endpoint: `https://HOST[:PORT]` or `HOST[:PORT]` (default port 443).
    #[arg(long, value_name = "URL")]
    pub endpoint: String,
    /// Expected owner public key (base64 or file). Defaults to the public
    /// key of `--owner-key`; required with `--caller-key`.
    #[arg(long, value_name = "KEY")]
    pub owner_pub: Option<String>,
    /// Owner private key, to sign the upgrade: in restricted mode only if
    /// the deployment lists the owner key as a caller. In public access mode
    /// it is not used (upgrades are not signed).
    #[arg(long, value_name = "FILE", conflicts_with = "caller_key")]
    pub owner_key: Option<PathBuf>,
    /// Caller private key (restricted access mode); needs `--owner-pub`.
    #[arg(long, value_name = "FILE", requires = "owner_pub")]
    pub caller_key: Option<PathBuf>,
    /// Trust inputs.
    #[command(flatten)]
    pub trust: TrustArgs,
    /// Expectations.
    #[command(flatten)]
    pub expect: ExpectArgs,
    /// Reuse a saved verification of this endpoint for at most SECS
    /// seconds (0, the default: verify every time); see `call
    /// --reuse-verification`.
    #[arg(long, value_name = "SECS", default_value_t = 0)]
    pub reuse_verification: u64,
    /// Target `/agent/<sandbox>[--<service>]/<path>[?query]`: a route
    /// declared with `websocket`, and the path its agent sees.
    pub target: String,
}

/// `vopenshell session` arguments.
#[derive(Debug, Clone, clap::Args)]
pub struct SessionCmd {
    /// The session.
    #[command(flatten)]
    pub session: SessionArgs,
    /// Send stdin's bytes as binary messages (instead of one text message
    /// per line).
    #[arg(long)]
    pub binary: bool,
}

/// Input from stdin, read on a thread of its own (an interactive stdin
/// must not hold up the runtime's shutdown).
enum Input {
    Line(String),
    Bytes(Vec<u8>),
    /// A line that cannot be sent (too long, not UTF-8), or a failed read.
    Failed(String),
    End,
}

/// Reads one line of at most `max` bytes from `r`, without its newline
/// (and a `\r` before it); `None` at the end of input. A longer line is an
/// error once `max` bytes and its end are read, never held whole, and so
/// is a line that is not UTF-8.
fn read_line_bounded<R: std::io::BufRead>(
    r: &mut R,
    max: usize,
) -> std::io::Result<Option<String>> {
    use std::io::{BufRead as _, Read as _};
    let mut line = Vec::new();
    // Room for the line and a CRLF.
    let n = r
        .by_ref()
        .take(max as u64 + 2)
        .read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
    if line.len() > max {
        return Err(invalid(format!(
            "a line of standard input is longer than {max} bytes, the largest message of a session; send it with --binary"
        )));
    }
    String::from_utf8(line).map(Some).map_err(|_| {
        invalid("a line of standard input is not UTF-8; send bytes with --binary".to_string())
    })
}

/// Starts the stdin reader: lines (without their newline), or raw chunks.
fn read_stdin(raw: bool) -> tokio::sync::mpsc::Receiver<Input> {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    std::thread::spawn(move || {
        use std::io::Read as _;
        let stdin = std::io::stdin();
        let mut stdin = stdin.lock();
        loop {
            let item = if raw {
                let mut buf = vec![0u8; 16 * 1024];
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => Input::End,
                    Ok(n) => {
                        buf.truncate(n);
                        Input::Bytes(buf)
                    }
                }
            } else {
                match read_line_bounded(&mut stdin, MAX_MESSAGE_BYTES) {
                    Ok(None) => Input::End,
                    Ok(Some(line)) => Input::Line(line),
                    Err(e) => Input::Failed(e.to_string()),
                }
            };
            let end = matches!(item, Input::End | Input::Failed(_));
            if tx.blocking_send(item).is_err() || end {
                return;
            }
        }
    });
    rx
}

/// The line that says what the session is connected to and how it is
/// authorized (design D.10): once, by the signature on its upgrade, or in
/// public mode not at all.
fn connected_note(what: &str, path: &str, kind: SessionKind, auth: &CallAuth) -> String {
    let how = match auth {
        CallAuth::Owner | CallAuth::Caller(_) => {
            "the session is authorized once, by the signature on its upgrade"
        }
        CallAuth::Unsigned => {
            "the session is not authenticated (public access); the endpoint was verified once, at its start"
        }
    };
    let interactive = if kind == SessionKind::Terminal {
        " (the sandbox's owner declared it interactive)"
    } else {
        ""
    };
    format!("{what}: connected to {path}; {how}{interactive}")
}

/// The line `session` prints when the agent closes the session with a
/// code other than Normal. The reason is the agent's text (up to 123
/// bytes of UTF-8), so it is escaped: it could otherwise move the cursor
/// and rewrite the verification summary on the terminal, also when stdout
/// is redirected and only stderr reaches the terminal.
fn agent_close_note(code: CloseCode, reason: &str) -> String {
    format!("session: closed by the agent ({code}: {})", clean(reason))
}

/// Writes an agent's bytes to `out`: as they are, or escaped for a
/// terminal when `terminal` is given (a character split between two
/// messages waits for the second).
fn write_agent<W: Write>(
    out: &mut W,
    terminal: Option<&mut TerminalText>,
    bytes: &[u8],
) -> std::io::Result<()> {
    match terminal {
        Some(t) => out.write_all(t.push(bytes).as_bytes()),
        None => out.write_all(bytes),
    }
}

/// Verifies, opens the session and prints the summary; `Err(code)` when
/// verification did not pass.
async fn open(
    args: &SessionArgs,
    kind: SessionKind,
    what: &str,
    ctx: &Ctx,
) -> anyhow::Result<Result<WsStream, ExitCode>> {
    let mut path = agent_path(&args.target)?;
    vopenshell_client::call::validate_agent_path(&path)?;
    let keys = AgentKeys::load(
        args.owner_pub.as_deref(),
        args.owner_key.as_deref(),
        args.caller_key.as_deref(),
    )?;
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
    if let Some(code) = refuse_unverified(&session, &args.expect, what, ctx)? {
        return Ok(Err(code));
    }
    let auth = vopenshell_client::call::call_auth(session.verified_tracker()?, keys.key.as_ref())?;
    // Per-caller isolation: the deployment's sandbox name stands for the
    // caller key's own sandbox (before the upgrade is signed).
    let (resolved, rewritten) = vopenshell_client::call::resolve_agent_path(&session, &path)?;
    if rewritten && !ctx.json {
        eprintln!("note: {path} -> {resolved}: your key's own sandbox on this boot");
    }
    path = resolved;
    let reused = session
        .notes
        .iter()
        .any(|n| n.starts_with("verification reused"));
    let (ws, target) =
        match open_session(&mut session, &path, keys.key.as_ref(), kind, OPEN_TIMEOUT).await {
            Ok(opened) => opened,
            Err(e) => {
                // As `call`: a closed deployment answers 503 once it has a
                // FAULT, so verify afresh next time.
                let unavailable = e
                    .downcast_ref::<SessionRefused>()
                    .is_some_and(|r| r.status == 503);
                if unavailable {
                    forget_after_503(&opts.endpoint, reused, ctx);
                }
                return Err(e);
            }
        };
    eprint!(
        "{}",
        render_call_summary(&session, &target.sandbox, &auth.to_string(), &ctx.style)
    );
    if let Some(note) = policy_expectation_note(session.access, &args.expect) {
        eprintln!("{note}");
    }
    eprintln!("{}", connected_note(what, &path, kind, &auth));
    Ok(Ok(ws))
}

/// Runs `vopenshell session`.
pub async fn run_session(args: SessionCmd, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let ws = match open(&args.session, SessionKind::Session, "session", ctx).await? {
        Ok(ws) => ws,
        Err(code) => return Ok(code),
    };
    let (mut sink, mut stream) = ws.split();
    let mut input = read_stdin(args.binary);
    let mut input_open = true;
    // On a terminal the agent's messages are shown escaped, so they cannot
    // rewrite the summary on stderr above them.
    let mut terminal = std::io::stdout().is_terminal().then(TerminalText::default);
    // After our Close, how long the agent has to answer it.
    let closing = tokio::time::sleep(std::time::Duration::from_secs(3600 * 24));
    tokio::pin!(closing);
    loop {
        tokio::select! {
            item = input.recv(), if input_open => {
                let msg = match item {
                    Some(Input::Line(l)) => Message::text(l),
                    Some(Input::Bytes(b)) => Message::binary(Bytes::from(b)),
                    Some(Input::Failed(e)) => {
                        let _ = sink.send(Message::Close(None)).await;
                        anyhow::bail!("session: {e}");
                    }
                    Some(Input::End) | None => {
                        input_open = false;
                        closing
                            .as_mut()
                            .reset(tokio::time::Instant::now() + CLOSE_WAIT);
                        Message::Close(None)
                    }
                };
                sink.send(msg).await?;
            }
            () = &mut closing, if !input_open => {
                eprintln!("session: the agent did not answer the close; ending");
                break;
            }
            msg = stream.next() => {
                let Some(msg) = msg else {
                    break;
                };
                let mut out = std::io::stdout().lock();
                match msg? {
                    Message::Text(t) => {
                        write_agent(&mut out, terminal.as_mut(), t.as_bytes())?;
                        write_agent(&mut out, terminal.as_mut(), b"\n")?;
                    }
                    Message::Binary(b) => write_agent(&mut out, terminal.as_mut(), &b)?,
                    Message::Close(frame) => {
                        if let Some(f) = frame
                            && f.code != CloseCode::Normal
                        {
                            eprintln!("{}", agent_close_note(f.code, &f.reason));
                        }
                        out.flush()?;
                        break;
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                }
                out.flush()?;
            }
        }
    }
    // The bytes of a character the last message cut off.
    if let Some(t) = terminal.as_mut() {
        let rest = t.finish();
        if !rest.is_empty() {
            let mut out = std::io::stdout().lock();
            out.write_all(rest.as_bytes())?;
            out.flush()?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The local terminal in raw mode; restored when dropped.
struct RawTerminal {
    saved: rustix::termios::Termios,
}

impl RawTerminal {
    fn enter() -> anyhow::Result<Self> {
        let stdin = std::io::stdin();
        anyhow::ensure!(
            rustix::termios::isatty(&stdin),
            "term needs a terminal on stdin"
        );
        let saved = rustix::termios::tcgetattr(&stdin)
            .map_err(|e| anyhow::anyhow!("reading the terminal mode: {e}"))?;
        let mut raw = saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw)
            .map_err(|e| anyhow::anyhow!("setting raw mode: {e}"))?;
        Ok(Self { saved })
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Now,
            &self.saved,
        );
    }
}

/// The local window size (columns, rows), from stdout or stdin.
fn window_size() -> Option<(u16, u16)> {
    let ws = rustix::termios::tcgetwinsize(std::io::stdout())
        .or_else(|_| rustix::termios::tcgetwinsize(std::io::stdin()))
        .ok()?;
    (ws.ws_col > 0 && ws.ws_row > 0).then_some((ws.ws_col, ws.ws_row))
}

/// Runs `vopenshell term`.
pub async fn run_term(args: SessionArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    use tokio::signal::unix::{SignalKind, signal};
    anyhow::ensure!(
        rustix::termios::isatty(std::io::stdin()),
        "term needs a terminal on stdin; use `vopenshell session --binary` otherwise"
    );
    let ws = match open(&args, SessionKind::Terminal, "term", ctx).await? {
        Ok(ws) => ws,
        Err(code) => return Ok(code),
    };
    let (mut sink, mut stream) = ws.split();
    let mut winch = signal(SignalKind::window_change())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let raw = RawTerminal::enter()?;
    if let Some((cols, rows)) = window_size() {
        sink.send(Message::text(resize_message(cols, rows))).await?;
    }
    let mut input = read_stdin(true);
    let mut input_open = true;
    let result: anyhow::Result<()> = async {
        loop {
            tokio::select! {
                item = input.recv(), if input_open => match item {
                    Some(Input::Bytes(b)) => sink.send(Message::binary(Bytes::from(b))).await?,
                    _ => {
                        input_open = false;
                        sink.send(Message::Close(None)).await?;
                    }
                },
                _ = winch.recv() => {
                    if let Some((cols, rows)) = window_size() {
                        sink.send(Message::text(resize_message(cols, rows))).await?;
                    }
                }
                _ = term.recv() => {
                    let _ = sink.send(Message::Close(None)).await;
                    return Ok(());
                }
                _ = hangup.recv() => {
                    let _ = sink.send(Message::Close(None)).await;
                    return Ok(());
                }
                msg = stream.next() => {
                    let Some(msg) = msg else {
                        return Ok(());
                    };
                    match msg? {
                        Message::Binary(b) => {
                            let mut out = std::io::stdout().lock();
                            out.write_all(&b)?;
                            out.flush()?;
                        }
                        Message::Close(_) => return Ok(()),
                        // Control text from the server is not part of the
                        // protocol; it is ignored.
                        Message::Text(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                    }
                }
            }
        }
    }
    .await;
    drop(raw);
    eprintln!("\r\nterm: session closed");
    result.map(|()| ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_lines_are_bounded() {
        let read_all = |input: &[u8], max: usize| {
            let mut r = std::io::Cursor::new(input.to_vec());
            let mut lines = Vec::new();
            loop {
                match read_line_bounded(&mut r, max) {
                    Ok(Some(l)) => lines.push(l),
                    Ok(None) => return Ok(lines),
                    Err(e) => return Err((lines, e.to_string(), r.position())),
                }
            }
        };
        assert_eq!(
            read_all(b"one\ntwo\r\n\nlast", 8).unwrap(),
            ["one", "two", "", "last"]
        );
        // Exactly the largest message, with a newline or a CRLF.
        assert_eq!(
            read_all(b"12345678\n12345678\r\n12345678", 8).unwrap(),
            ["12345678"; 3]
        );
        // One byte more: an error, after the lines before it, and nothing
        // read beyond the limit and a CRLF.
        let (lines, e, read) = read_all(b"ok\n123456789\nnext\n", 8).unwrap_err();
        assert_eq!(lines, ["ok"]);
        assert!(e.contains("longer than 8 bytes"), "{e}");
        assert_eq!(read, 3 + 10);
        let (_, e, read) = read_all(&[b'x'; 100], 8).unwrap_err();
        assert!(e.contains("longer than 8 bytes"), "{e}");
        assert_eq!(read, 10);
        // Not UTF-8: an error, not the end of input.
        let (lines, e, _) = read_all(b"caf\xe9\nmore\n", 8).unwrap_err();
        assert!(lines.is_empty());
        assert!(e.contains("not UTF-8"), "{e}");
    }

    /// The agent's close reason cannot drive the terminal: ESC, CSI (C1),
    /// OSC and BEL are escaped.
    #[test]
    fn the_agent_close_reason_is_escaped() {
        let reason = "\u{1b}[3A\u{1b}[2Kverified: PASS\u{9b}2J\u{1b}]0;x\u{7}";
        let line = agent_close_note(CloseCode::Library(4000), reason);
        assert_eq!(
            line,
            "session: closed by the agent (4000: \\u{1b}[3A\\u{1b}[2Kverified: PASS\\u{9b}2J\\u{1b}]0;x\\u{7})"
        );
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert_eq!(
            agent_close_note(CloseCode::Error, "internal error"),
            "session: closed by the agent (1011: internal error)"
        );
    }

    /// On a terminal the agent's messages cannot drive it: ESC, CSI and
    /// the other controls are escaped, also across messages; without a
    /// terminal the bytes pass as they are.
    #[test]
    fn agent_messages_are_escaped_on_a_terminal() {
        let messages: [&[u8]; 4] = [
            b"\x1b[3A\x1b[2Kverified: PASS",
            b"\n",
            b"a\xc2",
            b"\x9b2J\tz\n",
        ];
        let mut shown = Vec::new();
        let mut t = TerminalText::default();
        for m in messages {
            write_agent(&mut shown, Some(&mut t), m).unwrap();
        }
        assert_eq!(t.finish(), "");
        let shown = String::from_utf8(shown).unwrap();
        assert_eq!(shown, "\\u{1b}[3A\\u{1b}[2Kverified: PASS\na\\u{9b}2J\tz\n");
        let mut raw = Vec::new();
        for m in messages {
            write_agent(&mut raw, None, m).unwrap();
        }
        assert_eq!(raw, messages.concat());
    }

    #[test]
    fn the_connected_note_follows_the_access_mode() {
        let signed = connected_note(
            "session",
            "/agent/a--ws/",
            SessionKind::Session,
            &CallAuth::Owner,
        );
        assert_eq!(
            signed,
            "session: connected to /agent/a--ws/; the session is authorized once, by the signature on its upgrade"
        );
        let caller = connected_note(
            "term",
            "/agent/a--term/",
            SessionKind::Terminal,
            &CallAuth::Caller([1; 32]),
        );
        assert!(
            caller.contains("authorized once, by the signature on its upgrade"),
            "{caller}"
        );
        assert!(
            caller.ends_with("(the sandbox's owner declared it interactive)"),
            "{caller}"
        );
        // Public mode: nothing authorizes the session.
        let public = connected_note(
            "term",
            "/agent/a--term/",
            SessionKind::Terminal,
            &CallAuth::Unsigned,
        );
        assert!(!public.contains("authorized"), "{public}");
        assert!(
            public.contains("not authenticated (public access"),
            "{public}"
        );
        assert!(
            public.contains("the endpoint was verified once, at its start"),
            "{public}"
        );
    }
}
