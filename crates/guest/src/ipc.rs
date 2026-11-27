// SPDX-License-Identifier: Apache-2.0

//! Endpoint <-> controller protocol over [`CONTROLLER_SOCKET`] (a Unix
//! socket, mode 0600, owned by the endpoint's user; the controller accepts
//! only a peer with the endpoint's uid). One connection carries one deploy
//! session; the controller serves sessions one after another until one is
//! admitted, and removes the socket when that deployment is closed (or
//! exits after a FAULT).
//!
//! Framing: JSON lines (at most `MAX_LINE_BYTES`), except for the image
//! bytes, which are sent raw.
//!
//! ```text
//! endpoint                                   controller
//!   ControllerRequest::Deploy  ------------>   pre-ADMIT checks (admit_check,
//!                                              policies); a refusal sends
//!                                              Done{ok: false}, records nothing
//!                              <------------   ControllerMessage::SendImage
//!   upload: the tar, `tar_size` raw bytes
//!                              ------------>   receive into tmpfs (upload: the
//!                                              hash must be `tar_sha256`;
//!                                              the image is not read); a
//!                                              refusal is sent at once
//!                                              (Done): the
//!                                              endpoint reads while it sends
//!                                              ADMIT, IMAGE, sandbox, READBACK,
//!                                              the close step, CLOSED (or FAULT)
//!                              <------------   ControllerMessage::Done
//! ```
//!
//! A failure after ADMIT appends FAULT; the controller sends `Done` with
//! `ok: false` if the connection still works. Secrets travel only inside
//! the `Deploy` line on this socket; both sides zeroize the line buffer,
//! and the endpoint writes it from a [`crate::secrets::SecretsGuard`]
//! ([`write_deploy`]). The line buffers never reallocate with their bytes
//! left in freed memory: the writer allocates the line once at its exact
//! size, and the reader grows its buffer by copying into a new zeroizing
//! buffer. (Copies outside these buffers, such as the socket reader's own
//! buffer, are not covered.)

use anyhow::{anyhow, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _};
use vopenshell_protocol::attestd_api::MAX_LINE_BYTES;
use vopenshell_protocol::endpoint_api::DeployResponse;
use vopenshell_protocol::{DeploySecrets, Digest32, SignedDeployRequest};
use zeroize::Zeroizing;

/// Controller socket.
pub const CONTROLLER_SOCKET: &str = "/run/vopenshell/controller.sock";
/// Upload staging directory (tmpfs, root only).
pub const UPLOAD_DIR: &str = "/run/vopenshell/upload";

/// The first line the endpoint sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerRequest {
    /// Run the deployment.
    Deploy {
        /// The owner-signed request.
        signed: Box<SignedDeployRequest>,
        /// Provider credentials (redacted in `Debug`).
        secrets: DeploySecrets,
        /// The endpoint's ENDPOINT_KEY hash; the controller reads the
        /// ledger from attestd and refuses it unless the recorded
        /// ENDPOINT_KEY equals this value
        /// ([`crate::attestd_client::AttestdClient::ledger_facts`]).
        endpoint_spki_sha256: Digest32,
    },
}

/// The wire form of [`ControllerRequest::Deploy`] with borrowed fields,
/// so the endpoint never builds an owned copy of the secrets.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ControllerRequestRef<'a> {
    Deploy {
        signed: &'a SignedDeployRequest,
        secrets: &'a DeploySecrets,
        endpoint_spki_sha256: Digest32,
    },
}

/// Writes a [`ControllerRequest::Deploy`] line (zeroized when the write
/// ends, also if the caller cancels it).
pub async fn write_deploy<W: AsyncWrite + Unpin>(
    w: &mut W,
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
    endpoint_spki_sha256: Digest32,
) -> anyhow::Result<()> {
    write_msg(
        w,
        &ControllerRequestRef::Deploy {
            signed,
            secrets,
            endpoint_spki_sha256,
        },
    )
    .await
}

/// Messages from the controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControllerMessage {
    /// The request passed the pre-ADMIT checks; send the image now: the
    /// upload (exactly `tar_size` bytes).
    SendImage {},
    /// The result (CLOSED, a refusal before ADMIT, or FAULT).
    Done {
        /// The response for the deploy client.
        response: DeployResponse,
    },
}

/// First capacity of a line buffer; it doubles as needed.
const INITIAL_LINE_CAPACITY: usize = 4096;

/// Grows `buf` so that `additional` more bytes fit without the vector
/// reallocating itself: a larger buffer is allocated, the bytes are copied,
/// and the old buffer is zeroized as it is dropped. (A plain `Vec` would
/// free its old allocation with a prefix of the line still in it.)
fn reserve_zeroizing(buf: &mut Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buf.len().saturating_add(additional);
    if needed <= buf.capacity() {
        return;
    }
    let cap = buf
        .capacity()
        .saturating_mul(2)
        .clamp(INITIAL_LINE_CAPACITY, MAX_LINE_BYTES + 1)
        .max(needed);
    let mut grown = Zeroizing::new(Vec::with_capacity(cap));
    grown.extend_from_slice(buf);
    *buf = grown;
}

/// Reads one line (without the newline). `Ok(None)` on EOF before any byte.
/// The line may carry secrets (the `Deploy` request): it is held in a
/// buffer that is zeroized when dropped and that never leaves a copy of its
/// bytes in freed memory when it grows (`reserve_zeroizing`).
pub async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut line: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            bail!("IPC line is truncated or longer than {MAX_LINE_BYTES} bytes");
        }
        let (take, done) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        // At most MAX_LINE_BYTES bytes and the newline.
        if line.len() + take > MAX_LINE_BYTES + 1 {
            bail!("IPC line is truncated or longer than {MAX_LINE_BYTES} bytes");
        }
        reserve_zeroizing(&mut line, take);
        let before = line.as_ptr();
        line.extend_from_slice(&available[..take]);
        debug_assert_eq!(before, line.as_ptr(), "the line buffer reallocated");
        r.consume(take);
        if done {
            line.pop();
            return Ok(Some(line));
        }
    }
}

/// Reads and decodes one JSON line; EOF is an error.
pub async fn read_msg<R: AsyncBufRead + Unpin, T: DeserializeOwned>(
    r: &mut R,
) -> anyhow::Result<T> {
    let line = read_line(r)
        .await?
        .ok_or_else(|| anyhow!("IPC peer closed the connection"))?;
    serde_json::from_slice(&line).map_err(|e| anyhow!("bad IPC message: {e}"))
}

/// Counts the bytes written to it.
struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Writes into a fixed slice and fails instead of growing.
struct FixedWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl std::io::Write for FixedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let end = self
            .pos
            .checked_add(data.len())
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| std::io::Error::other("the IPC line outgrew its buffer"))?;
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `msg` as one JSON line, newline included, in a buffer allocated once at
/// its exact size (the message is serialized twice, the first time only to
/// count its bytes), so no reallocation leaves a part of the line in freed
/// memory; the buffer is zeroized when dropped.
fn serialize_line<T: Serialize>(msg: &T) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, msg)?;
    let len = counter.0;
    let mut line = Zeroizing::new(vec![0u8; len + 1]);
    let mut out = FixedWriter {
        buf: &mut line[..len],
        pos: 0,
    };
    serde_json::to_writer(&mut out, msg)?;
    if out.pos != len {
        bail!("the IPC message did not serialize to the same length twice");
    }
    line[len] = b'\n';
    Ok(line)
}

/// Writes one JSON line and flushes. The line buffer is allocated once
/// (`serialize_line`) and zeroized when the write ends, also if the
/// caller cancels it (for example on a timeout).
pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    msg: &T,
) -> anyhow::Result<()> {
    let line = serialize_line(msg)?;
    let res = async {
        w.write_all(&line).await?;
        w.flush().await
    }
    .await;
    res.map_err(|e| anyhow!("IPC write failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;
    use vopenshell_protocol::{AccessMode, Phase};

    #[test]
    fn wire_format() {
        assert_eq!(
            serde_json::to_string(&ControllerMessage::SendImage {}).unwrap(),
            r#"{"msg":"send_image"}"#
        );
        let done = ControllerMessage::Done {
            response: DeployResponse {
                ok: false,
                phase: Phase::Faulted,
                ledger_len: 6,
                error: Some("x".into()),
            },
        };
        let s = serde_json::to_string(&done).unwrap();
        assert_eq!(serde_json::from_str::<ControllerMessage>(&s).unwrap(), done);
        assert!(
            serde_json::from_str::<ControllerMessage>(r#"{"msg":"send_image","x":1}"#).is_err()
        );
    }

    #[tokio::test]
    async fn line_io_and_limits() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (ar, mut aw) = tokio::io::split(a);
        let (br, _bw) = tokio::io::split(b);
        let mut br = BufReader::new(br);
        write_msg(&mut aw, &ControllerMessage::SendImage {})
            .await
            .unwrap();
        let m: ControllerMessage = read_msg(&mut br).await.unwrap();
        assert_eq!(m, ControllerMessage::SendImage {});
        drop(aw);
        drop(ar);
        assert!(read_line(&mut br).await.unwrap().is_none());

        // The borrowed deploy line decodes as a ControllerRequest.
        let (a, b) = tokio::io::duplex(1 << 16);
        let (_ar, mut aw) = tokio::io::split(a);
        let (br, _bw) = tokio::io::split(b);
        let mut br = BufReader::new(br);
        let signed = crate::testing::sign(
            crate::testing::sample_request(AccessMode::Restricted),
            &crate::testing::owner_key(),
        );
        let mut secrets = DeploySecrets::default();
        secrets.provider_credentials.insert(
            "gh".into(),
            std::collections::BTreeMap::from([("GITHUB_TOKEN".into(), "ghp_x".into())]),
        );
        write_deploy(&mut aw, &signed, &secrets, Digest32([5; 32]))
            .await
            .unwrap();
        let got: ControllerRequest = read_msg(&mut br).await.unwrap();
        assert_eq!(
            got,
            ControllerRequest::Deploy {
                signed: Box::new(signed),
                secrets,
                endpoint_spki_sha256: Digest32([5; 32]),
            }
        );

        // A line without a terminator is rejected.
        let mut r = BufReader::new(&b"{\"msg\":\"send_image\"}"[..]);
        assert!(read_line(&mut r).await.is_err());
        // An over-long line is rejected.
        let long = vec![b'a'; MAX_LINE_BYTES + 10];
        let mut r = BufReader::new(&long[..]);
        assert!(read_line(&mut r).await.is_err());
        // The longest line is accepted: MAX_LINE_BYTES and the newline.
        let mut max = vec![b'b'; MAX_LINE_BYTES];
        max.push(b'\n');
        let mut r = BufReader::new(&max[..]);
        assert_eq!(
            read_line(&mut r).await.unwrap().unwrap().len(),
            MAX_LINE_BYTES
        );
        let mut over = vec![b'b'; MAX_LINE_BYTES + 1];
        over.push(b'\n');
        let mut r = BufReader::new(&over[..]);
        assert!(read_line(&mut r).await.is_err());
    }

    /// A long line arriving in small pieces: the buffer grows only through
    /// `reserve_zeroizing` (`read_line` asserts that the vector never
    /// reallocates itself, which would free a copy of the line unzeroized).
    #[tokio::test]
    async fn long_lines_grow_only_through_zeroizing_copies() {
        let mut data: Vec<u8> = (0..300_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        data.push(b'\n');
        data.extend_from_slice(b"next\n");
        let mut r = BufReader::with_capacity(7, &data[..]);
        let line = read_line(&mut r).await.unwrap().unwrap();
        assert_eq!(&line[..], &data[..300_000]);
        assert_eq!(&read_line(&mut r).await.unwrap().unwrap()[..], b"next");
        assert!(read_line(&mut r).await.unwrap().is_none());

        let mut buf = Zeroizing::new(b"abc".to_vec());
        reserve_zeroizing(&mut buf, 10_000);
        assert_eq!(&buf[..], b"abc");
        assert!(buf.capacity() >= 10_003);
        let cap = buf.capacity();
        reserve_zeroizing(&mut buf, 1);
        assert_eq!(buf.capacity(), cap, "room left: no new buffer");
    }

    /// The written line (a Deploy request with secrets) is allocated once at
    /// its exact size, so serializing it leaves no copy in freed memory.
    #[test]
    fn serialized_lines_are_allocated_once() {
        let signed = crate::testing::sign(
            crate::testing::sample_request(AccessMode::Restricted),
            &crate::testing::owner_key(),
        );
        let mut secrets = DeploySecrets::default();
        let mut creds = std::collections::BTreeMap::new();
        creds.insert("GITHUB_TOKEN".to_string(), "t\"o\\k\u{e9}n".repeat(5000));
        secrets.provider_credentials.insert("gh".into(), creds);
        let msg = ControllerRequestRef::Deploy {
            signed: &signed,
            secrets: &secrets,
            endpoint_spki_sha256: Digest32([5; 32]),
        };
        let line = serialize_line(&msg).unwrap();
        let mut want = serde_json::to_vec(&msg).unwrap();
        want.push(b'\n');
        assert_eq!(&line[..], &want[..]);
        assert_eq!(line.capacity(), line.len());
        // The fixed buffer refuses to grow.
        let mut small = [0u8; 4];
        let mut w = FixedWriter {
            buf: &mut small,
            pos: 0,
        };
        assert!(serde_json::to_writer(&mut w, &"too long").is_err());
    }
}
