// SPDX-License-Identifier: Apache-2.0

//! The confidential-computing event log (CCEL) of an Intel TDX guest, and
//! the offsets of the TDX quote fields it is checked against.
//!
//! The TD firmware (TDVF) records each measurement it extends into RTMR0..3
//! in the log area that the ACPI CCEL table names (ACPI 6.5).
//! Linux exposes the 56-byte table as `/sys/firmware/acpi/tables/CCEL` and
//! the whole log area, `LAML` bytes with the unused tail filled with `0xFF`,
//! as `/sys/firmware/acpi/tables/data/CCEL`. The log uses the TCG
//! crypto-agile format (TCG PC Client Platform Firmware Profile): a legacy
//! Spec ID event, then `TCG_PCR_EVENT2` records whose index is the CC
//! measurement register index (UEFI 2.10, section 38.4: 1 = RTMR0, 2 =
//! RTMR1, 3 = RTMR2, 4 = RTMR3).
//!
//! The log is unauthenticated. An event's data proves nothing, and its
//! digest proves something only after [`Ccel::replay`] reproduces the RTMRs
//! of a verified quote. [`describe`] is for display only.
//!
//! Strict rules ([`parse`]; [`used_len`] applies the same rules up to the
//! end of the used log):
//! - Spec ID event: the legacy `TCG_PCClientPCREvent` with event type
//!   `EV_NO_ACTION`, PCR index 0 or 1 (Google's TDVF writes 1), a zero
//!   20-byte digest, the signature `Spec ID Event03\0`, 1 to
//!   [`MAX_ALGORITHMS`] algorithms with distinct IDs and non-zero digest
//!   sizes, among them SHA-384 (`0x000C`) with 48-byte digests, and an
//!   event size of exactly `29 + 4 * algorithms + vendorInfoSize`.
//! - Each `TCG_PCR_EVENT2`: one digest per Spec ID algorithm, in the Spec
//!   ID's order; an event size within the remaining bytes. `EV_NO_ACTION`
//!   events (such as the SP800-155 Event3 records) have MR index 0 to 4 and
//!   all-zero digests, and replay skips them. Every other event has MR index
//!   1 to 4.
//! - At most [`MAX_EVENTS`] events after the Spec ID event, and the input is
//!   consumed exactly: no trailing bytes, no filler.

use std::ops::Range;

use sha2::{Digest as _, Sha384};

use crate::error::{ProtocolError, Result};

/// Offset of TD_ATTRIBUTES (8 bytes, little endian) in a TDX quote v4: the
/// 48-byte quote header plus 120 bytes of the TD report body.
pub const TD_ATTRIBUTES_OFFSET: usize = 168;
/// Offset of XFAM (8 bytes, little endian) in a TDX quote v4.
pub const XFAM_OFFSET: usize = 176;
/// Offset of MRTD (48 bytes) in a TDX quote v4.
pub const MRTD_OFFSET: usize = 184;
/// Offset of MROWNER (48 bytes) in a TDX quote v4.
pub const MROWNER_OFFSET: usize = 280;
/// Offset of RTMR0 (48 bytes) in a TDX quote v4. RTMR `i` is at
/// [`rtmr_offset`]`(i)`: 376, 424, 472 and 520.
pub const RTMR_OFFSET: usize = 376;
/// Distance between consecutive RTMRs in a TDX quote.
pub const RTMR_STRIDE: usize = 48;
/// Offset of REPORTDATA (64 bytes) in a TDX quote v4.
pub const REPORT_DATA_OFFSET: usize = 568;
/// Number of RTMRs.
pub const RTMR_COUNT: usize = 4;

/// Offset of RTMR `i` (0 to 3) in a TDX quote v4.
pub const fn rtmr_offset(i: usize) -> usize {
    RTMR_OFFSET + RTMR_STRIDE * i
}

/// Maximum number of `TCG_PCR_EVENT2` records in a log. Google's TDVF logs
/// about 110 events on a C3 VM.
pub const MAX_EVENTS: usize = 4096;
/// Maximum number of algorithms a Spec ID event may list.
pub const MAX_ALGORITHMS: usize = 8;
/// TPM algorithm ID of SHA-384, the RTMRs' hash.
pub const SHA384_ALG_ID: u16 = 0x000C;
/// Length of a SHA-384 digest and of an RTMR.
pub const SHA384_LEN: usize = 48;
/// The largest MR index (4 = RTMR3).
const MAX_MR_INDEX: u32 = 4;
/// The MR index of the filler after the last event of a log area.
const TERMINATOR: u32 = 0xFFFF_FFFF;
/// The Spec ID event's signature.
const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";
/// Bytes of the Spec ID event before its algorithm list: the signature,
/// platform class, version and errata, `uintnSize` and the algorithm count.
const SPEC_ID_FIXED_LEN: usize = 28;

/// `EV_NO_ACTION`: an informational event, never extended.
pub const EV_NO_ACTION: u32 = 0x0000_0003;
/// `EV_SEPARATOR`.
pub const EV_SEPARATOR: u32 = 0x0000_0004;
/// `EV_PLATFORM_CONFIG_FLAGS` (Google's TDVF logs the ACPI tables with it,
/// event data `ACPI DATA`).
pub const EV_PLATFORM_CONFIG_FLAGS: u32 = 0x0000_000A;
/// `EV_IPL`.
pub const EV_IPL: u32 = 0x0000_000D;
/// `EV_EFI_VARIABLE_DRIVER_CONFIG`.
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
/// `EV_EFI_VARIABLE_BOOT`.
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
/// `EV_EFI_BOOT_SERVICES_APPLICATION`.
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
/// `EV_EFI_GPT_EVENT`.
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
/// `EV_EFI_ACTION`.
pub const EV_EFI_ACTION: u32 = 0x8000_0007;
/// `EV_EFI_PLATFORM_FIRMWARE_BLOB2`.
pub const EV_EFI_PLATFORM_FIRMWARE_BLOB2: u32 = 0x8000_000A;
/// `EV_EFI_HANDOFF_TABLES2`.
pub const EV_EFI_HANDOFF_TABLES2: u32 = 0x8000_000B;
/// `EV_EFI_VARIABLE_AUTHORITY`.
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

/// One `TCG_PCR_EVENT2` record of a [`Ccel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcelEvent {
    /// The CC measurement register index: 1 to 4 for RTMR0 to RTMR3; 0 to
    /// 4 for an `EV_NO_ACTION` event.
    pub mr_index: u32,
    /// The event type.
    pub event_type: u32,
    /// The SHA-384 digest (all zero for `EV_NO_ACTION`).
    pub digest: [u8; SHA384_LEN],
    /// The event data's position in [`Ccel::as_bytes`] (display only; see
    /// [`Ccel::event_data`]).
    pub data: Range<usize>,
}

impl CcelEvent {
    /// The RTMR this event extends (0 to 3), or `None` for `EV_NO_ACTION`.
    pub fn rtmr(&self) -> Option<usize> {
        match self.mr_index {
            1..=MAX_MR_INDEX if self.event_type != EV_NO_ACTION => Some(self.mr_index as usize - 1),
            _ => None,
        }
    }
}

/// An algorithm of the Spec ID event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    /// TPM algorithm ID (SHA-384 is [`SHA384_ALG_ID`]).
    pub id: u16,
    /// Digest size in bytes.
    pub digest_size: u16,
}

/// A parsed CC event log. It owns a copy of the log bytes, so event data
/// can be shown with [`Ccel::event_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ccel {
    bytes: Vec<u8>,
    spec_id_pcr_index: u32,
    algorithms: Vec<Algorithm>,
    events: Vec<CcelEvent>,
}

impl Ccel {
    /// The log bytes, Spec ID event first.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The Spec ID event's PCR index (0 or 1).
    pub fn spec_id_pcr_index(&self) -> u32 {
        self.spec_id_pcr_index
    }

    /// The Spec ID event's algorithms, in log order.
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    /// The `TCG_PCR_EVENT2` records, in log order (the Spec ID event is
    /// not one of them).
    pub fn events(&self) -> &[CcelEvent] {
        &self.events
    }

    /// An event's data. Unauthenticated: show it, never decide on it.
    pub fn event_data(&self, event: &CcelEvent) -> &[u8] {
        self.bytes.get(event.data.clone()).unwrap_or_default()
    }

    /// RTMR0..3 as the log extends them: `RTMR[i] = SHA-384(RTMR[i] ||
    /// digest)` for each event with MR index `i + 1`, in log order, from 48
    /// zero bytes. `EV_NO_ACTION` events are skipped.
    pub fn replay(&self) -> [[u8; SHA384_LEN]; RTMR_COUNT] {
        let mut rtmrs = [[0u8; SHA384_LEN]; RTMR_COUNT];
        for event in &self.events {
            if let Some(i) = event.rtmr() {
                let mut h = Sha384::new();
                h.update(rtmrs[i]);
                h.update(event.digest);
                rtmrs[i] = h.finalize().into();
            }
        }
        rtmrs
    }

    /// The digests extended into RTMR `rtmr` (0 to 3), in log order,
    /// `EV_NO_ACTION` excluded. Empty for any other index.
    pub fn mr_digests(&self, rtmr: usize) -> Vec<[u8; SHA384_LEN]> {
        self.events
            .iter()
            .filter(|e| e.rtmr() == Some(rtmr))
            .map(|e| e.digest)
            .collect()
    }

    /// A one-line description of `event` for display ([`describe`]).
    pub fn describe(&self, event: &CcelEvent) -> String {
        describe(event.event_type, self.event_data(event))
    }
}

/// Parses a CC event log that must be exactly the used part of a log area:
/// the Spec ID event and the `TCG_PCR_EVENT2` records, nothing after them
/// (module docs for the rules).
pub fn parse(log: &[u8]) -> Result<Ccel> {
    let (ccel, end) = parse_events(log, false)?;
    debug_assert_eq!(end, log.len());
    Ok(ccel)
}

/// The length of the used log at the start of a whole log area (the data
/// file of the ACPI CCEL table): the events are parsed strictly up to the
/// first record header whose MR index is `0xFFFFFFFF` (or the end of the
/// area), and every byte from there to the end of the area must be `0xFF`.
/// The filler is never trimmed by value, so an event whose data ends in
/// `0xFF` bytes keeps them.
pub fn used_len(area: &[u8]) -> Result<usize> {
    let (_, end) = parse_events(area, true)?;
    if let Some(pos) = area[end..].iter().position(|&b| b != 0xFF) {
        return Err(invalid(format!(
            "the log area has a byte other than the 0xFF filler at offset {}, after the last \
             event ending at {end}",
            end + pos
        )));
    }
    Ok(end)
}

fn invalid(reason: String) -> ProtocolError {
    ProtocolError::Invalid {
        what: "CC event log",
        reason,
    }
}

/// An internal parse result; the reason becomes a [`ProtocolError::Invalid`].
type Parsed<T> = std::result::Result<T, String>;

/// A bounds-checked little-endian reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize, what: &str) -> Parsed<&'a [u8]> {
        if n > self.remaining() {
            return Err(format!(
                "{what} at offset {} needs {n} bytes, {} remain",
                self.pos,
                self.remaining()
            ));
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn u16(&mut self, what: &str) -> Parsed<u16> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &str) -> Parsed<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn peek_u32(&self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Parses the Spec ID event and the events after it. With
/// `stop_at_terminator`, parsing ends before a record header whose MR index
/// is [`TERMINATOR`], or when fewer than 4 bytes remain; otherwise it ends
/// exactly at the end of `buf`. Returns the log and the offset where it
/// ends.
fn parse_events(buf: &[u8], stop_at_terminator: bool) -> Result<(Ccel, usize)> {
    let mut r = Reader { buf, pos: 0 };
    let (spec_id_pcr_index, algorithms) = parse_spec_id(&mut r).map_err(invalid)?;
    let mut events = Vec::new();
    while r.remaining() > 0 {
        if stop_at_terminator && r.peek_u32().is_none_or(|mr| mr == TERMINATOR) {
            break;
        }
        let (n, start) = (events.len(), r.pos);
        if n == MAX_EVENTS {
            return Err(invalid(format!(
                "more than {MAX_EVENTS} events (event {n} starts at offset {start})"
            )));
        }
        let event = parse_event(&mut r, &algorithms)
            .map_err(|e| invalid(format!("event {n} at offset {start}: {e}")))?;
        events.push(event);
    }
    let end = r.pos;
    Ok((
        Ccel {
            bytes: buf[..end].to_vec(),
            spec_id_pcr_index,
            algorithms,
            events,
        },
        end,
    ))
}

/// Parses one `TCG_PCR_EVENT2` record.
fn parse_event(r: &mut Reader<'_>, algorithms: &[Algorithm]) -> Parsed<CcelEvent> {
    let mr_index = r.u32("MR index")?;
    let event_type = r.u32("event type")?;
    let count = r.u32("digest count")?;
    if count as usize != algorithms.len() {
        return Err(format!(
            "{count} digests, but the Spec ID event lists {} algorithms",
            algorithms.len()
        ));
    }
    let mut digest = [0u8; SHA384_LEN];
    let mut all_zero = true;
    for alg in algorithms {
        let id = r.u16("digest algorithm")?;
        if id != alg.id {
            return Err(format!(
                "a digest of algorithm {id:#06x} where the Spec ID event's order has {:#06x}",
                alg.id
            ));
        }
        let d = r.take(usize::from(alg.digest_size), "digest")?;
        all_zero &= d.iter().all(|&b| b == 0);
        if id == SHA384_ALG_ID {
            digest.copy_from_slice(d);
        }
    }
    let size = r.u32("event size")? as usize;
    let data_start = r.pos;
    r.take(size, "event data")?;
    if event_type == EV_NO_ACTION {
        if mr_index > MAX_MR_INDEX {
            return Err(format!(
                "EV_NO_ACTION with MR index {mr_index}, more than {MAX_MR_INDEX}"
            ));
        }
        if !all_zero {
            return Err("EV_NO_ACTION with a non-zero digest".into());
        }
    } else if !(1..=MAX_MR_INDEX).contains(&mr_index) {
        return Err(format!(
            "type {event_type:#010x} with MR index {mr_index}, not 1 to {MAX_MR_INDEX} \
             (RTMR0 to RTMR3)"
        ));
    }
    Ok(CcelEvent {
        mr_index,
        event_type,
        digest,
        data: data_start..data_start + size,
    })
}

/// Parses and checks the legacy Spec ID event at the start of the log.
fn parse_spec_id(r: &mut Reader<'_>) -> Parsed<(u32, Vec<Algorithm>)> {
    let what = "Spec ID event";
    let pcr_index = r.u32(what)?;
    let event_type = r.u32(what)?;
    let sha1 = r.take(20, what)?;
    if pcr_index > 1 {
        return Err(format!(
            "the Spec ID event has PCR index {pcr_index}, not 0 or 1"
        ));
    }
    if event_type != EV_NO_ACTION {
        return Err(format!(
            "the first event has type {event_type:#010x}, not EV_NO_ACTION (the Spec ID event)"
        ));
    }
    if sha1.iter().any(|&b| b != 0) {
        return Err("the Spec ID event has a non-zero digest".into());
    }
    let size = r.u32(what)? as usize;
    let spec = r.take(size, what)?;
    if size < SPEC_ID_FIXED_LEN || &spec[..16] != SPEC_ID_SIGNATURE {
        return Err("the first event is not a \"Spec ID Event03\" event".into());
    }
    let count = u32::from_le_bytes([spec[24], spec[25], spec[26], spec[27]]) as usize;
    if !(1..=MAX_ALGORITHMS).contains(&count) {
        return Err(format!(
            "the Spec ID event lists {count} algorithms, not 1 to {MAX_ALGORITHMS}"
        ));
    }
    let vendor_at = SPEC_ID_FIXED_LEN + 4 * count;
    let Some(&vendor_size) = spec.get(vendor_at) else {
        return Err(format!(
            "the Spec ID event is {size} bytes, too short for {count} algorithms"
        ));
    };
    let expected = vendor_at + 1 + usize::from(vendor_size);
    if size != expected {
        return Err(format!(
            "the Spec ID event is {size} bytes, but its {count} algorithms and \
             vendorInfoSize {vendor_size} make it {expected}"
        ));
    }
    let mut algorithms: Vec<Algorithm> = Vec::with_capacity(count);
    for i in 0..count {
        let at = SPEC_ID_FIXED_LEN + 4 * i;
        let alg = Algorithm {
            id: u16::from_le_bytes([spec[at], spec[at + 1]]),
            digest_size: u16::from_le_bytes([spec[at + 2], spec[at + 3]]),
        };
        if alg.digest_size == 0 {
            return Err(format!(
                "the Spec ID event gives algorithm {:#06x} a zero digest size",
                alg.id
            ));
        }
        if algorithms.iter().any(|a| a.id == alg.id) {
            return Err(format!(
                "the Spec ID event lists algorithm {:#06x} twice",
                alg.id
            ));
        }
        if alg.id == SHA384_ALG_ID && usize::from(alg.digest_size) != SHA384_LEN {
            return Err(format!(
                "the Spec ID event gives SHA-384 a digest size of {}",
                alg.digest_size
            ));
        }
        algorithms.push(alg);
    }
    if !algorithms.iter().any(|a| a.id == SHA384_ALG_ID) {
        return Err("the Spec ID event does not list SHA-384 (0x000c), the RTMRs' hash".into());
    }
    Ok((pcr_index, algorithms))
}

/// One event for [`encode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogEvent<'a> {
    /// The MR index (1 to 4 for RTMR0 to RTMR3).
    pub mr_index: u32,
    /// The event type.
    pub event_type: u32,
    /// The SHA-384 digest.
    pub digest: [u8; SHA384_LEN],
    /// The event data.
    pub data: &'a [u8],
}

impl<'a> LogEvent<'a> {
    /// An event of RTMR `mr_index - 1` whose digest is SHA-384 of `data`.
    pub fn measured(mr_index: u32, event_type: u32, data: &'a [u8]) -> Self {
        Self {
            mr_index,
            event_type,
            digest: Sha384::digest(data).into(),
            data,
        }
    }
}

/// Encodes a SHA-384-only log as Google's TDVF writes it (a Spec ID event
/// with PCR index 1 and no vendor data, then `events`), for tests and
/// fixture generators. It checks nothing: [`parse`] refuses what the rules
/// refuse.
pub fn encode(events: &[LogEvent<'_>]) -> Vec<u8> {
    let mut spec = SPEC_ID_SIGNATURE.to_vec();
    spec.extend_from_slice(&0u32.to_le_bytes()); // platform class
    spec.extend_from_slice(&[0, 2, 0, 2]); // version 2.0, errata 0, uintnSize 2
    spec.extend_from_slice(&1u32.to_le_bytes());
    spec.extend_from_slice(&SHA384_ALG_ID.to_le_bytes());
    spec.extend_from_slice(&(SHA384_LEN as u16).to_le_bytes());
    spec.push(0); // vendorInfoSize
    let mut log = Vec::new();
    log.extend_from_slice(&1u32.to_le_bytes());
    log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
    log.extend_from_slice(&[0; 20]);
    log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
    log.extend_from_slice(&spec);
    for e in events {
        log.extend_from_slice(&e.mr_index.to_le_bytes());
        log.extend_from_slice(&e.event_type.to_le_bytes());
        log.extend_from_slice(&1u32.to_le_bytes());
        log.extend_from_slice(&SHA384_ALG_ID.to_le_bytes());
        log.extend_from_slice(&e.digest);
        log.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        log.extend_from_slice(e.data);
    }
    log
}

/// RTMR0..3 of a TDX quote v4 at their fixed offsets ([`rtmr_offset`]), or
/// `None` if the quote is too short to hold them. The bytes are not
/// verified here.
pub fn quote_rtmrs(quote: &[u8]) -> Option<[[u8; SHA384_LEN]; RTMR_COUNT]> {
    let mut out = [[0u8; SHA384_LEN]; RTMR_COUNT];
    for (i, rtmr) in out.iter_mut().enumerate() {
        let at = rtmr_offset(i);
        rtmr.copy_from_slice(quote.get(at..at + SHA384_LEN)?);
    }
    Some(out)
}

/// The TCG name of an event type, or `None` for an unknown type.
pub fn event_type_name(event_type: u32) -> Option<&'static str> {
    Some(match event_type {
        0x0000_0000 => "EV_PREBOOT_CERT",
        0x0000_0001 => "EV_POST_CODE",
        0x0000_0002 => "EV_UNUSED",
        EV_NO_ACTION => "EV_NO_ACTION",
        EV_SEPARATOR => "EV_SEPARATOR",
        0x0000_0005 => "EV_ACTION",
        0x0000_0006 => "EV_EVENT_TAG",
        0x0000_0007 => "EV_S_CRTM_CONTENTS",
        0x0000_0008 => "EV_S_CRTM_VERSION",
        0x0000_0009 => "EV_CPU_MICROCODE",
        EV_PLATFORM_CONFIG_FLAGS => "EV_PLATFORM_CONFIG_FLAGS",
        0x0000_000B => "EV_TABLE_OF_DEVICES",
        0x0000_000C => "EV_COMPACT_HASH",
        EV_IPL => "EV_IPL",
        0x0000_000E => "EV_IPL_PARTITION_DATA",
        0x0000_000F => "EV_NONHOST_CODE",
        0x0000_0010 => "EV_NONHOST_CONFIG",
        0x0000_0011 => "EV_NONHOST_INFO",
        0x0000_0012 => "EV_OMIT_BOOT_DEVICE_EVENTS",
        0x0000_0013 => "EV_POST_CODE2",
        EV_EFI_VARIABLE_DRIVER_CONFIG => "EV_EFI_VARIABLE_DRIVER_CONFIG",
        EV_EFI_VARIABLE_BOOT => "EV_EFI_VARIABLE_BOOT",
        EV_EFI_BOOT_SERVICES_APPLICATION => "EV_EFI_BOOT_SERVICES_APPLICATION",
        0x8000_0004 => "EV_EFI_BOOT_SERVICES_DRIVER",
        0x8000_0005 => "EV_EFI_RUNTIME_SERVICES_DRIVER",
        EV_EFI_GPT_EVENT => "EV_EFI_GPT_EVENT",
        EV_EFI_ACTION => "EV_EFI_ACTION",
        0x8000_0008 => "EV_EFI_PLATFORM_FIRMWARE_BLOB",
        0x8000_0009 => "EV_EFI_HANDOFF_TABLES",
        EV_EFI_PLATFORM_FIRMWARE_BLOB2 => "EV_EFI_PLATFORM_FIRMWARE_BLOB2",
        EV_EFI_HANDOFF_TABLES2 => "EV_EFI_HANDOFF_TABLES2",
        0x8000_000C => "EV_EFI_VARIABLE_BOOT2",
        0x8000_000D => "EV_EFI_GPT_EVENT2",
        0x8000_0010 => "EV_EFI_HCRTM_EVENT",
        EV_EFI_VARIABLE_AUTHORITY => "EV_EFI_VARIABLE_AUTHORITY",
        0x8000_00E1 => "EV_EFI_SPDM_FIRMWARE_BLOB",
        0x8000_00E2 => "EV_EFI_SPDM_FIRMWARE_CONFIG",
        0x8000_00E3 => "EV_EFI_SPDM_DEVICE_POLICY",
        0x8000_00E4 => "EV_EFI_SPDM_DEVICE_AUTHORITY",
        _ => return None,
    })
}

/// Longest text [`describe`] shows from event data.
const DESCRIBE_TEXT_MAX: usize = 96;

/// A one-line description of an event for display: the type name and what
/// the data says (a variable name, an action string, a firmware volume, a
/// partition count). Display only: the data is unauthenticated, and
/// nothing may be decided on this text.
pub fn describe(event_type: u32, data: &[u8]) -> String {
    let name = event_type_name(event_type)
        .map(str::to_string)
        .unwrap_or_else(|| format!("EV_{event_type:#010x}"));
    match detail(event_type, data) {
        Some(d) => format!("{name} {d}"),
        None => format!("{name} ({} bytes)", data.len()),
    }
}

fn detail(event_type: u32, data: &[u8]) -> Option<String> {
    let u64_at = |at: usize| -> Option<u64> {
        let b = data.get(at..at.checked_add(8)?)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    };
    match event_type {
        EV_NO_ACTION if data.starts_with(b"SP800-155 Event3") => {
            Some("SP800-155 Event3 (firmware reference record)".into())
        }
        EV_SEPARATOR => Some(hex::encode(data.get(..8).unwrap_or(data))),
        // EV_ACTION, EV_PLATFORM_CONFIG_FLAGS, EV_IPL, EV_EFI_ACTION:
        // strings (ASCII, or UTF-16LE as systemd-stub writes them).
        0x0000_0005 | EV_PLATFORM_CONFIG_FLAGS | EV_IPL | EV_EFI_ACTION => {
            Some(format!("\"{}\"", text(data)))
        }
        EV_EFI_VARIABLE_DRIVER_CONFIG
        | EV_EFI_VARIABLE_BOOT
        | 0x8000_000C
        | EV_EFI_VARIABLE_AUTHORITY => {
            // UEFI_VARIABLE_DATA: GUID, name length (UTF-16 units), data
            // length, name, data.
            let guid = data.get(..16)?;
            let name_len = usize::try_from(u64_at(16)?).ok()?;
            let data_len = usize::try_from(u64_at(24)?).ok()?;
            // Both lengths come from the event: a declared name length
            // near usize::MAX must give None, not an overflow.
            let name_end = name_len.checked_mul(2)?.checked_add(32)?;
            let name = data.get(32..name_end)?;
            let value = data.get(name_end..)?;
            let value_note = if value.len() != data_len {
                format!(", {data_len} bytes declared, {} present", value.len())
            } else if data_len <= 8 {
                format!(", {data_len} bytes: {}", hex::encode(value))
            } else {
                format!(", {data_len} bytes")
            };
            Some(format!(
                "{} {{{}}}{value_note}",
                utf16(name),
                guid_text(guid)
            ))
        }
        EV_EFI_BOOT_SERVICES_APPLICATION | 0x8000_0004 | 0x8000_0005 => {
            // UEFI_IMAGE_LOAD_EVENT: address, length, link-time address,
            // device path length, device path.
            let length = u64_at(8)?;
            let path_len = u64_at(24)?;
            Some(format!(
                "image of {length} bytes, device path of {path_len} bytes"
            ))
        }
        EV_EFI_GPT_EVENT => {
            // UEFI_GPT_DATA: the partition table header (its size at 12),
            // then the partition count.
            if !data.starts_with(b"EFI PART") {
                return None;
            }
            let header = u32::from_le_bytes(data.get(12..16)?.try_into().ok()?) as usize;
            let count = u64_at(header)?;
            Some(format!("GPT with {count} partitions"))
        }
        EV_EFI_PLATFORM_FIRMWARE_BLOB2 | EV_EFI_HANDOFF_TABLES2 => {
            // A length-prefixed description, then the blob's base and
            // length (BLOB2) or the table count (HANDOFF_TABLES2).
            let n = usize::from(*data.first()?);
            let what = data.get(1..1 + n)?;
            let what = what.strip_suffix(b"\0").unwrap_or(what);
            let (value, unit) = if event_type == EV_EFI_PLATFORM_FIRMWARE_BLOB2 {
                (u64_at(1 + n + 8)?, "bytes")
            } else {
                (u64_at(1 + n)?, "tables")
            };
            Some(format!("\"{}\", {value} {unit}", text(what)))
        }
        _ => None,
    }
}

/// Event data as text: UTF-16LE if it looks like it (every second byte
/// zero), otherwise bytes; one trailing NUL removed, non-printable
/// characters escaped, and cut at [`DESCRIBE_TEXT_MAX`] characters.
fn text(data: &[u8]) -> String {
    let utf16_like = data.len() >= 4
        && data.len().is_multiple_of(2)
        && data.iter().skip(1).step_by(2).all(|&b| b == 0)
        && data[0] != 0;
    let chars: Vec<u32> = if utf16_like {
        data.chunks_exact(2)
            .map(|c| u32::from(u16::from_le_bytes([c[0], c[1]])))
            .collect()
    } else {
        data.iter().map(|&b| u32::from(b)).collect()
    };
    let chars = match chars.split_last() {
        Some((0, rest)) => rest,
        _ => &chars[..],
    };
    escape(chars)
}

/// A UTF-16LE name (no terminator expected), escaped like [`text`].
fn utf16(data: &[u8]) -> String {
    let chars: Vec<u32> = data
        .chunks_exact(2)
        .map(|c| u32::from(u16::from_le_bytes([c[0], c[1]])))
        .collect();
    escape(&chars)
}

fn escape(chars: &[u32]) -> String {
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if i == DESCRIBE_TEXT_MAX {
            out.push_str("...");
            break;
        }
        match char::from_u32(c) {
            Some(ch) if (' '..='~').contains(&ch) && ch != '\\' && ch != '"' => out.push(ch),
            _ if c <= 0xFF => out.push_str(&format!("\\x{c:02x}")),
            _ => out.push_str(&format!("\\u{{{c:04x}}}")),
        }
    }
    out
}

/// A GUID (mixed-endian EFI_GUID) in its usual text form.
fn guid_text(g: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        hex::encode(&g[8..10]),
        hex::encode(&g[10..16])
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::sha384;

    const UBUNTU_C3_4: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-ubuntu-20261014/c3-standard-4.ccel");
    const UBUNTU_C3_4_QUOTE: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-ubuntu-20261014/c3-standard-4.quote");
    const UBUNTU_C3_8: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-ubuntu-20261014/c3-standard-8.ccel");
    const UBUNTU_C3_8_QUOTE: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-ubuntu-20261014/c3-standard-8.quote");
    const DEBIAN_C3_4: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-debian13-20261014/c3-standard-4.ccel");
    const DEBIAN_C3_4_QUOTE: &[u8] =
        include_bytes!("../tests/data/ccel/gce-c3-debian13-20261014/c3-standard-4.quote");
    const ACPI_TABLE: &[u8] = include_bytes!("../tests/data/ccel/acpi-ccel-table.bin");
    /// The log area size (LAML) on GCE C3.
    const LAML: usize = 0x40000;

    /// Every probe log with its quote.
    const PROBES: [(&str, &[u8], &[u8]); 3] = [
        ("ubuntu c3-standard-4", UBUNTU_C3_4, UBUNTU_C3_4_QUOTE),
        ("ubuntu c3-standard-8", UBUNTU_C3_8, UBUNTU_C3_8_QUOTE),
        ("debian13 c3-standard-4", DEBIAN_C3_4, DEBIAN_C3_4_QUOTE),
    ];

    /// The whole log area as the kernel shows it: the log, then 0xFF up
    /// to LAML (or at least 16 bytes of it).
    fn area(log: &[u8]) -> Vec<u8> {
        let mut a = log.to_vec();
        a.resize(LAML.max(log.len() + 16), 0xFF);
        a
    }

    /// A log with any Spec ID algorithm list: one event per `(mr_index,
    /// event_type, data)`, whose SHA-384 digest is SHA-384(data), whose
    /// other digests are 0x5a bytes, and whose digests are all zero for
    /// EV_NO_ACTION.
    fn synthetic(algs: &[(u16, u16)], events: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut spec = SPEC_ID_SIGNATURE.to_vec();
        spec.extend_from_slice(&0u32.to_le_bytes());
        spec.extend_from_slice(&[0, 2, 0, 2]);
        spec.extend_from_slice(&(algs.len() as u32).to_le_bytes());
        for (id, size) in algs {
            spec.extend_from_slice(&id.to_le_bytes());
            spec.extend_from_slice(&size.to_le_bytes());
        }
        spec.push(0);
        let mut log = Vec::new();
        log.extend_from_slice(&1u32.to_le_bytes());
        log.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        log.extend_from_slice(&[0; 20]);
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);
        for (mr, ty, data) in events {
            log.extend_from_slice(&mr.to_le_bytes());
            log.extend_from_slice(&ty.to_le_bytes());
            log.extend_from_slice(&(algs.len() as u32).to_le_bytes());
            for (id, size) in algs {
                log.extend_from_slice(&id.to_le_bytes());
                let d = if *ty == EV_NO_ACTION {
                    vec![0; usize::from(*size)]
                } else if *id == SHA384_ALG_ID {
                    sha384(data).0.to_vec()
                } else {
                    vec![0x5a; usize::from(*size)]
                };
                log.extend_from_slice(&d);
            }
            log.extend_from_slice(&(data.len() as u32).to_le_bytes());
            log.extend_from_slice(data);
        }
        log
    }

    const SHA384_ONLY: [(u16, u16); 1] = [(SHA384_ALG_ID, 48)];
    /// The length of a SHA-384-only Spec ID event (legacy header included).
    const SPEC_ID_LEN: usize = 32 + 33;

    fn err(log: &[u8]) -> String {
        parse(log).unwrap_err().to_string()
    }

    /// The probe logs parse, have the measured shape, and replay to the
    /// RTMRs of the quote taken on the same VM.
    #[test]
    fn probe_logs_replay_to_their_quotes() {
        for (name, log, quote) in PROBES {
            let ccel = parse(log).unwrap();
            assert_eq!(ccel.as_bytes(), log, "{name}");
            assert_eq!(ccel.spec_id_pcr_index(), 1, "{name}");
            assert_eq!(
                ccel.algorithms(),
                &[Algorithm {
                    id: SHA384_ALG_ID,
                    digest_size: 48
                }],
                "{name}"
            );
            assert_eq!(Some(ccel.replay()), quote_rtmrs(quote), "{name}");
            // RTMR3 is zero and no event extends it.
            assert_eq!(ccel.replay()[3], [0; 48], "{name}");
            assert!(ccel.mr_digests(3).is_empty(), "{name}");
            // The used length of the whole area is the log's length.
            assert_eq!(used_len(&area(log)).unwrap(), log.len(), "{name}");
            // The two SP800-155 Event3 records lead, with MR index 0.
            for e in &ccel.events()[..2] {
                assert_eq!(
                    (e.mr_index, e.event_type, e.rtmr()),
                    (0, EV_NO_ACTION, None)
                );
                assert!(ccel.event_data(e).starts_with(b"SP800-155 Event3"));
            }
            let counts: Vec<usize> = (0..4).map(|i| ccel.mr_digests(i).len()).collect();
            let expected = if name.starts_with("debian") {
                (96, vec![17, 8, 69, 0])
            } else {
                (111, vec![16, 7, 86, 0])
            };
            assert_eq!((ccel.events().len(), counts), expected, "{name}");
        }
        assert_eq!(UBUNTU_C3_4.len(), 43_347);
        assert_eq!(UBUNTU_C3_8.len(), 43_347);
        assert_eq!(DEBIAN_C3_4.len(), 38_760);
        // MRTD is Google's firmware; RTMR0 differs between machine types,
        // RTMR1..3 do not.
        for (_, _, quote) in PROBES {
            assert_eq!(
                hex::encode(&quote[MRTD_OFFSET..MRTD_OFFSET + 48]),
                "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9\
                 222c91618470e7f2b28ac360968270a5"
            );
        }
        let rtmrs = |q: &[u8]| quote_rtmrs(q).unwrap();
        assert_ne!(rtmrs(UBUNTU_C3_4_QUOTE)[0], rtmrs(UBUNTU_C3_8_QUOTE)[0]);
        assert_eq!(rtmrs(UBUNTU_C3_4_QUOTE)[1..], rtmrs(UBUNTU_C3_8_QUOTE)[1..]);
    }

    /// The probe VMs' ACPI CCEL table: the fields attestd checks.
    #[test]
    fn probe_acpi_table() {
        assert_eq!(ACPI_TABLE.len(), 56);
        assert_eq!(&ACPI_TABLE[..4], b"CCEL");
        assert_eq!(u32::from_le_bytes(ACPI_TABLE[4..8].try_into().unwrap()), 56);
        assert_eq!(ACPI_TABLE.iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
        assert_eq!(ACPI_TABLE[36], 2); // CC type: TDX
        let laml = u64::from_le_bytes(ACPI_TABLE[40..48].try_into().unwrap());
        assert_eq!(laml, LAML as u64);
    }

    /// The c3-standard-4 and c3-standard-8 logs of the same image differ
    /// only in the TD HOB and the three ACPI DATA digests (RTMR0). Two
    /// boot application events differ in their data only (load addresses),
    /// which no digest covers.
    #[test]
    fn machine_types_differ_only_in_the_hob_and_acpi_events() {
        let a = parse(UBUNTU_C3_4).unwrap();
        let b = parse(UBUNTU_C3_8).unwrap();
        assert_eq!(a.events().len(), b.events().len());
        let mut digest_diffs = vec![];
        let mut data_diffs = vec![];
        for (i, (x, y)) in a.events().iter().zip(b.events()).enumerate() {
            assert_eq!(
                (x.mr_index, x.event_type),
                (y.mr_index, y.event_type),
                "event {i}"
            );
            if x.digest != y.digest {
                digest_diffs.push((i, x.mr_index, x.event_type));
            } else if a.event_data(x) != b.event_data(y) {
                data_diffs.push((i, x.event_type));
            }
        }
        assert_eq!(
            digest_diffs,
            vec![
                (2, 1, EV_EFI_HANDOFF_TABLES2),
                (10, 1, EV_PLATFORM_CONFIG_FLAGS),
                (11, 1, EV_PLATFORM_CONFIG_FLAGS),
                (12, 1, EV_PLATFORM_CONFIG_FLAGS),
            ]
        );
        assert_eq!(
            data_diffs,
            vec![
                (20, EV_EFI_BOOT_SERVICES_APPLICATION),
                (25, EV_EFI_BOOT_SERVICES_APPLICATION)
            ]
        );
        for i in [2, 10, 11, 12] {
            assert_eq!(a.events()[i].rtmr(), Some(0));
        }
    }

    #[test]
    fn descriptions_of_the_probe_events() {
        let c = parse(UBUNTU_C3_4).unwrap();
        let d: Vec<String> = c.events().iter().map(|e| c.describe(e)).collect();
        for (i, want) in [
            (
                0,
                "EV_NO_ACTION SP800-155 Event3 (firmware reference record)",
            ),
            (2, "EV_EFI_HANDOFF_TABLES2 \"TdxTable\", 1 tables"),
            (
                3,
                "EV_EFI_PLATFORM_FIRMWARE_BLOB2 \"Fv(48DB5E17-707C-472D-91CD-1613E7EF51B0)\", \
                 131072 bytes",
            ),
            (
                4,
                "EV_EFI_VARIABLE_DRIVER_CONFIG SecureBoot \
                 {8be4df61-93ca-11d2-aa0d-00e098032b8c}, 1 bytes: 00",
            ),
            (9, "EV_SEPARATOR 00000000"),
            (10, "EV_PLATFORM_CONFIG_FLAGS \"ACPI DATA\""),
            (
                13,
                "EV_EFI_VARIABLE_BOOT BootOrder {8be4df61-93ca-11d2-aa0d-00e098032b8c}, \
                 6 bytes: 020001000000",
            ),
            (
                17,
                "EV_EFI_ACTION \"Calling EFI Application from Boot Option\"",
            ),
            (19, "EV_EFI_GPT_EVENT GPT with 4 partitions"),
            (
                20,
                "EV_EFI_BOOT_SERVICES_APPLICATION image of 966664 bytes, device path of 132 \
                 bytes",
            ),
            (21, "EV_IPL \"MokList\""),
            (
                23,
                "EV_EFI_VARIABLE_AUTHORITY SbatLevel {605dab50-e046-4300-abb6-3dd810dd8b23}, \
                 18 bytes",
            ),
        ] {
            assert_eq!(d[i], want, "event {i}");
        }
        // Unknown types, malformed data, control characters and long text
        // are shown safely.
        assert_eq!(describe(0x1234, b"xyz"), "EV_0x00001234 (3 bytes)");
        assert_eq!(
            describe(EV_EFI_VARIABLE_BOOT, &[0; 10]),
            "EV_EFI_VARIABLE_BOOT (10 bytes)"
        );
        assert_eq!(
            describe(EV_EFI_GPT_EVENT, b"EFI PART"),
            "EV_EFI_GPT_EVENT (8 bytes)"
        );
        assert_eq!(
            describe(EV_EFI_ACTION, b"a\"b\\c\n\0"),
            "EV_EFI_ACTION \"a\\x22b\\x5cc\\x0a\""
        );
        assert_eq!(describe(EV_IPL, &[b'a', 0, b'b', 0, 0, 0]), "EV_IPL \"ab\"");
        assert_eq!(
            describe(EV_IPL, &[b'a', 1, 0xF0, 0]),
            "EV_IPL \"a\\x01\\xf0\""
        );
        // A UEFI_VARIABLE_DATA name length whose UTF-16 size overflows,
        // whose size plus the 32-byte header overflows, or that just fits
        // in usize; a GPT header size at the top of the u32 range.
        for name_len in [u64::MAX, 0x7FFF_FFFF_FFFF_FFF8, 0x7FFF_FFFF_FFFF_FFEF] {
            let mut var = vec![0u8; 40];
            var[16..24].copy_from_slice(&name_len.to_le_bytes());
            assert_eq!(
                describe(EV_EFI_VARIABLE_BOOT, &var),
                "EV_EFI_VARIABLE_BOOT (40 bytes)",
                "{name_len:#x}"
            );
        }
        let mut gpt = b"EFI PART".to_vec();
        gpt.extend_from_slice(&[0, 0, 1, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            describe(EV_EFI_GPT_EVENT, &gpt),
            "EV_EFI_GPT_EVENT (16 bytes)"
        );
        let long = describe(EV_EFI_ACTION, &[b'x'; 500]);
        assert!(long.ends_with("x...\""), "{long}");
        assert!(long.len() < 140, "{long}");
        assert_eq!(
            event_type_name(EV_PLATFORM_CONFIG_FLAGS),
            Some("EV_PLATFORM_CONFIG_FLAGS")
        );
        assert_eq!(event_type_name(0x0000_000F), Some("EV_NONHOST_CODE"));
        assert_eq!(event_type_name(0x8000_00FF), None);
    }

    #[test]
    fn quote_offsets() {
        assert_eq!(
            (0..4).map(rtmr_offset).collect::<Vec<_>>(),
            vec![376, 424, 472, 520]
        );
        // The TD report body follows the 48-byte quote header; its fields
        // are TEE_TCB_SVN 16, MRSEAM 48, MRSIGNERSEAM 48, SEAMATTRIBUTES 8,
        // TD_ATTRIBUTES 8, XFAM 8, MRTD 48, MRCONFIGID 48, MROWNER 48,
        // MROWNERCONFIG 48, RTMR0..3 4 x 48, REPORTDATA 64.
        assert_eq!(TD_ATTRIBUTES_OFFSET, 48 + 16 + 48 + 48 + 8);
        assert_eq!(XFAM_OFFSET, TD_ATTRIBUTES_OFFSET + 8);
        assert_eq!(MRTD_OFFSET, XFAM_OFFSET + 8);
        assert_eq!(MROWNER_OFFSET, MRTD_OFFSET + 48 + 48);
        assert_eq!(RTMR_OFFSET, MROWNER_OFFSET + 48 + 48);
        assert_eq!(REPORT_DATA_OFFSET, rtmr_offset(RTMR_COUNT));
        assert_eq!(REPORT_DATA_OFFSET + 64, 0x278);
        let q = UBUNTU_C3_4_QUOTE;
        let le = |at: usize| u64::from_le_bytes(q[at..at + 8].try_into().unwrap());
        assert_eq!(le(TD_ATTRIBUTES_OFFSET), 0x1000_0000);
        assert_eq!(le(XFAM_OFFSET), 0x602e7);
        // The probe asked for 64 zero bytes of REPORTDATA.
        assert_eq!(q[REPORT_DATA_OFFSET..REPORT_DATA_OFFSET + 64], [0; 64]);
        assert_eq!(quote_rtmrs(&q[..REPORT_DATA_OFFSET - 1]), None);
        assert!(quote_rtmrs(&q[..REPORT_DATA_OFFSET]).is_some());
    }

    /// A synthetic log replays as specified, and its events are reported
    /// per RTMR.
    #[test]
    fn synthetic_replay() {
        let log = synthetic(
            &[(0x000B, 32), (SHA384_ALG_ID, 48), (0x0004, 20)],
            &[
                (0, EV_NO_ACTION, b"note"),
                (1, EV_SEPARATOR, b"a"),
                (3, EV_IPL, b"b"),
                (1, EV_SEPARATOR, b"c"),
                (4, EV_IPL, b"d"),
            ],
        );
        let c = parse(&log).unwrap();
        let ext = |r: [u8; 48], d: &[u8]| -> [u8; 48] {
            let mut x = r.to_vec();
            x.extend_from_slice(&sha384(d).0);
            sha384(&x).0
        };
        let zero = [0u8; 48];
        assert_eq!(
            c.replay(),
            [
                ext(ext(zero, b"a"), b"c"),
                zero,
                ext(zero, b"b"),
                ext(zero, b"d")
            ]
        );
        assert_eq!(c.mr_digests(0), vec![sha384(b"a").0, sha384(b"c").0]);
        assert!(c.mr_digests(1).is_empty());
        assert!(c.mr_digests(4).is_empty());
        assert_eq!(c.events().len(), 5);
        assert_eq!(c.event_data(&c.events()[2]), b"b");
        // An empty log (the Spec ID event only) replays to zero.
        let empty = synthetic(&SHA384_ONLY, &[]);
        assert_eq!(parse(&empty).unwrap().replay(), [zero; 4]);
        // The Spec ID event's PCR index may be 0.
        let mut pcr0 = empty.clone();
        pcr0[0] = 0;
        assert_eq!(parse(&pcr0).unwrap().spec_id_pcr_index(), 0);
        // A hand-made event with an MR index parse() refuses extends
        // nothing.
        let odd = CcelEvent {
            mr_index: 0,
            event_type: EV_SEPARATOR,
            digest: zero,
            data: 0..0,
        };
        assert_eq!(odd.rtmr(), None);
    }

    /// encode() writes what parse() reads, as Google's TDVF lays it out.
    #[test]
    fn encode_round_trip() {
        let events = [
            LogEvent {
                mr_index: 0,
                event_type: EV_NO_ACTION,
                digest: [0; 48],
                data: b"SP800-155 Event3",
            },
            LogEvent::measured(1, EV_PLATFORM_CONFIG_FLAGS, b"ACPI DATA"),
            LogEvent::measured(2, EV_EFI_ACTION, b"Exit Boot Services Invocation"),
        ];
        let log = encode(&events);
        assert_eq!(log[..SPEC_ID_LEN], UBUNTU_C3_4[..SPEC_ID_LEN]);
        assert_eq!(
            log,
            synthetic(
                &SHA384_ONLY,
                &[
                    (0, EV_NO_ACTION, b"SP800-155 Event3"),
                    (1, EV_PLATFORM_CONFIG_FLAGS, b"ACPI DATA"),
                    (2, EV_EFI_ACTION, b"Exit Boot Services Invocation"),
                ]
            )
        );
        let c = parse(&log).unwrap();
        for (e, want) in c.events().iter().zip(&events) {
            assert_eq!(
                (e.mr_index, e.event_type, e.digest, c.event_data(e)),
                (want.mr_index, want.event_type, want.digest, want.data)
            );
        }
        assert_eq!(used_len(&area(&log)).unwrap(), log.len());
    }

    /// A flipped digest byte still parses, but the replay no longer
    /// matches the quote.
    #[test]
    fn a_flipped_digest_changes_the_replay() {
        let c = parse(UBUNTU_C3_4).unwrap();
        let e = &c.events()[17];
        assert_eq!(e.rtmr(), Some(1));
        // The SHA-384 digest is the 48 bytes before the event size.
        let digest_at = e.data.start - 4 - 48;
        let mut log = UBUNTU_C3_4.to_vec();
        log[digest_at] ^= 1;
        let flipped = parse(&log).unwrap();
        assert_ne!(flipped.replay()[1], c.replay()[1]);
        assert_eq!(flipped.replay()[0], c.replay()[0]);
        assert_ne!(Some(flipped.replay()), quote_rtmrs(UBUNTU_C3_4_QUOTE));
    }

    #[test]
    fn truncated_and_trailing_bytes_are_refused() {
        for cut in [1, 4, 50, 100] {
            let e = err(&UBUNTU_C3_4[..UBUNTU_C3_4.len() - cut]);
            assert!(e.contains("event 110 at offset 43241: "), "{cut}: {e}");
        }
        assert!(err(&UBUNTU_C3_4[..20]).contains("Spec ID event at offset 8 needs 20 bytes"));
        assert!(err(&[]).contains("Spec ID event at offset 0 needs 4 bytes"));
        // Bytes after the last event: filler, zeros, a partial header.
        for tail in [&[0xFF; 4][..], &[0xFF; 1], &[0; 8], &[1, 0, 0, 0]] {
            let mut log = UBUNTU_C3_4.to_vec();
            log.extend_from_slice(tail);
            let e = err(&log);
            assert!(e.contains("event 111 at offset 43347: "), "{tail:?}: {e}");
        }
    }

    #[test]
    fn digest_rules() {
        // No SHA-384 in the Spec ID event.
        let log = synthetic(&[(0x000B, 32)], &[(1, EV_SEPARATOR, b"x")]);
        assert!(err(&log).contains("does not list SHA-384"), "{}", err(&log));
        // SHA-384 with another digest size.
        let log = synthetic(&[(SHA384_ALG_ID, 32)], &[]);
        assert!(err(&log).contains("SHA-384 a digest size of 32"));
        // A digest count other than the algorithm count.
        let mut log = synthetic(&SHA384_ONLY, &[(1, EV_SEPARATOR, b"x")]);
        for count in [2, 0] {
            log[SPEC_ID_LEN + 8] = count;
            let e = err(&log);
            assert!(
                e.contains(&format!("{count} digests, but the Spec ID event lists 1")),
                "{e}"
            );
        }
        // Digests in another order than the Spec ID event's.
        let algs = [(SHA384_ALG_ID, 48), (0x000B, 32)];
        let mut log = synthetic(&algs, &[(1, EV_SEPARATOR, b"x")]);
        let first = 32 + 29 + 8;
        log[first + 12] = 0x0B;
        assert!(
            err(&log).contains("algorithm 0x000b where the Spec ID event's order has 0x000c"),
            "{}",
            err(&log)
        );
        // Duplicate and zero-size algorithms.
        let log = synthetic(&[(SHA384_ALG_ID, 48), (SHA384_ALG_ID, 48)], &[]);
        assert!(err(&log).contains("algorithm 0x000c twice"));
        let log = synthetic(&[(SHA384_ALG_ID, 48), (0x0012, 0)], &[]);
        assert!(err(&log).contains("zero digest size"));
        // Up to 8 algorithms; extra banks are allowed and skipped.
        let banks = |n: u16| -> Vec<(u16, u16)> {
            (0..n)
                .map(|i| {
                    if i == 3 {
                        (SHA384_ALG_ID, 48)
                    } else {
                        (0x20 + i, 32)
                    }
                })
                .collect()
        };
        let log = synthetic(&banks(8), &[(2, EV_SEPARATOR, b"x")]);
        assert_eq!(parse(&log).unwrap().mr_digests(1), vec![sha384(b"x").0]);
        assert!(err(&synthetic(&banks(9), &[])).contains("lists 9 algorithms, not 1 to 8"));
        assert!(err(&synthetic(&[], &[])).contains("lists 0 algorithms"));
    }

    #[test]
    fn mr_index_rules() {
        let one = |mr: u32, ty: u32| synthetic(&SHA384_ONLY, &[(mr, ty, b"x")]);
        // MR 0 on a measured event, MR 5, the terminator value.
        for mr in [0, 5, TERMINATOR] {
            let e = err(&one(mr, EV_SEPARATOR));
            assert!(
                e.contains(&format!("type 0x00000004 with MR index {mr}, not 1 to 4")),
                "{mr}: {e}"
            );
        }
        for mr in 1..=4 {
            parse(&one(mr, EV_SEPARATOR)).unwrap();
        }
        // EV_NO_ACTION: MR 0 to 4, all-zero digests.
        for mr in 0..=4 {
            parse(&one(mr, EV_NO_ACTION)).unwrap();
        }
        assert!(err(&one(5, EV_NO_ACTION)).contains("EV_NO_ACTION with MR index 5"));
        let mut log = one(1, EV_NO_ACTION);
        log[SPEC_ID_LEN + 14 + 47] = 1;
        assert!(err(&log).contains("EV_NO_ACTION with a non-zero digest"));
        // Also when only another bank's digest is non-zero.
        let mut log = synthetic(
            &[(SHA384_ALG_ID, 48), (0x000B, 32)],
            &[(0, EV_NO_ACTION, b"")],
        );
        let last = log.len() - 4 - 1;
        log[last] = 1;
        assert!(err(&log).contains("EV_NO_ACTION with a non-zero digest"));
    }

    #[test]
    fn size_rules() {
        // An event size beyond the end, up to u32::MAX.
        for size in [2u32, 1000, u32::MAX] {
            let mut log = synthetic(&SHA384_ONLY, &[(1, EV_SEPARATOR, b"x")]);
            let at = log.len() - 1 - 4;
            log[at..at + 4].copy_from_slice(&size.to_le_bytes());
            let e = err(&log);
            assert!(
                e.contains(&format!(
                    "event 0 at offset 65: event data at offset 131 needs {size}"
                )),
                "{size}: {e}"
            );
        }
        // At most 4096 events.
        let events: Vec<(u32, u32, &[u8])> = (0..MAX_EVENTS)
            .map(|_| (1, EV_SEPARATOR, &b""[..]))
            .collect();
        let log = synthetic(&SHA384_ONLY, &events);
        assert_eq!(parse(&log).unwrap().events().len(), MAX_EVENTS);
        assert_eq!(used_len(&area(&log)).unwrap(), log.len());
        let mut more = events.clone();
        more.push((1, EV_SEPARATOR, b""));
        let log = synthetic(&SHA384_ONLY, &more);
        assert!(err(&log).contains("more than 4096 events"));
        assert!(
            used_len(&area(&log))
                .unwrap_err()
                .to_string()
                .contains("more than 4096 events")
        );
    }

    #[test]
    fn spec_id_rules() {
        let good = synthetic(&SHA384_ONLY, &[(1, EV_SEPARATOR, b"x")]);
        parse(&good).unwrap();
        let edit = |at: usize, v: u8| {
            let mut l = good.clone();
            l[at] = v;
            err(&l)
        };
        // PCR index 2, another event type, a non-zero SHA-1 digest, a
        // wrong signature.
        assert!(edit(0, 2).contains("PCR index 2, not 0 or 1"));
        assert!(edit(4, 4).contains("not EV_NO_ACTION"));
        assert!(edit(27, 1).contains("Spec ID event has a non-zero digest"));
        assert!(edit(32 + 14, b'4').contains("not a \"Spec ID Event03\" event"));
        assert!(edit(32 + 15, b'X').contains("not a \"Spec ID Event03\" event"));
        // A vendorInfoSize inconsistent with the event size.
        assert!(
            edit(32 + 32, 1).contains("vendorInfoSize 1 make it 34"),
            "{}",
            edit(32 + 32, 1)
        );
        // An event size too short for the fixed fields, or for the
        // algorithms.
        assert!(edit(28, 20).contains("not a \"Spec ID Event03\" event"));
        assert!(edit(32 + 24, 3).contains("33 bytes, too short for 3 algorithms"));
        // A Spec ID event one byte longer than its fields: the extra byte
        // sits inside the event, and the legacy event size covers it.
        let mut l = good.clone();
        l.insert(SPEC_ID_LEN, 0);
        l[28..32].copy_from_slice(&34u32.to_le_bytes());
        assert!(
            err(&l).contains(
                "the Spec ID event is 34 bytes, but its 1 algorithms and \
                 vendorInfoSize 0 make it 33"
            ),
            "{}",
            err(&l)
        );
        // The legacy header must hold its event.
        let mut l = good.clone();
        l[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(err(&l).contains("Spec ID event at offset 32 needs 4294967295 bytes"));
    }

    #[test]
    fn used_len_rules() {
        // The used part ends at the terminator; the rest must be 0xFF.
        let a = area(UBUNTU_C3_4);
        assert_eq!(used_len(&a).unwrap(), 43_347);
        for at in [43_351, 50_000, LAML - 1] {
            let mut bad = a.clone();
            bad[at] = 0xFE;
            let e = used_len(&bad).unwrap_err().to_string();
            assert!(
                e.contains(&format!("0xFF filler at offset {at}")),
                "{at}: {e}"
            );
        }
        // A damaged terminator is parsed as a record, and refused.
        let mut bad = a.clone();
        bad[43_347] = 0xFE;
        let e = used_len(&bad).unwrap_err().to_string();
        assert!(e.contains("event 111 at offset 43347: "), "{e}");
        // A log that fills the area exactly, and one followed by fewer than
        // four filler bytes.
        assert_eq!(used_len(UBUNTU_C3_4).unwrap(), UBUNTU_C3_4.len());
        let mut short = UBUNTU_C3_4.to_vec();
        short.extend_from_slice(&[0xFF; 3]);
        assert_eq!(used_len(&short).unwrap(), UBUNTU_C3_4.len());
        short[UBUNTU_C3_4.len() + 2] = 0;
        assert!(used_len(&short).is_err());
        // Zero filler (another firmware's convention) is refused.
        let mut zeros = UBUNTU_C3_4.to_vec();
        zeros.resize(LAML, 0);
        assert!(used_len(&zeros).is_err());
        // An area of filler only, or an empty one, has no Spec ID event.
        assert!(used_len(&[0xFF; 64]).is_err());
        assert!(used_len(&[]).is_err());
        // An event whose data ends in 0xFF keeps its bytes: the filler is
        // found by parsing, not by trimming.
        let data = [1, 0xFF, 0xFF, 0xFF, 0xFF];
        let log = synthetic(&SHA384_ONLY, &[(1, EV_IPL, &data)]);
        let a = area(&log);
        let used = used_len(&a).unwrap();
        assert_eq!(used, log.len());
        let c = parse(&a[..used]).unwrap();
        assert_eq!(c.event_data(&c.events()[0]), data);
        // A malformed record before the filler is an error, not the end.
        let mut l = log.clone();
        l.extend_from_slice(&[5, 0, 0, 0]);
        let a = area(&l);
        assert!(
            used_len(&a)
                .unwrap_err()
                .to_string()
                .contains("event 1 at offset")
        );
    }
}
