// SPDX-License-Identifier: Apache-2.0

//! Claim identifiers and assumption texts used in the claim tree.
//!
//! The top level of the tree is the platform-independent claim catalog
//! (P1 to P4, S1, D1, W1, W2, F1; ARCHITECTURE.md section 7, defined in
//! full in docs/design.md section 7). Each top-level claim's
//! children are the individual checks, identified by the stable ids of
//! `vopenshell_protocol::claims::ids` plus the few defined here. A boot has
//! one deployment and one sandbox, so every check occurs once and its id is
//! unqualified. Every id in a tree is unique; a duplicate fails
//! [`TREE_UNIQUE_IDS`].

pub use vopenshell_protocol::claims::ids::*;

/// P1: genuine TEE (signed hardware evidence, debug off, TCB floor).
pub const P1: &str = "P1";
/// P2: the report, the measurement register and the ledger describe the
/// same VM and boot.
pub const P2: &str = "P2";
/// P3: machine identity.
pub const P3: &str = "P3";
/// P4: launch firmware.
pub const P4: &str = "P4";
/// S1: system image of the release.
pub const S1: &str = "S1";
/// D1: owner-endorsed deployment, recorded before use.
pub const D1: &str = "D1";
/// W1: workload image, container configuration and reported policy.
pub const W1: &str = "W1";
/// W2: the deployment closed, nothing changed since read-back.
pub const W2: &str = "W2";
/// F1: freshness and channel binding.
pub const F1: &str = "F1";

/// Mock report equals `mock_report_bytes(rd)`.
pub const PLATFORM_MOCK_REPORT_DATA: &str = "platform.mock.report_data";
/// Mock quote: qd and the mock signer's signature over the PCRs.
pub const PLATFORM_MOCK_QUOTE: &str = "platform.mock.quote";
/// The mock platform has no machine identity.
pub const PLATFORM_MOCK_IDENTITY: &str = "platform.mock.identity";
/// Firmware PCRs (0 and 2) equal the manifest.
pub const BOOT_FIRMWARE: &str = "boot.firmware";
/// SNP MEASUREMENT (Google firmware), reported for information.
pub const BOOT_SNP_MEASUREMENT: &str = "boot.snp_measurement";
/// TDX MRTD (the TD's initial contents: Google firmware) equals the
/// manifest's reference value. Without RTMR references in the manifest,
/// RTMR0..3 and XFAM are reported for information in its detail; with them
/// they are appraised by the claims below.
pub const BOOT_TDX_MRTD: &str = "boot.tdx_mrtd";
/// TDX RTMR0 equals a candidate of the RTMR0 template (the release's CFV
/// and Secure Boot events with a recorded host's TD HOB, ACPI tables and
/// boot variables), and the TD attributes and XFAM are that host's (RTMR
/// references only).
pub const BOOT_TDX_RTMR0: &str = "boot.tdx_rtmr0";
/// TDX RTMR1 equals the manifest's predicted value (RTMR references only).
pub const BOOT_TDX_RTMR1: &str = "boot.tdx_rtmr1";
/// TDX RTMR2 equals the manifest's predicted value (RTMR references only).
pub const BOOT_TDX_RTMR2: &str = "boot.tdx_rtmr2";
/// TDX RTMR3 is zero, with no RTMR3 event in the CC event log (RTMR
/// references only).
pub const BOOT_TDX_RTMR3: &str = "boot.tdx_rtmr3";
/// The CC event log, when the evidence carries one, replays to RTMR0..3;
/// INFO without one (RTMR references only, never required).
pub const BOOT_TDX_CCEL: &str = "boot.tdx_ccel";
/// Every claim id in the tree is unique (a duplicate could hide a claim).
pub const TREE_UNIQUE_IDS: &str = "tree.unique_ids";
/// Stage `pre-deploy`: evidence-time `live` lists no container (no
/// OpenShell or unknown container) and every critical unit is running.
pub const LIVE_PREDEPLOY: &str = "live.predeploy";

/// Why the provisioning certificate's `notAfter` does not end admin access
/// (one text for the assumptions, claim details and not-proven items).
macro_rules! open_admin_connections_outlive_not_after {
    () => {
        "pinned OpenShell checks the client certificate's validity only when a TLS connection is established and keeps the authenticated identity for that connection, so an admin connection opened before notAfter can keep working after it (notAfter is no cutoff for admin access)"
    };
}

/// Why the provisioning certificate's `notAfter` bounds only new admin
/// connections: the pinned gateway checks a client certificate's validity
/// during the TLS handshake and authorizes every later RPC on that
/// connection with the identity it kept, without an expiry check.
pub const NOT_AFTER_OPEN_CONNECTIONS: &str = open_admin_connections_outlive_not_after!();

/// Assumption texts.
pub mod assumptions {
    /// gcp-snp: the vTPM (PCRs, ledger register, quote) is managed by
    /// Google's host.
    pub const GOOGLE_HOST: &str = "Google host trusted (vTPM host-managed)";
    /// gcp-snp: the report/quote binding is made by guest code.
    pub const SNP_GUEST_BINDING: &str =
        "the SNP report and the vTPM quote are bound by measured guest code, not by hardware";
    /// gcp-tdx: the quote binding is made by guest code.
    pub const TDX_GUEST_BINDING: &str =
        "the TDX quote and the vTPM quote are bound by measured guest code, not by hardware";
    /// Mock platform.
    pub const MOCK: &str = "mock platform: nothing is proven about hardware";
    /// Golden PCRs: the manifest's reference values, whose provenance the
    /// verifier cannot see.
    pub const GOLDEN_REFERENCES: &str = "the release manifest's golden PCR values are trusted reference values; the verifier compares them but does not verify how they were obtained";
    /// Firmware reference values.
    pub const FIRMWARE_REFERENCES: &str = "the firmware reference values (PCR 0 and 2) are the release manifest's, not checked against Google's signed launch endorsement";
    /// gcp-tdx: the MRTD reference value.
    pub const MRTD_TOFU: &str = "the MRTD reference value is a trust-on-first-use recording, not Google's signed launch endorsement";
    /// Policy provenance.
    pub const POLICY_REPORTED: &str = "the effective policy and its hash are reported by OpenShell (measured code); the verifier compares the reported policy with the admitted one but does not recompute the hash";
    /// Provider-contributed network rules.
    pub const PROVIDER_PROFILES: &str = "network rules contributed by providers come from the release's provider profiles; the verifier lists them but does not check their content";
    /// Policy enforcement inside the agent process.
    pub const POLICY_IN_PROCESS: &str =
        "that the policy is in force inside the agent process is not proven";
    /// The closing step rests on the TCB.
    pub const CLOSE_TCB: &str = "the closing step is enforced by measured code (kernel, Docker, OpenShell gateway, vopenshell services) without exploitable bugs; OpenShell has no single-deployment mode";
    /// What CLOSED guarantees, and its limits.
    pub const CLOSED: &str = concat!(
        "after CLOSED no admin credential exists, provided no root compromise of the CVM occurred before CLOSED; a credential copied before CLOSED can open new admin connections until the provisioning certificate's notAfter (by the guest clock, which the host influences); ",
        open_admin_connections_outlive_not_after!()
    );
    /// What `policy.landlock` does not cover: nothing checks the image.
    pub const IMAGE_NOT_CHECKED: &str = "the Landlock rules are checked on the policy text only: nothing checks the image, whose symbolic links can make a listed path lead elsewhere, so they do not bind a malicious image; the verifier cannot see image contents";
    /// Machine identity comes from Google's AK certificate.
    pub const GOOGLE_AK_CA: &str =
        "Google's EK/AK CA issues AK certificates only for the named instance";
    /// gcp-tdx with `--tdx-anchor td`: what anchors the ledger.
    pub const TD_LEDGER: &str = "REPORTDATA is written by the measured attestd of the image RTMR1 and RTMR2 identify, from its in-memory ledger; on Linux 6.12 any guest root process can request a quote with any REPORTDATA, so the binding shows attestd's ledger at evidence time only if guest root was never compromised before it (REPORTDATA is not an extend-only register)";
    /// gcp-tdx with RTMR references: what the RTMR predictions rest on.
    pub const RTMR_PREDICTED: &str = "RTMR1, RTMR2 and RTMR0's Secure Boot events are the release manifest's, which the documented reproducible build computes from uki.efi and disk.raw; initrd, ucode and devicetree addons, which systemd-stub 257 measures only into the TPM, are excluded only because the appraised Secure Boot state shows db holds only the UKI's hash";
    /// gcp-tdx with RTMR references: MRTD and the CFV.
    pub const FIRMWARE_COMPUTED: &str = "MRTD and RTMR0's CFV are computed from Google's published TDVF binary; Google's signed launch endorsement is not checked by the verifier";
    /// gcp-tdx with RTMR references: the host-supplied inputs of RTMR0
    /// and the TD configuration.
    pub const RTMR0_HOSTS: &str = "the TD HOB, ACPI tables, boot variables, TD attributes and XFAM are supplied by the host and compared with reviewed recordings per machine type; the ACPI AML is not inspected; the UEFI variable store is host-backed (a variable written in the guest persists across stop and start), so that the firmware enforces the Secure Boot databases RTMR0 measured also rests on the host";
    /// gcp-tdx with RTMR references: MROWNER.
    pub const MROWNER_HOST: &str =
        "MROWNER is set by Google's host: it names an instance only if the host is honest";
}
