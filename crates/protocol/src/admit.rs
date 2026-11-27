// SPDX-License-Identifier: Apache-2.0

//! The shared pre-ADMIT predicate (design section 0).
//!
//! After ADMIT a failure is a FAULT, so every check that can be made before
//! ADMIT is made before ADMIT, and a failure before ADMIT writes no ledger
//! event and leaves deploy open. [`admit_check`] is that check, in one
//! place: the client runs it after it signs and before it uploads, the
//! endpoint before it accepts an upload, and the
//! controller again (plus the policy checks of `vopenshell-policy-check`
//! and the uploaded tar's SHA-256; the image's contents are not read)
//! right before it appends ADMIT. attestd runs
//! the part that needs no secrets ([`LedgerTracker`] at append) as defense
//! in depth.

use crate::deploy::{DeploySecrets, SignedDeployRequest};
use crate::error::Result;
use crate::tracker::LedgerTracker;

/// What an accepted request will upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmitPlan {
    /// The deploy body's Content-Length: the tar's size for an upload, 0
    /// ([`crate::deploy::ImageSource::upload_len`]).
    pub upload_len: u64,
}

/// Checks a signed deploy request and its secrets before anything is
/// uploaded or recorded:
/// - [`LedgerTracker::dry_run_admit`]: deploy is open (the ledger is at
///   GATEWAY_READY: one deployment per boot); the request is valid
///   ([`crate::deploy::DeployRequest::validate`]: version 5, the image
///   source and its size, the callers, providers and sandbox), for this
///   boot and access mode, and signed by the OWNER_KEY with
///   `verify_strict` (the owner key may be one of its callers: listing it
///   is how the owner calls);
/// - the provisioning certificate is still valid at `now_unix_secs` (the
///   guest clock is influenced by the host);
/// - [`DeploySecrets::validate_for`]: credentials only for the request's
///   providers.
pub fn admit_check(
    tracker: &LedgerTracker,
    signed: &SignedDeployRequest,
    secrets: &DeploySecrets,
    now_unix_secs: u64,
) -> Result<AdmitPlan> {
    tracker.dry_run_admit(signed)?;
    tracker.check_provision_cert(now_unix_secs)?;
    let req = &signed.request;
    secrets.validate_for(req)?;
    Ok(AdmitPlan {
        upload_len: req.image.upload_len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::Base64Bytes;
    use crate::common::AccessMode;
    use crate::deploy::{DeployRequest, ImageSource, MAX_IMAGE_BYTES};
    use crate::tracker::tests::{Harness, NOT_AFTER, request, sign};
    use std::collections::BTreeMap;

    const NOW: u64 = NOT_AFTER - 3600;

    fn gh_secrets() -> DeploySecrets {
        let mut secrets = DeploySecrets::default();
        secrets.provider_credentials.insert(
            "gh".into(),
            BTreeMap::from([("GITHUB_TOKEN".to_string(), "x".to_string())]),
        );
        secrets
    }

    #[test]
    fn accepts_and_plans_the_upload() {
        let h = Harness::boot(AccessMode::Restricted);
        let r = request(AccessMode::Restricted);
        let plan = admit_check(&h.tracker, &sign(&r), &gh_secrets(), NOW).unwrap();
        assert_eq!(plan.upload_len, 1024);
        let largest = DeployRequest {
            image: ImageSource::Upload {
                tar_sha256: crate::bytes::Digest32([1; 32]),
                tar_size: MAX_IMAGE_BYTES,
            },
            ..r
        };
        let plan = admit_check(&h.tracker, &sign(&largest), &gh_secrets(), NOW).unwrap();
        assert_eq!(plan.upload_len, MAX_IMAGE_BYTES);
    }

    #[test]
    fn refuses_bad_secrets_expired_cert_and_closed_deploy() {
        let mut h = Harness::boot(AccessMode::Restricted);
        let r = request(AccessMode::Restricted);
        let signed = sign(&r);
        admit_check(&h.tracker, &signed, &gh_secrets(), NOW).unwrap();
        // Credentials for an undeclared provider.
        let mut bad = gh_secrets();
        bad.provider_credentials.insert("x".into(), BTreeMap::new());
        assert!(admit_check(&h.tracker, &signed, &bad, NOW).is_err());
        // The provisioning certificate expired.
        let e = admit_check(&h.tracker, &signed, &gh_secrets(), NOT_AFTER).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
        // A bad signature is refused before the secrets.
        let mut forged = signed.clone();
        forged.signature_b64 = Base64Bytes(vec![1; 64]);
        let e = admit_check(&h.tracker, &forged, &gh_secrets(), NOW).unwrap_err();
        assert!(e.to_string().contains("does not verify"), "{e}");
        // An image over the size limit.
        let over = DeployRequest {
            image: ImageSource::Upload {
                tar_sha256: crate::bytes::Digest32([1; 32]),
                tar_size: MAX_IMAGE_BYTES + 1,
            },
            ..r.clone()
        };
        let e = admit_check(&h.tracker, &sign(&over), &gh_secrets(), NOW).unwrap_err();
        assert!(e.to_string().contains("tar_size must be"), "{e}");
        // After ADMIT, deploy is closed for the rest of the boot.
        h.deploy(&r);
        let e = admit_check(&h.tracker, &signed, &gh_secrets(), NOW).unwrap_err();
        assert!(e.to_string().contains("deploy is not open"), "{e}");
    }
}
