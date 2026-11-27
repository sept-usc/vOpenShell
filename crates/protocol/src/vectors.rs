// SPDX-License-Identifier: Apache-2.0

//! Fixed test vectors, cross-checked by the independent Python oracle
//! `tests/fixtures/protocol_vectors_oracle.py`. If a format changes, update both.
//! The vectors hold only canonical encodings; the refusal of second
//! encodings (a struct as an array of its fields, see
//! [`crate::canonical::from_canonical_slice`]) is tested where each format
//! is parsed.

use std::collections::BTreeMap;

use crate::binding::{RdInput, compute_qd, compute_rd};
use crate::bytes::{Base64Bytes, BootId, Digest32};
use crate::call::{CallKind, CallV2};
use crate::canonical::{canonical_bytes, to_canonical_string};
use crate::common::{AccessMode, DEPLOY_REQUEST_VERSION, Platform};
use crate::deploy::{
    DeployRequest, ImageSource, ProviderRef, SandboxSpec, ServiceSpec, deploy_signing_message,
};
use crate::encoding::sha256;
use crate::events::{
    AUTHORIZATION_MODE_STRIP, AdmissionTuple, CLOSED_DESTROYED, ClosedBody, EndpointKeyBody,
    EventBody, GatewayReadyBody, GenesisBody, ImageBody, OwnerKeyBody, SandboxState,
    ServiceReadback,
};
use crate::keys::tests::public_key;
use crate::ledger::{EventKind, LEDGER_INITIAL, LedgerEvent, event_digest, pcr_extend, replay};
use crate::live::{ContainerRole, LiveContainer, LiveState, LiveUnits};

fn hex32(s: &str) -> Digest32 {
    Digest32::from_hex(s).unwrap()
}

fn boot_id() -> BootId {
    BootId::from_hex("00112233445566778899aabbccddeeff").unwrap()
}

const OWNER_PUB: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
const CALLER_PUB: &str = "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=";

fn ledger() -> Vec<LedgerEvent> {
    let bodies = [
        EventBody::Genesis(GenesisBody {
            boot_id: boot_id(),
            platform: Platform::GcpSnp,
            release_id: "unmeasured".into(),
            pcr8_start: Digest32::ZERO,
            attestd_version: "0.1.0".into(),
        }),
        EventBody::OwnerKey(OwnerKeyBody {
            owner_pubkey_b64: Base64Bytes(public_key(1).to_vec()),
            access: AccessMode::Restricted,
        }),
        EventBody::EndpointKey(EndpointKeyBody {
            spki_sha256: sha256(b"spki"),
        }),
    ];
    bodies
        .iter()
        .enumerate()
        .map(|(seq, b)| LedgerEvent::new(seq as u64, b.kind(), b.to_value().unwrap()).unwrap())
        .collect()
}

fn live() -> LiveState {
    LiveState {
        containers: vec![LiveContainer {
            id: "c1".into(),
            name: "sandbox-demo".into(),
            running: true,
            started_at: "2026-10-06T00:00:00.000000000Z".into(),
            restart_count: 0,
            image_id: "sha256:00".into(),
            role: ContainerRole::Workload,
            owner: "demo".into(),
        }],
        units: LiveUnits {
            dockerd: "aa".into(),
            openshell_gateway: "bb".into(),
            vopenshell_guest: "cc".into(),
        },
    }
}

#[test]
fn ledger_vectors() {
    let events = ledger();
    // The keys the oracle names are the public keys of [1]*32 and [2]*32.
    assert_eq!(Base64Bytes(public_key(1).to_vec()).to_b64(), OWNER_PUB);
    assert_eq!(Base64Bytes(public_key(2).to_vec()).to_b64(), CALLER_PUB);
    assert_eq!(
        to_canonical_string(&events[0].body).unwrap(),
        r#"{"attestd_version":"0.1.0","boot_id":"00112233445566778899aabbccddeeff","pcr8_start":"0000000000000000000000000000000000000000000000000000000000000000","platform":"gcp-snp","release_id":"unmeasured"}"#
    );
    assert_eq!(
        events[0].digest,
        hex32("30ac16c1fd7ecd5fcc6e78f023f55fa1583120d50329a5ea10a33a9e9720132d")
    );
    assert_eq!(
        to_canonical_string(&events[1].body).unwrap(),
        format!(r#"{{"access":"restricted","owner_pubkey_b64":"{OWNER_PUB}"}}"#)
    );
    assert_eq!(
        events[1].digest,
        hex32("fbd256b530c1f2ef5927dab6def7025e252db2daa7e30d0cc4b419540bfde60a")
    );
    assert_eq!(
        events[2].digest,
        hex32("83bd8e294fea95186d83d46377bdf837502b1fe0577c3dccd4855a2254414b9d")
    );

    let h0 = pcr_extend(&LEDGER_INITIAL, &events[0].digest);
    assert_eq!(
        h0,
        hex32("915cbf72cefcec161ccdfacd048a9e3f9420845340e57b6f4c8561cf9160c222")
    );
    let h1 = pcr_extend(&h0, &events[1].digest);
    assert_eq!(
        h1,
        hex32("e308e8d3853a00c2e0f2dd0d19487a938c3a6e36c60ae2c7daca9ea20c8c2301")
    );

    let out = replay(&events).unwrap();
    assert_eq!(out.len, 3);
    assert_eq!(
        out.head,
        hex32("9c9b2dcbeff7923e27eea95564a14db0d50ce2ec0254de01d2d8f5ed523c5d2a")
    );
    assert_eq!(out.phase, crate::ledger::Phase::EndpointKey);
    assert_eq!(events[2].kind, EventKind::EndpointKey);
    // The vector ledger also passes the ledger rules.
    crate::tracker::parse_ledger(&events).unwrap();
}

/// GENESIS of a gcp-tdx boot: the platform tag is the only difference, and
/// it changes the event digest (the platform is bound into rd through the
/// ledger head).
#[test]
fn genesis_gcp_tdx_vector() {
    let genesis = EventBody::Genesis(GenesisBody {
        boot_id: boot_id(),
        platform: Platform::GcpTdx,
        release_id: "unmeasured".into(),
        pcr8_start: Digest32::ZERO,
        attestd_version: "0.1.0".into(),
    });
    let v = genesis.to_value().unwrap();
    assert_eq!(
        to_canonical_string(&v).unwrap(),
        r#"{"attestd_version":"0.1.0","boot_id":"00112233445566778899aabbccddeeff","pcr8_start":"0000000000000000000000000000000000000000000000000000000000000000","platform":"gcp-tdx","release_id":"unmeasured"}"#
    );
    assert_eq!(
        event_digest(0, EventKind::Genesis, &v).unwrap(),
        hex32("acaa117054d7ef04c9a05b2db25952f6024aa40fefa7efa403aac2cf40503475")
    );
    assert_eq!(
        EventBody::from_event(EventKind::Genesis, &v).unwrap(),
        genesis
    );
}

#[test]
fn deployment_event_vectors() {
    let gateway_ready = EventBody::GatewayReady(GatewayReadyBody {
        gateway_version: "openshell-gateway 0.1.3".into(),
        gateway_toml_sha256: Digest32([0x33; 32]),
        ca_cert_sha256: Digest32([0x44; 32]),
        ca_key_destroyed: true,
        provision_cert_sha256: Digest32([0x66; 32]),
        provision_cert_not_after: 1_760_086_400,
    });
    let v = gateway_ready.to_value().unwrap();
    assert_eq!(
        to_canonical_string(&v).unwrap(),
        concat!(
            r#"{"ca_cert_sha256":"4444444444444444444444444444444444444444444444444444444444444444","ca_key_destroyed":true,"#,
            r#""gateway_toml_sha256":"3333333333333333333333333333333333333333333333333333333333333333","#,
            r#""gateway_version":"openshell-gateway 0.1.3","provision_cert_not_after":1760086400,"#,
            r#""provision_cert_sha256":"6666666666666666666666666666666666666666666666666666666666666666"}"#
        )
    );
    assert_eq!(
        event_digest(3, EventKind::GatewayReady, &v).unwrap(),
        hex32("94fc7e6677df65ff6a2da3b39c6b3c89413c0abc667a74d62cc5fc9b380815f6")
    );

    // IMAGE: the image ID.
    let image = EventBody::Image(ImageBody {
        image_id: format!("sha256:{}", "88".repeat(32)),
        repo_digests: vec![],
    });
    let v = image.to_value().unwrap();
    assert_eq!(
        to_canonical_string(&v).unwrap(),
        r#"{"image_id":"sha256:8888888888888888888888888888888888888888888888888888888888888888","repo_digests":[]}"#
    );
    assert_eq!(
        event_digest(5, EventKind::Image, &v).unwrap(),
        hex32("790394647277b59f239d22ea30345c7c8a267ea646d5c9964200bc32af3a5bc3")
    );

    // The sandbox's routes as READBACK records them, and the state CLOSED
    // repeats, with services_sha256 = SHA-256(canonical(services)).
    let services = vec![
        ServiceReadback {
            name: String::new(),
            target_port: 8080,
            authorization_mode: AUTHORIZATION_MODE_STRIP.into(),
        },
        ServiceReadback {
            name: "term".into(),
            target_port: 7681,
            authorization_mode: AUTHORIZATION_MODE_STRIP.into(),
        },
    ];
    assert_eq!(
        to_canonical_string(&services).unwrap(),
        r#"[{"authorization_mode":"strip","name":"","target_port":8080},{"authorization_mode":"strip","name":"term","target_port":7681}]"#
    );
    let services_sha256 = hex32("ad7558610368c2639b34aff0c1592404d36da291df3e3a2c116b6cf3e75b3578");
    assert_eq!(
        sha256(&crate::canonical::to_canonical_vec(&services).unwrap()),
        services_sha256
    );
    let state = SandboxState {
        sandbox: "demo".into(),
        admission: AdmissionTuple {
            state: "accepted".into(),
            policy_version: 1,
            policy_hash: "abc".into(),
            config_revision: 2,
            provider_env_revision: 3,
        },
        effective_policy_sha256: sha256(
            &canonical_bytes(&serde_json::json!({"version": 1})).unwrap(),
        ),
        settings_sha256: sha256(&canonical_bytes(&serde_json::json!({"settings": {}})).unwrap()),
        services_sha256,
    };
    let settings_global =
        serde_json::json!({"settings": {"agent_policy_proposals_enabled": "false"}});
    let settings_global_sha256 =
        hex32("305e6cdf8d1bc7dc2ae676ed3252521f616f1de9aaa8b615baf29b93a4517f32");
    assert_eq!(
        sha256(&canonical_bytes(&settings_global).unwrap()),
        settings_global_sha256
    );
    let closed = EventBody::Closed(Box::new(ClosedBody {
        destroyed: CLOSED_DESTROYED.iter().map(|s| s.to_string()).collect(),
        admin_rpc_without_cert_refused: true,
        server_cert_as_client_refused: true,
        sandbox: state,
        settings_global_sha256,
        more_sandboxes: Vec::new(),
    }));
    let v = closed.to_value().unwrap();
    assert_eq!(
        to_canonical_string(&v).unwrap(),
        concat!(
            r#"{"admin_rpc_without_cert_refused":true,"#,
            r#""destroyed":["provision-cli-home","provision-client-key","provision-client-key-file"],"#,
            r#""sandbox":{"admission":{"config_revision":2,"policy_hash":"abc","policy_version":1,"provider_env_revision":3,"state":"accepted"},"#,
            r#""effective_policy_sha256":"2430f1a2ad2982d0067885488a4c89e21ad1d7c83b115ba8f1b20acc88dfaea8","sandbox":"demo","#,
            r#""services_sha256":"ad7558610368c2639b34aff0c1592404d36da291df3e3a2c116b6cf3e75b3578","#,
            r#""settings_sha256":"61600e5912f22f7566b4371b4d0e0b89747ffbde3853f6435b63a441c5655a1a"},"#,
            r#""server_cert_as_client_refused":true,"#,
            r#""settings_global_sha256":"305e6cdf8d1bc7dc2ae676ed3252521f616f1de9aaa8b615baf29b93a4517f32"}"#
        )
    );
    assert_eq!(
        event_digest(7, EventKind::Closed, &v).unwrap(),
        hex32("6cfd642c3c171928de740a60898f32a78f53988e2cee378459e4820cc7a4962b")
    );
    // Each parses under its kind's rules.
    for b in [gateway_ready, image, closed] {
        assert_eq!(
            EventBody::from_event(b.kind(), &b.to_value().unwrap()).unwrap(),
            b
        );
    }
}

#[test]
fn rd_qd_vectors() {
    let live = live();
    let live_hash = live.live_hash().unwrap();
    assert_eq!(
        live_hash,
        hex32("6baab4a297146c4369391bfba8094f7b298aa64d1a7c8f0132da521d52f8bb7a")
    );
    let head = replay(&ledger()).unwrap().head;
    let nonce: Vec<u8> = (0u8..32).collect();
    let rd = compute_rd(&RdInput {
        nonce: &nonce,
        boot_id: boot_id(),
        ak_public_sha256: sha256(b"ak-public"),
        endpoint_spki_sha256: sha256(b"spki"),
        live_hash,
        ledger_len: 3,
        ledger_head: head,
    })
    .unwrap();
    assert_eq!(
        rd.to_hex(),
        "701cdcffe45ea4eb680d33b7ecb53e3b0492174924cd5d926efa137a2469a37b\
         63cbf7c43ed916fa1349a853829070d2dc967efc289f7181ffcc1b7e4b519115"
    );
    let report = vec![0x5au8; 1184];
    assert_eq!(
        compute_qd(&rd, &report),
        hex32("fe693e9ab442e4e62c871280907764e8fa45d0e007bf97ffbee249b875541021")
    );
    // qd hashes the whole hardware evidence blob, whatever its length: a
    // blob of the size of a gcp-tdx quote.
    let tdx_quote = vec![0xa5u8; 6173];
    assert_eq!(
        compute_qd(&rd, &tdx_quote),
        hex32("5cfce9144907484d67ae768ea5677ed09954ef2f1ccea94376a4099e494e1063")
    );
}

#[test]
fn deploy_call_vectors() {
    let route = |name: &str, port: u16, websocket: bool, bytes: u64, sessions: u32| ServiceSpec {
        name: name.into(),
        port,
        websocket,
        max_request_bytes: bytes,
        max_sessions: sessions,
    };
    let req = DeployRequest {
        version: DEPLOY_REQUEST_VERSION,
        boot_id: BootId([0x11; 16]),
        access: AccessMode::Restricted,
        callers: vec![Base64Bytes::from_b64(CALLER_PUB).unwrap()],
        image: ImageSource::Upload {
            tar_sha256: Digest32([0x77; 32]),
            tar_size: 1024,
        },
        providers: vec![ProviderRef {
            name: "gh".into(),
            provider_type: "github".into(),
        }],
        sandbox: SandboxSpec {
            name: "demo".into(),
            policy_yaml: "version: 1\n".into(),
            command: vec![
                "python3".into(),
                "-m".into(),
                "http.server".into(),
                "8080".into(),
            ],
            env: BTreeMap::from([("LOG_LEVEL".to_string(), "info".to_string())]),
            services: vec![
                route("", 8080, false, 4_194_304, 0),
                route("term", 7681, true, 1_048_576, 1),
            ],
            interactive: true,
            resources: None,
        },
        isolation: None,
    };
    req.validate().unwrap();
    assert_eq!(
        to_canonical_string(&req).unwrap(),
        concat!(
            r#"{"access":"restricted","boot_id":"11111111111111111111111111111111","#,
            r#""callers":["gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q="],"#,
            r#""image":{"upload":{"tar_sha256":"7777777777777777777777777777777777777777777777777777777777777777","tar_size":1024}},"#,
            r#""providers":[{"name":"gh","type":"github"}],"#,
            r#""sandbox":{"command":["python3","-m","http.server","8080"],"env":{"LOG_LEVEL":"info"},"#,
            r#""interactive":true,"name":"demo","policy_yaml":"version: 1\n","#,
            r#""services":[{"max_request_bytes":4194304,"max_sessions":0,"name":"","port":8080,"websocket":false},"#,
            r#"{"max_request_bytes":1048576,"max_sessions":1,"name":"term","port":7681,"websocket":true}]},"#,
            r#""version":5}"#
        )
    );
    assert_eq!(
        req.digest().unwrap(),
        hex32("bcbfbb1d8c7354d7baf0ab6e2d9068553f32194ae4da58a75efaf0f5c79eac20")
    );
    let msg = deploy_signing_message(&req).unwrap();
    assert!(msg.starts_with(b"vopenshell.deploy.v5\0"));
    assert_eq!(
        sha256(&msg),
        hex32("8ce01487627ee6ed934cf220cea5397582ec0f6928cff28249dd2c30d66876d5")
    );

    // Call signature v2: a request to a named route and a WebSocket
    // upgrade.
    let request = CallV2 {
        kind: CallKind::Request,
        method: "POST",
        path: "/agent/demo--api/run?x=1",
        body_len: 7,
        body_sha256: sha256(br#"{"q":1}"#),
        nonce: std::array::from_fn(|i| i as u8),
        ts: 1_760_000_000,
    };
    assert_eq!(
        sha256(&request.signing_message(&sha256(b"spki")).unwrap()),
        hex32("ce7575af791b8743aaebf8e946e0e9f5bb01463e41366831c32dbdd61074477b")
    );
    let websocket = CallV2 {
        kind: CallKind::Websocket,
        method: "GET",
        path: "/agent/demo--term/",
        body_len: 0,
        body_sha256: sha256(b""),
        nonce: std::array::from_fn(|i| 16 + i as u8),
        ts: 1_760_000_001,
    };
    assert_eq!(
        sha256(&websocket.signing_message(&sha256(b"spki")).unwrap()),
        hex32("0886bc1e0bdf566b73961376c93e097b26254014121d639b5af619bc286ba296")
    );
}

/// Format-4 vectors (three access modes, the owner always a caller) are
/// refused, never read as format 5: the request of the earlier deploy
/// vector, its OWNER_KEY, and the same request with only the version or
/// only the access mode changed.
#[test]
fn format_4_vectors_are_refused() {
    use crate::canonical::from_canonical_slice;
    use crate::deploy::DeployRequest;
    let v4 = concat!(
        r#"{"access":"allowlist","boot_id":"11111111111111111111111111111111","#,
        r#""callers":["gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q="],"#,
        r#""image":{"upload":{"tar_sha256":"7777777777777777777777777777777777777777777777777777777777777777","tar_size":1024}},"#,
        r#""providers":[{"name":"gh","type":"github"}],"#,
        r#""sandbox":{"command":["python3","-m","http.server","8080"],"env":{"LOG_LEVEL":"info"},"#,
        r#""interactive":true,"name":"demo","policy_yaml":"version: 1\n","#,
        r#""services":[{"max_request_bytes":4194304,"max_sessions":0,"name":"","port":8080,"websocket":false},"#,
        r#"{"max_request_bytes":1048576,"max_sessions":1,"name":"term","port":7681,"websocket":true}]},"#,
        r#""version":4}"#
    );
    // As recorded by a format-4 client: an unknown access mode.
    assert!(from_canonical_slice::<DeployRequest>(v4.as_bytes()).is_err());
    // A current mode under version 4: parses, but validation refuses it.
    let current_mode = v4.replace(r#""access":"allowlist""#, r#""access":"restricted""#);
    let r: DeployRequest = from_canonical_slice(current_mode.as_bytes()).unwrap();
    let e = r.validate().unwrap_err().to_string();
    assert!(e.contains("unsupported version 4 (expected 5)"), "{e}");
    // An earlier mode under version 5: still an unknown access mode.
    let old_mode = v4.replace(r#""version":4"#, r#""version":5"#);
    assert!(from_canonical_slice::<DeployRequest>(old_mode.as_bytes()).is_err());
    for old in ["private", "allowlist"] {
        let body = format!(r#"{{"access":"{old}","owner_pubkey_b64":"{OWNER_PUB}"}}"#);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            EventBody::from_event(EventKind::OwnerKey, &v).is_err(),
            "{old}"
        );
    }
}
