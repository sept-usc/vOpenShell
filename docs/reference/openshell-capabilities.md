# OpenShell capabilities

vOpenShell v0 runs upstream OpenShell unmodified, at commit `8719fc9f37a93dd96435cf6753ae53c8ee8809e6`. Some of its guarantees would be stronger if OpenShell itself provided certain capabilities. This page lists them: for each, why it matters, what upstream does today, what is wanted, what v0 does instead, and what therefore stays unproven. [ARCHITECTURE.md section 8](../../ARCHITECTURE.md#8-what-vopenshell-does-without-openshell-changes) summarizes the same in one table.

None of these capabilities has been proposed upstream yet, and no patch exists. Upstream behavior below comes from [NVIDIA/OpenShell](https://github.com/NVIDIA/OpenShell) at the pinned commit: its public documentation where cited, otherwise code reading, which is **To verify** by test. Paths are relative to that repository; line numbers are omitted because they drift. Claims (D1, W1, W2, F1) are those of the verifier ([docs/design.md section 7](../design.md#7-verifier)).

## How capabilities would reach OpenShell

- **Attestation mode.** Hooks would exist only in an "attestation mode", off by default, so that ordinary OpenShell deployments do not change. Hardening items (C5, C7, C12) may be proposed as general upstream changes, and attestation mode would require them either way.
- **Upstream first.** Each item is a candidate for OpenShell's RFC process (`rfc/` in the upstream repository). Items that change a public API, the gateway configuration or the isolation-backend contract (upstream RFC 0012) need an RFC before code. v0 adopts a capability by moving its pinned commit to a release that has it; it carries no patches.
- **Disclosure.** Findings about upstream weaknesses go privately to NVIDIA first, under upstream's [security policy](https://github.com/NVIDIA/OpenShell/blob/main/SECURITY.md), not into RFCs or this page. Until disclosure is coordinated, this page states only generic requirements. The Summary table marks the source of each "Upstream today" entry: *Public docs* (upstream documents the behavior), *Code reading* (a design property, not a suspected vulnerability), or *Withheld* (details held back until coordinated disclosure with OpenShell maintainers; only the generic requirement is given). Disclosure review of every *Code reading* entry is pending and must finish before this repository is published.

**Why a wrapper is not enough.** Upstream documents that, without OIDC, a client certificate from the configured CA authenticates a user ([gateway configuration](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/how-it-works/gateways/configuration.mdx)); that local gateways without OIDC role configuration treat authenticated users as platform administrators, and that one workspace role creates, uses and deletes sandboxes ([workspaces](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/how-it-works/workspaces.mdx)); and that gateway interceptors cannot intercept streaming RPCs ([gateway interceptors](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/extensibility/gateway-interceptors.mdx)). So streaming methods such as exec cannot be filtered outside the gateway. v0 therefore does not filter administration; it holds the only administrative credential and destroys it in the closing step ([design section 6](../design.md#the-closing-step)).

## Summary

"Kind" (hook or hardening) is a proposal. No item has an upstream RFC yet.

| # | Capability | Serves | Kind (proposed) | Upstream today: source |
|---|---|---|---|---|
| C1 | Hold before agent start (launch gate) | W1; credential release | Hook | Code reading |
| C2 | Single-deployment mode | W2 | Hook | Code reading |
| C3 | RPC allowlist with roles, and a read-only principal | W1, W2 | Hook | Public docs; code reading |
| C4 | Relay gate for exec, forwarding and SSH | W2 | Hook | Code reading |
| C5 | Credential injection only over verified TLS, only in the agreed header | W1; credentials | Hardening | Public docs |
| C6 | Supervisor reports a locally recomputed policy hash | W1 | Hook | Code reading |
| C7 | Docker driver hardening | W1 | Hardening | Withheld |
| C8 | Proposal freeze | W2 | Hook | Code reading |
| C9 | No gateway certificate hot reload | W2, F1 | Hook | Code reading |
| C10 | Provider refresh off | W2 | Hook | Public docs; code reading |
| C11 | Gateway ledger events | W2 | Hook | Not applicable (new) |
| C12 | Hardened egress (L7 enforcement) | W1; the egress limit | Hardening | Public docs |

One property already exists upstream: the gateway builds without telemetry through the `defaults-without-telemetry` feature in `crates/openshell-gateway/Cargo.toml`. vOpenShell builds the gateway and the supervisor with `--no-default-features --features defaults-without-telemetry` (`scripts/lib/openshell-build-inner.sh`) and notes the flags in `out/openshell-artifacts.json`, a file of the build host. The release manifest pins the OpenShell commit and the SHA-256 of each OpenShell artifact (the gateway and CLI binaries, the supervisor and sandbox images and their tars, the provider profiles and `gateway.toml`), not the feature set.

## C1. Hold before agent start (launch gate)

- **Why.** Secrets and evidence should be settled before the agent runs, and W1's "restrictions in force" needs them fixed before the agent's first instruction. A running agent does not pick up credentials attached later.
- **Upstream today.** The supervisor fetches the provider environment while it loads policy (`crates/openshell-supervisor/src/lib.rs`). `start_agent` in `crates/openshell-sandbox-backend/src/runtime.rs` snapshots that environment once and sends it with StartAgent, so providers attached later reach only later exec sessions. The policy poll that picks up provider changes starts only after the workload has started. The isolation-backend contract (`crates/openshell-isolation-interface/src/contract.rs`, upstream RFC 0012) has no hold state. The gateway's provisioning repair window (`crates/openshell-server/src/compute/provisioning_deadline.rs`, 300 seconds) would expire a held sandbox.
- **Wanted.** A hold point before the agent runs, a way to deliver secrets during the hold, and a gateway state for held sandboxes. Three variants differ in what evidence can show:
  - **Variant A.** Hold in the supervisor before `start_agent`. Evidence covers the frozen inputs; derivations made inside the sandbox (GPU paths, numeric uid and gid, CA paths) are predicted, not read back, so "restrictions in force" stays an assumption.
  - **Variant B.** Split StartAgent into prepare and activate. The sandbox reports its derived state before activation.
  - **Variant C.** Hold the agent child after its restrictions are installed. Only this variant can issue an "installed" receipt.
- **v0 instead.** No gate. The controller creates the providers, with their credentials, before the sandbox, so the agent starts with them; READBACK is taken after the agent started.
- **Not proven.** That the policy was in force before the agent's first instruction, and that it is in force inside the agent process (`POLICY_IN_PROCESS`).

## C2. Single-deployment mode

- **Why.** After the deployment is read back, no administrative path should be able to change it for the rest of the boot (W2).
- **Upstream today.** The gateway has no such state. It accepts user writes for its whole lifetime, and service routing (`crates/openshell-server/src/http.rs`) stays open.
- **Wanted.** A locally triggered, irreversible closing of administration. After it, the gateway refuses every user write, including exec, forwarding, stop and start, template changes and workspace writes, and service publishing is off; the service routes of existing sandboxes keep serving.
- **v0 instead.** One provisioning identity, the only administrative credential, held by the measured controller: on disk until GATEWAY_READY and from ADMIT to the closing step, otherwise only in its memory. The closing step re-reads the sandbox, destroys every copy of the identity, and probes that an admin RPC without a client certificate and the server certificate used as a client certificate are both refused (`deploy.closed`).
- **Not proven.** That no other administrative path exists in the gateway (the closing step rests on measured code without exploitable bugs, `CLOSE_TCB`); before CLOSED, that the controller holding the identity is not compromised; that no admin connection opened before CLOSED is still open (the closing step does not close one, and the pinned gateway keeps authorizing it, also after the certificate's `notAfter`).

## C3. RPC allowlist with roles, and a read-only principal

- **Why.** With roles, a certificate that must stay in the CVM could be limited to what it needs, for example a read-only inspector that reads the sandbox back after administration has closed, without holding an administrative credential.
- **Upstream today.** Without OIDC, a client certificate from the configured CA authenticates a user, and without OIDC role configuration authenticated users are platform administrators (public docs above). Interceptors cover allowlisted unary write methods only. Code reading: the certificate yields `Principal::User` in `crates/openshell-server/src/multiplex.rs`, and method authorization in `crates/openshell-server/src/auth/method_authz.rs` has no attestation class.
- **Wanted.**
  - An attestation class on each method's authorization rule in `proto/options.proto`, checked at the `Principal::User` branch.
  - Draft classes: read-metadata, read-content, mutate, interactive, deny. Every method is classified, and unknown methods are denied in attestation mode.
  - Roles (provision, inspector, owner) come from the issuing CA and a SAN URI, not from CN or OU; the inspector role is limited to read-metadata methods.
  - The hash of the disposition table is recorded in the ledger.
  - The sandbox principal gets its own allowlist.
- **v0 instead.** No roles: the provisioning identity is a full administrator, so it is destroyed rather than kept (C2). The evidence-time `live` record, read by attestd from Docker, stands in for a later read-back of the sandbox; OpenShell's own state is read only until the closing step.
- **Not proven.** As C2.

## C4. Relay gate

- **Why.** A second check at the point where interactive sessions are relayed, so that a misclassified RPC cannot open exec, forwarding or SSH.
- **Upstream today.** Relay paths converge on `open_relay_with_message_until` in `crates/openshell-server/src/supervisor_session.rs`, with no switch.
- **Wanted.** The relay refuses interactive access once administration is closed. The handler decides the recorded access kind; a client-supplied service ID does not.
- **v0 instead.** OpenShell's exec, SSH and port forwarding stay unused, and after CLOSED no credential exists to open them. A terminal an image serves on a WebSocket route is the owner's declaration (`interactive`), shown by `routes.exposed`, not an OpenShell relay.
- **Not proven.** As C2.

## C5. Credential injection only over verified TLS, only in the agreed header

- **Why.** DNS is untrusted. A placeholder resolved on plaintext HTTP sends the credential to whatever address a name resolves to, and a credential substituted into a path or query string spreads into logs and URLs.
- **Upstream today.** Upstream documents that the proxy resolves placeholders in header values, query parameters and URL path segments, and, when an endpoint opts in, in request bodies and WebSocket text messages ([providers, supported injection locations](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/how-it-works/providers/overview.mdx)). A credential binding applies to CONNECT and forward-proxy HTTP requests alike ([provider profiles](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/how-it-works/providers/profiles.mdx)). The binding names no single injection location.
- **Wanted.** Placeholders resolve only after TLS to an upstream whose certificate was verified, and only in the declared auth header. A placeholder anywhere else is refused. The binding delivers the injection location.
- **v0 instead.** Not addressed. Credentials go only to OpenShell's credential store; `credential_binding` and `credential_signing` are refused in an authored policy; the controller requires an endpoint a provider's credentialed endpoint covers to be inspected at L7 or to set `allow_uninspected_credentials`, as upstream does. Policies should name TLS endpoints.
- **Not proven.** Credential use: credentials are not read back, and injection over plaintext HTTP is not fixed.

## C6. Supervisor reports a locally recomputed policy hash

- **Why.** W1 would like three equal hashes: the one the gateway delivered, one the supervisor computed locally from what it loaded, and one the verifier computed from the signed policy.
- **Upstream today.** `LoadedPolicyRevision::from_snapshot` in `crates/openshell-supervisor/src/lib.rs` copies the policy hash from the gateway's snapshot. The supervisor's policy engine (`crates/openshell-supervisor-network/src/opa.rs`) could compute it. The effective policy is composed only in `load_sandbox_config` in `crates/openshell-server/src/grpc/policy.rs`.
- **Wanted.** The supervisor reports a hash it recomputed. The sandbox also reports its Landlock ABI version and ruleset hash. The verifier must reproduce upstream's policy canonicalization exactly, which a conformance test checks.
- **v0 instead.** The verifier re-renders the signed YAML with upstream's modeled conversion and compares it with the effective policy OpenShell reports in READBACK, listing upstream's additions (`policy.effective`); it also applies the Landlock path rules (`policy.landlock`).
- **Not proven.** That the supervisor enforces the policy; the hash is reported by OpenShell, not recomputed (`POLICY_REPORTED`).

## C7. Docker driver hardening

- **Why.** Image metadata can change the container a sandbox runs in.
- **Upstream today.** Withheld (see [Disclosure](#how-capabilities-would-reach-openshell)).
- **Wanted.** Image-supplied container configuration must not weaken isolation. The exact admission checklist will be published after coordinated disclosure with OpenShell maintainers.
- **v0 instead.** After the load, before any container exists, the controller refuses an image with a `HEALTHCHECK` (Docker would run it outside the sandbox's confinement), which FAULTs the boot; the upstream driver refuses a root workload identity and workspaces and volumes whose text names a runtime path ([design section 4](../design.md#4-image-sources), [D.11.3](../design.md#d11-landlock-path-rules)). READBACK projects the workload's confinement and the verifier checks it (`workload.confined`): network `none`, capabilities dropped, no privileges, no host namespaces, devices or host bind mounts, seccomp not unconfined.
- **Not proven.** An AppArmor profile for the workload: the appliance runs it AppArmor-unconfined. Nothing checks the image, and the verifier cannot see it (`IMAGE_NOT_CHECKED`).

## C8. Proposal freeze

- **Why.** Agent-driven policy proposals could change the policy after the deployment is read back.
- **Upstream today.** The settings `agent_policy_proposals_enabled` and the proposal approval mode are defined in `crates/openshell-core/src/settings.rs`. Approval RPCs, such as `handle_approve_draft_chunk`, are in `crates/openshell-server/src/grpc/policy.rs`.
- **Wanted.** Proposals off and approval pinned to manual; changes to these settings and every approve call refused.
- **v0 instead.** The controller sets proposals off and approval to manual before the sandbox exists; READBACK records the global settings, and the closing step re-reads them (CLOSED's `settings_global_sha256`). Only the provisioning identity could change them before CLOSED.
- **Not proven.** Rests on the closing step (C2).

## C9. No gateway certificate hot reload

- **Why.** Evidence binds the gateway's CA and the provisioning certificate. They should not change during the boot.
- **Upstream today.** `crates/openshell-server/src/tls.rs` watches the certificate directories and reloads on change.
- **Wanted.** Hot reload off in attestation mode.
- **v0 instead.** The certificates are written once, in a root-only tmpfs directory, at boot; GATEWAY_READY records the CA certificate's and the provisioning certificate's hashes, and the CA key never outlives signing.
- **Not proven.** That nothing rewrites the directories later (rests on measured code). Whether the supervisor reconnects correctly with reload off: **To verify**.

## C10. Provider refresh off

- **Why.** Credentials and provider state should stay as deployed.
- **Upstream today.** The gateway can refresh provider credentials ([providers, credential refresh](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/how-it-works/providers/overview.mdx); `crates/openshell-server/src/provider_refresh.rs`) and exchange provider subject tokens (`crates/openshell-server/src/grpc/provider.rs`, code reading).
- **Wanted.** Both disabled by default in attestation mode.
- **v0 instead.** Providers are created once, in the deployment, and the closing step destroys the only credential that could change them. A credential rotation needs a new boot.
- **Not proven.** What the gateway does with provider credentials by itself (rests on measured code).

## C11. Gateway ledger events

- **Why.** Some ledger events could only come from the gateway: what it actually loaded, and changes before they take effect.
- **Upstream today.** None.
- **Wanted.** A local append interface to attestd for a gateway start event (hashes of the configuration and allowlist actually loaded) and FAULT.
- **v0 instead.** The controller records what it wrote and observed: GATEWAY_READY (the gateway version, the `gateway.toml` hash, the certificates), ADMIT, IMAGE, READBACK and CLOSED.
- **Not proven.** Events inside the gateway.

## C12. Hardened egress

- **Why.** "Data goes only where the policy allows" needs rules that block, not only log. DNS is untrusted, so the host could resolve an allowed name to an address it controls.
- **Upstream today.** Upstream documents that L7 endpoints default to `enforcement: audit`, in which the proxy logs violating requests but forwards them; that `tls: skip` endpoints relay traffic without terminating TLS; and that non-HTTP traffic is relayed without inspection ([security best practices](https://github.com/NVIDIA/OpenShell/blob/8719fc9f37a93dd96435cf6753ae53c8ee8809e6/docs/security/best-practices.mdx)). Without TLS terminated in the supervisor, as with plaintext HTTP, raw tunnels and `tls: skip`, nothing checks that the resolved address belongs to the named host.
- **Wanted.** Every L7 endpoint sets `enforcement: enforce`; admission rejects a policy in which one does not, contract tests check that rejection, and the verifier checks the loaded policy again.
- **v0 instead.** Egress is what the owner's signed policy allows plus the provider rules, which `policy.effective` lists in full. `policy-check` refuses destinations inside the CVM and `tls: skip` combined with request checks, but accepts audit-mode rules.
- **Not proven.** Whether the rules are tight enough is the reader's judgment; an audit-mode rule forwards what it logs; names resolved for raw or `tls: skip` tunnels are not checked; the agent's behavior with data sent through allowed egress.

## Contract tests

If upstream adds these capabilities, contract tests would run against every tracked upstream release:

- every gRPC method is classified in the allowlist (C3), so a new upstream RPC fails the test;
- policy hashes are deterministic, and the verifier's recomputation matches upstream's (C6);
- admission semantics hold (policy source, revision 1, no global policy);
- `enforcement: enforce` blocks violating requests, and a policy with any other value on an L7 endpoint is rejected at admission (C12).

v0 already checks its model of upstream's policy conversion against upstream's own code at the pinned commit (`scripts/gen-policy-vectors.sh`, `tests/fixtures/policy-vectors.json`). If upstream declines an item, the dependent property stays in the verifier's not-proven list.
