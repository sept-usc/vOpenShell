# vOpenShell's patches to upstream OpenShell

`scripts/build-openshell.sh` applies every `*.patch` here, in name order, to
the pinned upstream commit (`OPENSHELL_COMMIT` in `scripts/lib/common.sh`)
before it compiles, and records each patch's name and SHA-256 in
`out/openshell-artifacts.json` (`openshell_patches`). A patch that does not
apply exactly stops the build. `scripts/build-image.sh` stops unless that
record lists exactly the patches here, by name and SHA-256, in name order
(`openshell_patches_problem` in `scripts/lib/build-checks.sh`), so an image
cannot stage an OpenShell build made without them or with older versions.
Everything else of OpenShell runs as upstream wrote it.

| Patch | What it changes | Why |
|---|---|---|
| `0001-receiver-binding.patch` | The supervisor's egress proxy (`crates/openshell-supervisor-network/src/proxy.rs`, `handle_mediated_connection`) refuses a plaintext HTTP relay, a raw TCP relay and a `tls: skip` relay to a destination named by host name; the same refusal guards the two relay paths the appliance does not use today (`handle_forward_proxy`, plain HTTP in absolute form, and `handle_transparent_tcp_connection`), so a later pin that enables them stays bound. A named destination is reached only through the proxy's own TLS, which validates the server against the web roots. Destinations written as IP addresses are unchanged. | A host name in the policy says nothing about who answers: the party that deploys the sandbox may control name resolution and routing (on GCE, a Cloud DNS private zone of the VPC). Without the patch, an agent that sends plaintext HTTP to an allowed name reaches whatever server that name resolves to, while verification passes. Found and confirmed on a real SEV-SNP VM on 2026-11-06 (`tests/gcp/hostile.sh redirect`). |

Receiver binding rests on the server certificate being validated against
the web roots at the guest's current time. The guest clock is the
hypervisor's (kvm-clock, its initial time from the host): the measured
image runs no network time synchronization client (systemd-timesyncd,
chrony or ntp; `platforms/gcp-snp/appliance/mkosi.conf`, and
`mkosi.postinst.chroot` fails the build if one is installed), so the party
that deploys the sandbox cannot set it through the network. The clock
falls under the trusted Google host, which also manages the vTPM, and adds
no separate assumption. Certificate revocation is not checked (a `not proven` item). If
the host itself were untrusted for time, a holder of an expired allowed-name
certificate's key could move the clock back; signed time (Roughtime) or a
verifier-side clock check would remove that, and are left as future work.

When the pin moves, regenerate each patch against the new commit, check
every relay path of `crates/openshell-supervisor-network/src/proxy.rs`, and
rerun the redirect test.
