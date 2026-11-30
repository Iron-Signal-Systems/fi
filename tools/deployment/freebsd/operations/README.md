# C220 runtime operations and disposable acceptance

These scripts are current C220-specific operational or read-only verification helpers, extracted from the retired `fi-backlog-recover` experimental command tree. The backlog CLI and clone-benchmark tooling are **not** an FI runtime component.

| Script | Purpose |
|---|---|
| `fi_c1_c220_operational_install.sh` | Explicit host-pinned stage/start helper (operator-controlled; **not** a fresh-install recipe) |
| `fi_c1_freebsd_postgres18_native.sh` | Disposable GitHub FreeBSD VM / PG18 acceptance test; hard refuses physical C220 |
| `fi_c1_c220_telemetry_peer_auth.sh` | Telemetry PostgreSQL peer-auth inspection |
| `fi_c1_c220_telemetry_acceptance.sh` | Telemetry validation helper |
| `fi_c1_c220_telemetry_storage_audit.sh` | Telemetry spool / mounts audit |
| `fi_c1_c220_receiver_sor_readiness_audit.sh` | Receiver → SoR read-only readiness audit |
| `fi_c1_c220_22b_usn_attestation_audit.sh` | Read-only 22B C:/G: original USN header, exclusion-receipt, orphan and interval coverage audit (`--preflight` before migration 0011; `--audit` requires corrected view) |
| `fi_c1_c220_apply_usn_attestation_view_0011.sh` | C220-only, checksum-pinned FI v1 view-only migration: `--preflight` does not write; `--apply` requires exact operator authorization and follows with independent read-only attestation |
| `fi_c1_c220_receiver_live_runtime_audit.sh` | Receiver runtime inventory audit |
| `verify_c220_live_sources.sh` | FreeBSD-only rebuild and SHA-256 comparison of the three recorded C220 binary candidates; requires exact source revisions and Go 1.27.4; **no passing execution transcript has been accepted in this repo** |

The `operational_install` helper defaults to the original C220 working-clone path for compatibility. To use a different working clone, set `FI_C220_REPO=/absolute/path` explicitly. **Never run any live deployment mode based only on these docs**; the installed versions/hashes and non-secret service configuration must be checked first.

[Current backend and diagrams](../../../../docs/architecture/FI-C220-CURRENT-BACKEND.md) · [As-built inventory](../../../../docs/deployment/C220-FREEBSD-AS-BUILT-20261127.md).
