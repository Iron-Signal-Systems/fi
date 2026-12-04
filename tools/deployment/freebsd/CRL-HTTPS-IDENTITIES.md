# FI CRL HTTPS identities — dedicated jail deployment

Status: development engineering; C220 shared store and consumer mounts prepared,
dedicated fi-crl jail installed; no-client-identity migration and real endpoint acceptance pending.

## Authority boundary

The physical C220 host provides ZFS, jail networking and mount administration.
It must not resolve ISS domain names, poll endpoints, or hold a CRL client key.
The dedicated `fi-crl` jail has its own approved VNET address, DNS settings
and outbound HTTPS access to registered Windows FICRLRefresher endpoints.
No host DNS change, AD join, evidence custody, PostgreSQL, receiver TLS private
keys, or additional mount/ZFS privileges are required.

| Host source | fi-crl destination | Access |
| --- | --- | --- |
| /work/fi-c220-20261114/config/receiver/pki/trust | /usr/local/etc/fi-crl-trust/pki/trust | RO |
| /work/fi-c220-20261114/config/receiver/sources | /usr/local/etc/fi-crl-trust/sources | RO |
| /var/db/fi-crl | /var/db/fi-crl | RW |

Existing receiver and SoR mounts of /var/db/fi-crl remain read-only.
The manager requires jail hostname fi-crl and jail-local paths. No host
polling is permitted. Public trust and registry mounts must not expose
receiver private keys or any other FI data. Host mount administration
validates these boundaries; the jail does not need mount privileges.

## Migration from previously prepared C220

Preserve the shared CRL, existing consumer mounts and original preparation
journal. Verify that the old host manager is disabled and not running, and
that no host client key or certificate was generated. Do not execute the old
host manager. The old host preparation script is retired.

Provision a separate fi-crl jail with the same supported FreeBSD release and
the site's approved jail network, IP address, gateway, DNS servers and fstab.
The jail must have hostname exactly fi-crl. Do not clone a live service jail
with evidence or secrets. No address or bridge allocation is guessed.

With the jail running, perform the hash-pinned attachment audit and then the
explicitly approved prepare operation:

```sh
sh fi_crl_c220_jail_prepare.sh --audit STAGE COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256 EXISTING_JAIL_FSTAB

FI_CRL_JAIL_PREPARE_APPROVED=ATTACH_DEDICATED_CRL_JAIL \
 sh fi_crl_c220_jail_prepare.sh --prepare STAGE COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256 EXISTING_JAIL_FSTAB
```

Run the reviewed script from protected host staging. The fstab must be the
actual persistent fstab used by the jail definition, not an arbitrary file.
The script requires the previously seeded store, verifies existing consumer
mounts and enabled source DNS inside fi-crl, attaches exactly three mounts,
and installs a disabled jail manager. Retain the root-only journal. If the
state is PREPARING or FAILED_REVIEW_REQUIRED, inspect actual mounts and fstab
before any retry. Do not remove shared trust or force unmount consumers.

The initial shared-store preparation already performed on C220 is retained;
a separate fresh-site bootstrap procedure is not supplied by this migration.

## HTTPS contract — no backend client certificate

The backend is an HTTPS client, not a TLS server. No client certificate,
private key, CSR, AD CS template or enrollment is required. The existing
certificate issuance process remains unchanged. Do not submit any earlier
CRL client CSR. The retired identity utility intentionally refuses all
operations. If an unused key/CSR was generated earlier, remove only those
two exact files after verifying no client certificate was issued; do not
alter any existing FI evidence keys or certificates.

The Windows HTTPS listener uses a suitable existing or separately managed
server certificate, verified against the registered source DNS name and
existing issuing trust, with explicit server authentication role, leaf and
issuer pins. Do not reuse the evidence transport or batch-signing keys.
No new CA template or enrollment is introduced by the backend. Windows
must enforce the configured exact backend source IP both at the firewall
and the application listener; it must not request or require a TLS client
certificate. The signed CRL is independently validated for issuer,
signature, validity, monotonic number and consistency before publication.

## Windows and registry integration

Windows settings:
- crl.api_bind
- crl.api_backend_address: exact fi-crl outbound IP, not the host or receiver IP
- crl.api_server_cert_sha256

Each enabled Windows source registry entry requires crl_api_certificate_sha256
and crl_api_issuing_ca_sha256. Preserve existing evidence pins. Use controlled
immutable configuration maintenance, never grant the manager write access.
Confirm actual source IP and HTTPS connectivity from inside fi-crl. C220 currently uses 192.168.20.218 after NAT. The former client pin must not be required by Windows.

## Matched activation and acceptance

The existing matched consumer activation command is now jail-aware:
`--audit|--activate STAGE COMMIT MANIFEST_SHA256`.
It checks the exact RO and RW mount boundaries, verifies the disabled jail
manager, performs the dry poll inside fi-crl and requires stopped/drained
consumers for matched cutover. It preserves signed evidence and databases.
No automatic rollback to old trust is permitted. Keep consumers offline
after incomplete activation pending journal review.

Validate TLS 1.3 without client identity, correct server and issuer pins, wrong identity rejection,
revoked/expired/invalid/rollback CRL rejection, conflicting CRLs, alternate
registered source failover and disabled-source exclusion. Verify no redirects,
Windows LDAP refresh independence, persisted mount behavior, service restart,
and receiver/C1 evidence ingestion against the new shared CRL. Offline
recovery uses a verified signed newer CRL, within the jail.

Do not enable automatic polling until live acceptance succeeds. No changes
to Windows branch or existing certificate enrollment are included here.
