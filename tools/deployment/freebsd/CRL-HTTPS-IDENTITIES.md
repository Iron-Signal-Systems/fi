# FI CRL HTTPS identities — development provisioning contract

Status: development only; real AD CS issuance and C220/22B acceptance pending.

The CRL API belongs to FICRLRefresher. It exposes CA-signed CRL DER over
mutually authenticated TLS 1.3, not a certificate issuance or signing API.
The backend polls only enabled, registered source DNS names. Existing FI
transport, batch signing and receiver TLS enrollment must remain unchanged.

## Separate certificate roles

Proposed new AD CS templates (names are proposals, not installed templates):

| Identity | EKU | SAN | Private key |
| --- | --- | --- | --- |
| FI-CRL-Pull-Client | Client Authentication only | Exact configured Windows receiver name | Root-only RSA 3072 on C220 |
| FI-CRL-API-Server | Server Authentication only | Exact registered Windows source ID | Non-exportable LocalMachine CNG key |

Both must be issued by the existing configured FI transport issuer; digital
signature key usage and non-CA basic constraints are required. The client
provisioning utility requires exactly digitalSignature and a single exact DNS
SAN. Do not give the Windows source enrollment group authority to request
the backend identity. Restrict the new template enrollment permissions to
explicitly approved principals; no broad Enroll or Autoenroll. Do not change
existing template ACLs, enable unrestricted supplied SANs, or modify CA-wide
policy. The CA operator must independently validate the requested identity.
Do not reuse or export any existing evidence private key.

## Backend provisioning

After the CRL prepare operation has created the disabled service and
root-only identity directory, the operator must verify the exact receiver
DNS name used in the Windows FI configuration. The examples below use a
placeholder, not a discovered live setting.

```sh
# Run only on physical root@c220, after explicit operator approval.
FI_CRL_IDENTITY_APPROVED=PROVISION_CRL_CLIENT_ONLY \
 sh tools/deployment/freebsd/operations/fi_crl_c220_client_identity.sh \
 --request VERIFIED_RECEIVER_FQDN
```

Submit only the resulting public CSR at
`/usr/local/etc/fi-crl-manager/client.csr.pem` to the approved new template.
Keep the private key on C220. Obtain the issued leaf as PEM and independently
confirm its DER SHA-256 fingerprint through the CA issuance record.
No private keys or issued certificate files should be committed to Git.

```sh
FI_CRL_IDENTITY_APPROVED=PROVISION_CRL_CLIENT_ONLY \
 sh tools/deployment/freebsd/operations/fi_crl_c220_client_identity.sh \
 --install VERIFIED_RECEIVER_FQDN /absolute/issued-leaf.pem EXPECTED_DER_SHA256
```

This verifies the exact identity, EKU, key usage, non-CA status, certificate
pin, CSR/key binding, configured issuer and current signed CRL. It installs
only the new client leaf. It does not enable the manager. Existing objects
are never overwritten. An interrupted request that leaves a key requires
explicit operator review; do not delete or regenerate it automatically.

## Windows and registry integration (remaining)

Each Windows source needs its own server identity. The installer must
verify its certificate, non-exportable CNG key and service-account-only
key access (plus required system/administrator access), configure the
specific local listener address, and install a program/service-scoped
inbound TCP rule restricted to the actual C220 polling source IP.
Do not assume the receiver jail IP is the polling host IP.

Windows config fields:
- crl.api_bind
- crl.api_backend_address (one exact, canonical unicast polling-host IP, matching listener address family; no CIDR, hostname or wildcard)
- crl.api_server_cert_sha256
- crl.api_backend_client_cert_sha256

The backend source registry entry for each source additionally requires:
- crl_api_certificate_sha256
- crl_api_issuing_ca_sha256

All pins are lowercase SHA-256 over certificate DER, not PEM bytes.
Preserve existing transport and batch pins. Registry changes must go
through the controlled immutable-configuration procedure. Do not manually
unlock a live dataset from the CRL manager.

The backend client SAN must match the Windows configured receiver name;
the Windows server SAN must match the backend registered source ID.
The endpoint and network ACL must be independently verified before
consumer activation or enabling automatic polling.

## Acceptance requirements

Reject wrong peer certificate, wrong issuer, wrong DNS SAN, revoked peer,
expired CRL, invalid signature, rollback and equal-number conflicting DER.
Verify alternate enabled source availability, disabled-source exclusion,
no outbound redirects, and continued LDAP refresh when HTTPS is unavailable.
Validate private-key ACLs, firewall restrictions, service restart, and
read-only jail mount behavior with real C220 and 22B installations.
Expired-CRL recovery remains explicitly authorized and offline.

## Host-side stage integrity

The controlled preparation command now requires six arguments:
`--audit|--prepare ABSOLUTE_STAGE EXACT_COMMIT MANIFEST_SHA256 RC_SHA256 RCCONF_SHA256`.
The matched consumer activation command requires four:
`--audit|--activate ABSOLUTE_STAGE EXACT_COMMIT MANIFEST_SHA256`.

Capture and approve the exact stage manifest digest from the controlled
native build and the two rc-file digests from the reviewed source revision,
through an independently trusted operator channel. A digest obtained from an
untrusted mutable directory alone does not prove build authenticity.
Preparation copies the verified executable and rc files into root-only
staging before executing them; it never executes a build-jail path as host root.
No live configuration or CA changes are performed by the audit.

## Interruption and deployment evidence

Preparation now creates a root-only `/var/db/fi-crl-preparation.*` journal
before mutating the host. It contains the exact approved manifest, manager
and rc hashes, original and expected fstab bytes, and operation ownership
markers. The state is `PREPARING`, `PREPARED`, or
`FAILED_REVIEW_REQUIRED rollback_errors=N`.

On ordinary failure or handled interruption the procedure attempts to
restore only the recorded mount and fstab changes, provided that the current
objects still match their expected identities. It does not delete the
signed store, manager installation, or other retained host artifacts.
Uncatchable termination or loss of power can leave PREPARING and incomplete
ownership markers. Do not rerun preparation, delete the journal, force
unmount, or remove retained directories without reviewing the actual
objects. Never revert an active CRL to the original immutable copy.

Consumer activation separately retains a root-only
`/var/db/fi-crl-cutover.*` journal with old binary copies, the approved
new hashes, and ACTIVATING/ACTIVATED state. ACTIVATING is not a successful
cutover. Keep consumers offline after an incomplete activation and review
both binary identities, both marker files, both mounts and current signed
CRL before deciding how to finish. The old binaries are evidence for review,
not authorization to reactivate legacy trust. No automated legacy fallback
is permitted.

Before first live operation confirm that the actual backend outbound IP
matches the Windows configured backend address, the common HTTPS port
matches all participating endpoints, and at least one enabled registered
source answers with the expected certificate and signed CRL. The physical
host manager refuses execution within a jail. It revalidates the complete
source registry and issuing trust before any CRL replacement.

The latest changes are development engineering until the actual C220
preparation and controlled endpoint/consumer acceptance are recorded.
