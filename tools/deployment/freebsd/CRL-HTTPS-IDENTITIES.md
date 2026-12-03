# FI CRL HTTPS identities — dedicated jail deployment

Status: development engineering; C220 shared store and consumer mounts prepared,
dedicated fi-crl jail migration and real endpoint acceptance pending.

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

## Dedicated TLS roles

Proposed new AD CS templates (not installed templates):

| Identity | EKU | SAN | Private key |
| --- | --- | --- | --- |
| FI-CRL-Pull-Client | Client Authentication only | Exact configured Windows receiver name | Root-only RSA 3072 inside fi-crl |
| FI-CRL-API-Server | Server Authentication only | Exact registered Windows source ID | Non-exportable LocalMachine CNG key |

Both must be issued by the existing configured FI transport issuer; exact
digitalSignature key usage, non-CA basic constraints, and one exact DNS SAN
are required. Restrict template enrollment to approved principals; no broad
Enroll or Autoenroll. The CA operator independently validates the identity.
Do not modify existing templates, CA-wide supplied SAN policy, or existing
FI evidence certificates. Do not reuse or export evidence private keys.

After verifying the exact Windows configured receiver DNS name, run the
reviewed identity utility inside fi-crl, not on the host:

```sh
FI_CRL_IDENTITY_APPROVED=PROVISION_CRL_CLIENT_ONLY \
 sh /protected/path/fi_crl_c220_client_identity.sh --request VERIFIED_RECEIVER_FQDN
```

Submit only the public CSR at /usr/local/etc/fi-crl-manager/client.csr.pem.
Retain the private key within the jail. Independently confirm the issued
leaf's DER SHA-256 fingerprint from the CA issuance record.

```sh
FI_CRL_IDENTITY_APPROVED=PROVISION_CRL_CLIENT_ONLY \
 sh /protected/path/fi_crl_c220_client_identity.sh --install VERIFIED_RECEIVER_FQDN /absolute/issued-leaf.pem EXPECTED_DER_SHA256
```

The utility validates the exact identity, roles, pin, key/CSR binding,
issuer and current CRL. It never enables the manager or overwrites an
identity. An interrupted request requires review; do not regenerate the key
automatically. Do not commit keys or certificate artifacts to Git.

## Windows and registry integration

Windows settings:
- crl.api_bind
- crl.api_backend_address: exact fi-crl outbound IP, not the host or receiver IP
- crl.api_server_cert_sha256
- crl.api_backend_client_cert_sha256

Each enabled Windows source registry entry requires crl_api_certificate_sha256
and crl_api_issuing_ca_sha256. Preserve existing evidence pins. Use controlled
immutable configuration maintenance, never grant the manager write access.
Confirm actual source IP and HTTPS connectivity from inside fi-crl.

## Matched activation and acceptance

The existing matched consumer activation command is now jail-aware:
`--audit|--activate STAGE COMMIT MANIFEST_SHA256`.
It checks the exact RO and RW mount boundaries, verifies the disabled jail
manager, performs the dry poll inside fi-crl and requires stopped/drained
consumers for matched cutover. It preserves signed evidence and databases.
No automatic rollback to old trust is permitted. Keep consumers offline
after incomplete activation pending journal review.

Validate TLS 1.3 mTLS, correct source and client pins, wrong identity rejection,
revoked/expired/invalid/rollback CRL rejection, conflicting CRLs, alternate
registered source failover and disabled-source exclusion. Verify no redirects,
Windows LDAP refresh independence, persisted mount behavior, service restart,
and receiver/C1 evidence ingestion against the new shared CRL. Offline
recovery uses a verified signed newer CRL, within the jail.

Do not enable automatic polling until live acceptance succeeds. No changes
to Windows branch or existing certificate enrollment are included here.
