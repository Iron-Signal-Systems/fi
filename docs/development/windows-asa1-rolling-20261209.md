# Windows ASA-1 rolling transport integration (development)

Baseline: windows-usn-storage-simplification at b021e87f319aea440ba90573ba8700ac525fce63.
Wire contract: exact deployed C220 ASA-1 commit 4597f763bc28506c2bc183c628780bfd6f1e34b6.

The existing bounded independent sender pool retains signed FIGT generation
objects after producer retirement. These objects must not be deleted, rebuilt
from live observations, or sent as FIGT to the native-only SoR test.
The Windows storage simplification branch and installed C220 binaries are
unchanged by this integration branch.

First change: import the exact portable rolling inventory, batch frame,
session and sender protocol code and tests from the reviewed backend commit.
No runtime activation, configuration change, source retirement or pool
mutation is authorized by this change.

Next implementation boundary:
- Existing sealed pool custody: validate exact signed descriptor, canonical
  artifact identity and pool ownership, recover exact batch pairs under
  bounded capacity, sign a new rolling inventory with the installed batch
  identity. Persist that exact inventory before network I/O. Never regenerate
  signatures or envelope identity on retries after an ambiguous ACK.
- Match every exact recorded/already_recorded reply using the rolling session.
  A durable complete envelope acknowledgement must precede existing sealed
  pool retirement. An interrupted session must leave the original sealed
  object and signed rolling inventory intact.
- New producer data: design direct original-batch custody without unnecessary
  FIGT compression/recompression; preserve independent producer rollover,
  volume allocation, release catalog and outage capacity boundaries.
- Verify native source family eligibility and fresh database baseline
  dependencies before admitting the actual 22B backlog.
- Run Windows compilation, protocol tests, interrupted transfer, restart,
  already-recorded retry, exact ownership retirement and capacity tests.
  Require physical 22B test before enabling delivery to C220.

## Exact inventory preparation
Imported the bounded zstd concurrency helper required by the wire protocol. Added a read-only, single-decoded-pass inventory builder preserving exact claim membership and order, manifest length/hash, data length/hash and signed canonical stream bounds. This helper deliberately does not sign, publish or send an inventory, or retire existing pool custody. Tests exercise multiple members, bounds and changed membership. The caller must validate the admitted pool transfer before invoking it.

## Durable closed-pool inventory
The closed claim receipt is the authority for admission. Persist a separately bounded, capacity-accounted canonical receipt containing exact claim digest, admitted FIGT transfer and one signed rolling inventory. Recovery verifies the signature, membership, order, envelope and transfer binding without signing again. An incomplete provisional receipt with no final receipt fails closed; the existing compressed payload is never mutated. The old FIGT ACK cannot authorize this route. No transport or reclamation is enabled by this step.

## Complete native session acknowledgement
Added an isolated native session delivery helper accepting an authenticated deadline-bounded stream and immutable batch opener. It persists a compact capacity-accounted receipt only after every exact ordinal acknowledgement matches the frozen signed inventory. Interrupted sessions and capacity failure leave custody intact; retry can use already-recorded responses, and a complete durable receipt is recovered without network I/O. Legacy FIGT acknowledgements and retirement remain distinct. Runtime batch opener, native retirement authority and activation are still required. The operator permits an explicit development cutover that excludes prior sender custody; no live cleanup is performed by this change.

## Native acknowledgement custody authority
The scheduler, closed-claim validation, raw checkpoint coverage and existing broker reclamation proof now recognize a complete validated native receipt bound to the signed inventory and exact admitted transfer. A native inventory without ACK is not retirement authority. A native receipt never fabricates a FIGT ACK; mixed receipt domains and tampering fail closed. Runtime delivery activation and exact batch opener are still outstanding.

## Native active original path
Prepare and persist the signed rolling inventory directly from the immutable released claim. Read exact bounded manifest bytes once; the claim supplies the original data digest and the native wire frame validates data hash and EOF. The active session uses the original-artifact opener and shares exact complete ACK publication, without a FIGT envelope, raw copy or decoded temporary artifact. Native active receipts reject legacy sealing and interrupted/mixed custody. Source originals remain untouched after delivery; native storage-authority retirement, offline pool staging, scheduler activation and package gates remain outstanding. No physical activation.

## Native acknowledged original retirement staging
The authority-side portable transaction verifies the complete native ACK against the exact active claim and signed inventory before any namespace move. It resumes manifest-first same-volume write-through retirement after partial movement, then promotes the claim to a separate durable native retired namespace. All original bytes and receipt metadata remain retained; no capacity credit or deletion is issued by this helper. Tests exercise no-ACK rejection, interrupted pair recovery, completed replay and changed retired evidence. Native ACL admission, authority IPC, measured deletion, checkpoint coverage of native retired claims, offline native custody and runtime activation remain required.

## Native retired payload accounting
Classify native active and retired inventory/ACK files in the sender metadata account during startup recovery, without moving retired payload charges. Add native handle-based measurement of the retired namespace, keeping the three receipt witnesses separate from the eligible payload tree. A separate authority policy checks complete native ACK, surviving exact originals, native footprint identity and unchanged retained receipts before releasing capacity. Partial removal is a poisoned-ledger reconciliation case under the existing accounting transaction; no optimistic refund. The policy is not yet selected by the IPC runtime. Offline pool admission and checkpoint coverage still require integration.

## Native acknowledged checkpoint coverage
The existing authority checkpoint verifier now includes the native retired receipt namespace across admitted primary and spillover routes. Native witnesses bind claim and signed inventory identity without manufacturing FIGT transfer metadata. Complete exact ACK is required; an active signed inventory alone is not custody proof. The native coverage digest is stable before and after measured payload reclamation; duplicate generation/member identities and missing ACKs fail closed. Existing non-native witness serialization is unchanged. Regression coverage includes interrupted and repeated payload deletion. Offline native frame custody remains to be implemented before receiver-independent producer retirement and runtime activation.

## Native offline frame staging
Reserve a bounded claim-specific pool footprint, encode each exact original pair once using the existing native frame writer, and persist an ordinal-indexed encoded length/hash witness bound to the signed inventory. Publish the entire frame set by write-through rename only after file sync. Account all retained provisional growth and require reconciliation of incomplete staging. Recovery verifies exact encoded bytes without decoding. No source retirement or ACK is authorized by staging alone; offline custody handoff, verified pre-encoded delivery, native pool reclamation and runtime activation remain outstanding.

## Pre-encoded native frame delivery
The staged frame set can now be sent verbatim through the exact native session handshake, without changing the deployed protocol files. Each requested ordinal is streamed through a bounded hash/length verification, including exact EOF, before accepting the receiver's matched ACK. Already-recorded replies skip payload I/O; interrupted sessions preserve the staged bytes and signed inventory. Both original and pre-encoded paths share one durable complete-ACK publication transaction. Tests reject changed frames and truncated acknowledgements and verify exact wire byte identity and network-free receipt recovery. This helper currently operates on the admitted active claim; offline custody handoff, detached queue admission, authority IPC and runtime activation remain outstanding.

## Offline native pool handoff
Persist the exact encoded frame index as a separate bounded working metadata receipt before manifest-first source namespace retirement. Verify durable pool membership and hashes before admission; resume interrupted moves using the immutable handoff. The final write-through rename releases the active producer claim and admits detached native delivery without a receiver ACK. Retain all moved originals until authority-measured working reclamation. Detached delivery checks the pool index against the retained handoff, and recovers complete ACKs without network I/O. Receipt classification is updated for restart accounting. Offline checkpoint coverage and working/pool reclamation, native IPC and scheduler activation remain outstanding.

## Native offline working reclamation
Authority-only inspection and exact private retired-original cleanup reuse the offline custody/ACK proof. Reject duplicate active claims, visible source originals and corrupted retained frames. Replay permits absent retired copies; immutable receipts remain. Authority measurement and IPC wiring are still required before runtime use.

## Native acknowledged frame reclamation
The detached native frame pool now has an authority-only exact ACK reclamation primitive. Validate surviving frame extents and the retained index before removing individual private files; reject unknown or changed files and preserve the closed working receipts. Repeated cleanup is safe after complete ACK. Native handle-based footprint measurement, broker accounting and IPC selection remain outstanding.

## Native measured reclamation policies
Native handle-based footprint measurement distinguishes the committed frame set from uncommitted staging and separates offline claim receipts from retired originals. Both primary and spillover routes select the installed accounting roots. Authority policies bracket exact custody validation with native measurements, verify unchanged receipts and absence before granting measured credits. IPC selection, runtime activation and signed package gates remain outstanding.

## Native authority dispatch
The authenticated pool reclamation handler now selects native closed-original and acknowledged-frame policies under the existing cleanup guard. No legacy fallback is selected. An offline request can reclaim working originals but returns the missing ACK error for the frame transaction; the runtime must distinguish this from completed delivery. Separate offline IPC semantics and runtime activation remain outstanding.

## Bounded Windows runtime selects native rolling sender
The independent-lane scheduler now has an exclusive native mode, with a conservative claim ceiling derived from the existing encoded-pool bound, native receipt preparation, staging, closed custody publication, and authenticated authority reclamation. Lane-local namespace coordination excludes concurrent closure/reclamation without holding the lock over network transmission or capacity wait. Startup reclaims surviving closed working originals independently of receiver availability. Native delivery discovers only closed native receipts, validates a complete durable ACK before frame retirement and never selects FIGT seal/delivery/recovery. Windows runtime selects this native mode using the installed batch certificate and authenticated transport. Legacy closed custody is rejected for explicit development cutover; no automatic migration or deletion. Exact-head CI, scheduler regression, startup recovery/ACL review, packaging and physical cutover remain required.

## Native runtime integration gates and signed build admission
The exact runtime commit c47be292fa26bd5aeb4065f3fb030cf294916db9 passed Windows Collector CI (48512145040), protocol parity (48512145053), CodeQL (48512145117) and Security Validation (48512145163), including the complete Windows package compilation and signing-process checks. The AdminBox preparation wrapper now admits the exact native development branch only with BuildOnly, a full approved commit, and independently accepted release-policy SHA-256. The detached build and existing keys remain mandatory. A portable scheduler regression exercises receiver outage, multiple offline rollovers, authority-only working cleanup, restart queue recovery, exact native ACK and frame cleanup. No physical Windows/C220 acceptance or actual operator-key signature is implied.

## Native startup recovery and cutover gate
Exact commit 42314abdd57169d23982e00b1349cd3a7cdf4746 passed Windows Collector CI (48546600405), protocol parity (48546600440), Security Validation (48546600323) and CodeQL (48546600446). A completely indexed provisional frame set can recover from interruption before final promotion by verifying exact membership and hashes, syncing the existing files, and performing the write-through rename without another allocation or compression. Incomplete or conflicting staging remains fail-closed for explicit authority reconciliation. The shared startup gate rejects old FIGT pool and closed-claim namespaces before Ready is signaled, without modifying prior custody; per-lane native source proof remains independent. New regressions cover complete/incomplete staging recovery and legacy cutover rejection. Actual operator-key signing and physical 22B/C220 acceptance remain pending.

## Go security patch gate (2026-12-11)
Commit 530dba9b7894a4e28bbbb14086be7d038d6330a3 passed Windows CI, ASA-1 parity and CodeQL; Security Validation run 48754437253 failed its govulncheck job on four standard-library findings (GO-2026-7052, GO-2026-7051, GO-2026-7049 and GO-2026-7038). The scan identified Go 1.27.5 as the fixed version for all four. Pin the active module, Windows CI and actual AdminBox signed-package builder to 1.27.5 and trigger protocol CI on module/toolchain changes. Do not suppress any security finding. Retained historical runtime baselines and other branches are untouched. Exact-head security and Windows build validation remain required. The offline installer activation policy is not changed by this patch.

## Installer receiver-offline admission (2026-12-11)
Go 1.27.5 commit 6111d845d2150316fe52a8f2fd552b57257798e5 passed all four exact-head workflows (Windows 48756643210, protocol 48756643230, security 48756643226, CodeQL 48756643267). The installer now distinguishes an explicit Windows TCP connection refusal after local certificate/key/CRL validation from a successful peer authentication or a hard error. New and repair paths retain the sealed approval plan, all Automatic/Running service requirements and final stability check. Offline success is explicitly PASS_WITH_RECEIVER_PENDING, not remote TLS or delivery acceptance. DNS failures, timeouts, TLS failures, certificate errors and other errors remain blocking. No trust-policy change or automatic mutation of old custody. This is specifically the stopped-receiver laboratory case; physical installation and native delivery acceptance remain separate gates.
