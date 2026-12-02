# C220 application telemetry acceptance (unreleased backend-usn)

Every new performance optimization must provide generation-bound counters,
explicit units, and validation before it is accepted. Infrastructure metrics
alone are not proof of C1 execution. Telemetry is operational evidence, never
a substitute for the canonical Accepted journal.

## Deployment boundaries

The staged build includes fi-telemetry-backend. Install the exact reviewed
binary in fi-sor and the reviewed sampler rc script only after an explicit
operator cutover. Preserve the existing binary/configuration and durable
spool, including the cursor. Do not replace the host sampler, change SQL
grants, reset canonical fi, or purge READY. Verify both fi-sor telemetry
services have stopped before replacing their shared executable.

The existing sampler runs as fi-telemetry-monitor and must be able to read
the C1 runtime log, not write it. Check effective read-only permissions as
that account; do not broaden log directory permissions or grant access to
canonical custody. If that check fails, stop and inspect exact ACLs.
Set fi_telemetry_sample_c1_performance_log to
/var/log/fi/fi-c1-sor-live.log in the existing fi-sor sampler configuration.
Keep the existing PostgreSQL DSNs and uploader role. Restart and verify
sampler and uploader independently. C1 continues using its existing SQL role.

The importer explicitly reports GAP on rotation or truncation; retain the
old file and cursor for reconciliation. Do not discard the cursor or invent
historical coverage. An initial backlog can require multiple bounded polls.
CURSOR_READ_OK confirms a successful bounded read, not necessarily full
backlog catch-up. A failure or unconfigured state is recorded in the
infrastructure sample. No performance record is synthesized for previously
accepted generations. Events are emitted only after canonical acceptance;
a crash before emission can leave a detectable coverage gap.

## Historical acceptance

Use the existing infrastructure telemetry acceptance script first.
Then choose a closed UTC interval entirely after the reviewed C1 cutover,
ending at least seven minutes before audit time, and run:

    sh tools/deployment/freebsd/operations/fi_c1_c220_application_telemetry_audit.sh EXACT_REVISION START_UTC END_UTC

The audit compares exact source, generation, receipt digest, record count and
revision using read-only queries against both databases. It fails for absent,
duplicate, conflicting, or wrong-revision events and for an empty accepted
window. Normal five-minute delivery is allowed. Use a window that excludes
older executable revisions and operator reconciliation-only acceptance.
No cross-database extension or additional SQL grant is needed.

All application durations ending in _ns are integer nanoseconds. Family,
COPY and SQL timings are cumulative concurrent durations. The generation
ingestion and end-to-end clocks are elapsed wall time. Report weighted
throughput using total records divided by summed generation duration, not
an arithmetic mean of individual rates. Separate successful acceptance
measurements from failed attempts and explicit coverage gaps.

Do not call a new performance candidate accepted until its CI passes,
the C220 runtime is verified, and comparable live evidence demonstrates
the intended improvement without regression in other families.
