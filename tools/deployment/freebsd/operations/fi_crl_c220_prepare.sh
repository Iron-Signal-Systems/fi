#!/bin/sh
# The earlier host-polling preparation is superseded. Preserve existing
# shared store, journal and consumer mounts; use the dedicated jail procedure.
echo 'FI CRL PREPARE STOP: host polling retired; use fi_crl_c220_jail_prepare.sh' >&2
exit 1
