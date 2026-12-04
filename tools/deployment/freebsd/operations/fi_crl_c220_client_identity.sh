#!/bin/sh
# Retired: CRL retrieval is server-authenticated HTTPS and source-IP restricted.
# Never create, enroll, install, or export a backend CRL client identity.
echo 'FI CRL CLIENT IDENTITY RETIRED: no backend client certificate required' >&2
exit 1
