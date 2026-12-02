#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# Unreleased C220 FI development ONLY. No production use.
# Clears active receiver custody by same-filesystem archival, and resets
# ONLY the FI canonical/Pending relations in one RESTRICT transaction.
# Preserves schema (0011/0012), roles, PostgreSQL cluster and telemetry.
# Neither starts nor enables services. --preflight is entirely read-only.
set -eu
umask 077
fail(){ echo "FI CLEAN EPOCH BLOCKED: $*" >&2; exit 1; }
[ "$#" = 1 ] || fail 'usage: --preflight|--execute'
case "$1" in --preflight|--execute) mode=$1;; *) fail 'unknown mode';; esac
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = FreeBSD ] &&
 [ "$(hostname -s)" = c220 ] || fail 'physical root@c220 only'
[ "${FI_ENVIRONMENT:-}" != production ] || fail 'production prohibited'
base=/work/fi-c220-20261114
custody=$base/custody
receiver=/fast/jails/roots/fi-receiver
sor=/fast/jails/roots/fi-sor
cluster=7690295447535908318
pg(){ jexec -U postgres fi-sor /usr/local/bin/psql -X -w -v ON_ERROR_STOP=1 -P pager=off -h /var/db/fi/sor/run -p 5432 "$@"; }
scalar(){ pg -d postgres -At -c "$1"; }
fi_scalar(){ pg -d fi -At -c "$1"; }
mount_is(){
 mount -p | awk -v s="$1" -v d="$2" -v a="$3" '
 $2==d { n++; k=split($4,f,","); for(i=1;i<=k;i++) if($1==s&&$3=="nullfs"&&f[i]==a) m++ }
 END{exit !(n==1&&m==1)}'
}
rc(){ jexec fi-receiver sysrc -n -f /etc/rc.conf.d/fi_receiver "$1"; }
sorrc(){ jexec fi-sor sysrc -n -f "$1" "$2"; }
guard_db(){
 [ "$(scalar 'SELECT system_identifier::text FROM pg_control_system()')" = "$cluster" ] || fail 'wrong PG cluster'
 [ "$(scalar 'SHOW data_directory')" = /var/db/fi/sor/postgres ] || fail 'PGDATA mismatch'
 [ "$(scalar 'SHOW server_version_num' | cut -c1-2)" = 18 ] || fail 'not PG18'
 [ "$(scalar 'SELECT NOT pg_is_in_recovery()')" = t ] || fail 'not primary'
 [ "$(scalar "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='fi'")" = fi_owner ] || fail 'FI owner mismatch'
 [ "$(scalar "SELECT count(*) FROM pg_database WHERE datname='fi_telemetry' AND pg_get_userbyid(datdba)='postgres'")" = 1 ] || fail 'telemetry identity mismatch'
 [ "$(scalar "SELECT count(*) FROM pg_roles WHERE rolname='fi_c1_writer' AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)")" = 1 ] || fail 'writer identity mismatch'
 [ "$(scalar "SELECT count(*) FROM pg_roles WHERE rolname='fi_ingest'")" = 0 ] || fail 'legacy writer exists'
 [ "$(fi_scalar "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='fi' AND table_type='BASE TABLE')||':'||(SELECT count(*) FROM information_schema.tables WHERE table_schema='fi_c1_pending' AND table_type='BASE TABLE')")" = 59:60 ] || fail 'unexpected FI table graph'
 for schema in fi fi_c1_pending;do
  cols=$(fi_scalar "SELECT count(*) FROM information_schema.columns WHERE table_schema='$schema' AND table_name='server_baseline_receipt_evidence_counts'")
  case "$cols" in 11|14) ;; *) fail "unexpected baseline view $schema/$cols";; esac
  echo "BASELINE_VIEW_COLUMNS=$schema:$cols"
 done
}
guard_stopped(){
 for spec in 'fi-receiver fi_receiver' 'fi-sor fi_c1_sor_live' 'fi-sor fi_c1_sor_local';do
  set -- $spec
  if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then fail "$1/$2 still running";fi
 done
 if jexec fi-receiver pgrep -f '^/usr/local/sbin/fi-receiver' >/dev/null 2>&1;then fail 'receiver process active';fi
 if jexec fi-sor pgrep -f '^/usr/local/sbin/fi-c1-sor-' >/dev/null 2>&1;then fail 'C1 process active';fi
 [ "$(scalar "SELECT count(*) FROM pg_stat_activity WHERE datname='fi'")" = 0 ] || fail 'FI SQL sessions remain'
}
# Every active data root is an exact known host location. Do not move the
# root itself; nullfs mounts and installed access policy must stay intact.
guard_roots(){
 for d in "$base" "$custody";do
  [ -d "$d" ] && [ ! -L "$d" ] && [ "$(realpath "$d")" = "$d" ] || fail "unsafe ancestor $d"
 done
 for name in transport generation recorded ready verified-cache;do
  p=$custody/$name
  [ -d "$p" ] && [ ! -L "$p" ] && [ "$(realpath "$p")" = "$p" ] || fail "unsafe/missing root $p"
  [ "$(stat -f '%d' "$p")" = "$(stat -f '%d' "$base")" ] || fail "archive would cross filesystems at $p"
  mount -p | awk -v p="$p" 'index($2,p"/")==1{bad=1} END{exit bad}' || fail "nested mount in $p"
  case "$name" in
   transport) key=fi_receiver_custody_root; dst=/var/db/fi/custody/transport;;
   generation) key=fi_receiver_generation_custody_root; dst=/var/db/fi/custody/generation;;
   recorded) key=fi_receiver_generation_recorded_root; dst=/var/db/fi/custody/recorded;;
   ready) key=fi_receiver_generation_ready_root; dst=/var/db/fi/custody/ready;;
   verified-cache) key=fi_receiver_generation_verified_cache_root; dst=/var/db/fi/verified-cache;;
  esac
  [ "$(rc "$key")" = "$dst" ] || fail "receiver configuration mismatch $key"
  # Custody may be mounted as a whole or at exact individual leaves.
  if ! mount_is "$p" "$receiver$dst" rw;then
   [ "$name" != verified-cache ] &&
    mount_is "$custody" "$receiver/var/db/fi/custody" rw ||
    fail "receiver RW mapping not proven $name"
   mount -p | awk -v p="$receiver$dst" '$2==p{bad=1} END{exit bad}' || fail "overmounted receiver leaf $name"
  fi
  echo "RECEIVER_ROOT=$p"
  stat -f 'root_owner=%u:%g mode=%Sp inode=%i' "$p"
  du -sh "$p"
  printf 'top_level_entries='
  find "$p" -mindepth 1 -maxdepth 1 -print | wc -l
 done
 # Ensure the C1 paths actually refer to this same receiver epoch.
 [ "$(sorrc /etc/rc.conf.d/fi_c1_sor fi_c1_sor_custody_root)" = /var/db/fi/custody/generation ] || fail 'C1 custody path differs'
 [ "$(sorrc /etc/rc.conf.d/fi_c1_sor fi_c1_sor_recorded_root)" = /var/db/fi/custody/recorded ] || fail 'C1 recorded path differs'
 [ "$(sorrc /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_ready_root)" = /var/db/fi/custody/ready ] || fail 'C1 READY path differs'
 [ "$(sorrc /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_cache_root)" = /var/db/fi/verified-cache ] || fail 'C1 cache path differs'
 for name in generation recorded;do mount_is "$custody/$name" "$sor/var/db/fi/custody/$name" ro || fail "C1 RO mapping $name";done
 mount_is "$custody/ready" "$sor/var/db/fi/custody/ready" rw || fail 'C1 READY mapping'
 mount_is "$custody/verified-cache" "$sor/var/db/fi/verified-cache" ro || fail 'C1 cache mapping'
}
for jail in fi-receiver fi-sor;do jls -j "$jail" >/dev/null || fail "$jail unavailable";done
if jls -j fi-ingest >/dev/null 2>&1;then fail 'obsolete fi-ingest jail still running';fi
guard_db
guard_roots
pg -d fi -c 'BEGIN READ ONLY; SELECT (SELECT count(*) FROM fi.recorded_generation) AS generations,(SELECT count(*) FROM fi.source_batch) AS batches,(SELECT count(*) FROM fi.source_record) AS records,(SELECT count(*) FROM fi.ingest_journal) AS journal,(SELECT count(*) FROM fi_c1_pending.generation_control) AS pending; COMMIT;'
for spec in 'fi-receiver fi_receiver' 'fi-sor fi_c1_sor_live' 'fi-sor fi_c1_sor_local';do
 set -- $spec
 jexec "$1" service "$2" onestatus 2>&1 || :
done
echo 'Windows FISender and any other sender targeting C220 MUST be stopped; old Windows queues must not be restarted.'
if [ "$mode" = --preflight ];then
 echo 'FI CLEAN EPOCH PREFLIGHT PASS read_only=true'
 exit 0
fi
[ -t 0 ] && [ -t 1 ] || fail 'interactive C220 terminal required'
printf 'After stopping ALL Windows senders, type RESET_FI_DEV_EPOCH to archive receiver contents and empty FI SQL: '
IFS= read -r approval || fail 'approval absent'
[ "$approval" = RESET_FI_DEV_EPOCH ] || fail 'approval refused'
for spec in 'fi-receiver fi_receiver' 'fi-sor fi_c1_sor_live' 'fi-sor fi_c1_sor_local';do
 set -- $spec
 if jexec "$1" service "$2" onestatus >/dev/null 2>&1;then jexec "$1" service "$2" onestop || fail "cannot stop $1/$2";fi
done
guard_stopped
guard_db
guard_roots
# Scratch is not original receiver evidence; refuse a nonempty directory
# until its contents have been inspected separately.
scratch=$(sorrc /etc/rc.conf.d/fi_c1_sor_live fi_c1_sor_live_staging_root)
[ "$scratch" = /var/tmp/fi-c1-sor-local-scratch ] || fail "unreviewed C1 scratch path $scratch"
jexec fi-sor /bin/sh -c '[ ! -e "$1" ] || { [ -d "$1" ] && [ ! -L "$1" ] && [ -z "$(find "$1" -mindepth 1 -maxdepth 1 -print)" ]; }' sh "$scratch" || fail 'C1 scratch requires separate review'
archive=$(mktemp -d "$base/closed-fi-epoch.XXXXXXXX") || fail 'archive creation failed'
[ "$(stat -f '%d' "$archive")" = "$(stat -f '%d' "$base")" ] || fail 'archive filesystem mismatch'
echo "FI_CLOSED_EPOCH=$archive"
# Archive DB first and prove the archive can be fully decompressed.
jexec -U postgres fi-sor /usr/local/bin/pg_dump -Fc -h /var/db/fi/sor/run -p 5432 -d fi > "$archive/fi.dump" || fail 'FI backup failed'
[ -s "$archive/fi.dump" ] || fail 'empty backup'
jexec -U postgres fi-sor /usr/local/bin/pg_restore -l < "$archive/fi.dump" > "$archive/catalogue.txt" || fail 'backup catalogue failed'
[ -s "$archive/catalogue.txt" ] || fail 'empty catalogue'
jexec -U postgres fi-sor /usr/local/bin/pg_restore -f /dev/null < "$archive/fi.dump" || fail 'backup verification failed'
sha256 "$archive/fi.dump"
guard_stopped
# No recursive deletion or replacement of the mounted roots.
for name in transport generation recorded ready verified-cache;do
 p=$custody/$name
 mkdir -m 0700 "$archive/$name"
 # Three patterns include hidden objects, without ever matching . or ..
 for item in "$p"/* "$p"/.[!.]* "$p"/..?*;do
  [ -e "$item" ] || [ -L "$item" ] || continue
  mv "$item" "$archive/$name/" || fail "partial archive; preserve $archive, investigate before retry"
 done
 [ -z "$(find "$p" -mindepth 1 -maxdepth 1 -print)" ] || fail "root not empty $p"
done
sync
guard_stopped
# One explicit full-table TRUNCATE, no CASCADE, no schema/role changes.
# PostgreSQL RESTRICT rejects foreign-key references outside the selected
# graph. Check relation kinds and inheritance to prohibit external children.
pg -d fi <<'SQL'
BEGIN;
SET LOCAL lock_timeout='5s';
DO $reset$
DECLARE names text; r record; n bigint;
BEGIN
 IF EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname='fi' AND pid<>pg_backend_pid() AND backend_type='client backend') THEN
  RAISE EXCEPTION 'FI client appeared';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_inherits i JOIN pg_class p ON p.oid=i.inhparent JOIN pg_namespace pn ON pn.oid=p.relnamespace WHERE pn.nspname IN ('fi','fi_c1_pending')) THEN
  RAISE EXCEPTION 'unexpected inheritance/partition graph';
 END IF;
 SELECT count(*),string_agg(format('%I.%I',n.nspname,c.relname),',' ORDER BY n.nspname,c.relname)
 INTO n,names FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND c.relkind='r';
 IF n<>119 THEN RAISE EXCEPTION 'unexpected FI table count %',n; END IF;
 IF EXISTS(SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname IN ('fi','fi_c1_pending') AND NOT t.tgisinternal AND (t.tgtype & 32)<>0) THEN
  RAISE EXCEPTION 'unexpected user TRUNCATE trigger';
 END IF;
 EXECUTE 'TRUNCATE TABLE '||names||' CONTINUE IDENTITY RESTRICT';
 FOR r IN SELECT table_schema,table_name FROM information_schema.tables WHERE table_schema IN ('fi','fi_c1_pending') AND table_type='BASE TABLE' LOOP
  EXECUTE format('SELECT count(*) FROM %I.%I',r.table_schema,r.table_name) INTO n;
  IF n<>0 THEN RAISE EXCEPTION 'FI table not empty %.%',r.table_schema,r.table_name; END IF;
 END LOOP;
END
$reset$;
COMMIT;
SQL
guard_stopped
guard_db
guard_roots
for name in transport generation recorded ready verified-cache;do
 [ -z "$(find "$custody/$name" -mindepth 1 -maxdepth 1 -print)" ] || fail "post-reset receiver root not empty: $name"
done
echo "FI CLEAN EPOCH PASS archive=$archive tables_empty=119 services_stopped=true schema_preserved=true telemetry_unchanged=true"
echo 'Do not start legacy Windows senders. Receiver and C1 remain stopped pending coordinated fresh installation.'
