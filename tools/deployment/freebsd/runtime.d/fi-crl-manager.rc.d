#!/bin/sh
# PROVIDE: fi_crl_manager
# REQUIRE: NETWORKING
# KEYWORD: shutdown
# Host-only; no database or jail service dependency.
. /etc/rc.subr
name=fi_crl_manager
rcvar=fi_crl_manager_enable
load_rc_config "$name"
: "${fi_crl_manager_enable:=NO}"
: "${fi_crl_manager_config_root:=/work/fi-c220-20261114/config/receiver}"
: "${fi_crl_manager_store:=/var/db/fi-crl}"
: "${fi_crl_manager_client_cert:=/usr/local/etc/fi-crl-manager/client.crt.pem}"
: "${fi_crl_manager_client_key:=/usr/local/etc/fi-crl-manager/client.key.pem}"
: "${fi_crl_manager_port:=8444}"
: "${fi_crl_manager_workers:=4}"
: "${fi_crl_manager_interval:=5m}"
: "${fi_crl_manager_retry:=1m}"
: "${fi_crl_manager_timeout:=5s}"
pidfile=/var/run/fi-crl-manager.pid
command=/usr/local/sbin/fi-crl-manager
start_cmd=fi_crl_manager_start
stop_cmd=fi_crl_manager_stop
status_cmd=fi_crl_manager_status
fi_crl_manager_pid(){
 [ -f "$pidfile" ] && [ ! -L "$pidfile" ] || return 1
 p=$(cat "$pidfile")
 case "$p" in ''|*[!0-9]*) return 1;; esac
 [ "$p" -gt 1 ] || return 1
 [ "$(ps -p "$p" -o jid= | tr -d ' ')" = 0 ] || return 1
 [ "$(procstat -b "$p" 2>/dev/null | awk 'NR==2 {print $NF}')" = "$command" ] || return 1
 printf '%s\n' "$p"
}
fi_crl_manager_status(){
 p=$(fi_crl_manager_pid) || return 1
 echo "FI CRL manager running pid=$p"
}
fi_crl_manager_start(){
 [ "$(sysctl -n security.jail.jailed)" = 0 ] || return 1
 [ ! -e "$pidfile" ] && [ ! -L "$pidfile" ] || { echo "FI CRL manager stale or live PID requires audit" >&2; return 1; }
 [ -x "$command" ] && [ -d "$fi_crl_manager_store" ] || return 1
 [ -f "$fi_crl_manager_client_cert" ] && [ -f "$fi_crl_manager_client_key" ] || return 1
 [ -d /var/log/fi-crl-manager ] && [ ! -L /var/log/fi-crl-manager ] || return 1
 /usr/sbin/daemon -p "$pidfile" -o /var/log/fi-crl-manager/poll.log "$command" \
  -config-root "$fi_crl_manager_config_root" -store "$fi_crl_manager_store" \
  -client-cert "$fi_crl_manager_client_cert" -client-key "$fi_crl_manager_client_key" \
  -port "$fi_crl_manager_port" -workers "$fi_crl_manager_workers" \
  -interval "$fi_crl_manager_interval" -retry "$fi_crl_manager_retry" \
  -timeout "$fi_crl_manager_timeout" -apply -watch
}
fi_crl_manager_stop(){
 p=$(fi_crl_manager_pid) || return 1
 kill -TERM "$p"
}
run_rc_command "$1"
