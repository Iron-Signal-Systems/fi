#!/bin/sh
# Copyright (c) 2026 John Joseph Wood. All rights reserved.
# PROVIDE: fi_c1_sor_asa1
# REQUIRE: LOGIN postgresql
# KEYWORD: shutdown
. /etc/rc.subr
name=fi_c1_sor_asa1
rcvar=fi_c1_sor_asa1_enable
load_rc_config "$name"
: "${fi_c1_sor_asa1_enable:=NO}"
pidfile=/var/run/fi-c1-sor-asa1.pid
start_cmd=fi_c1_sor_asa1_start
stop_cmd=fi_c1_sor_asa1_stop
status_cmd=fi_c1_sor_asa1_status
fi_c1_sor_asa1_status(){
    [ -s "$pidfile" ] || return 1
    pid=$(cat "$pidfile")
    case "$pid" in ''|*[!0-9]*|0|1) return 1;; esac
    kill -0 "$pid" 2>/dev/null || return 1
    echo "FI ASA1 running pid=$pid"
}
fi_c1_sor_asa1_start(){
    [ "$fi_c1_sor_asa1_enable" = YES ] || return 1
    for p in "$pidfile" /var/run/fi-c1-sor-live.pid /var/run/fi-c1-sor-local.pid; do
        [ ! -e "$p" ] && [ ! -L "$p" ] || { echo "FI ASA1 STOP: existing PID file requires review: $p" >&2; return 1; }
    done
    [ -x /usr/local/libexec/fi-c1-sor-asa1-run ] && [ -d /var/log/fi ] || return 1
    # No restart: failed/uncertain commits require authoritative reconciliation.
    # Preflight as fi-sor is required separately before activation.
    /usr/sbin/daemon -u fi-sor -p "$pidfile" \
       -o /var/log/fi/fi-c1-sor-asa1.log \
       /usr/local/libexec/fi-c1-sor-asa1-run --continuous
}
fi_c1_sor_asa1_stop(){
    fi_c1_sor_asa1_status >/dev/null 2>&1 || return 1
    kill -TERM "$(cat "$pidfile")"
}
run_rc_command "$1"
