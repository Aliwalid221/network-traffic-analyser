#!/bin/sh

set -eu

TARGET="ids_target"
MANIFEST="/data/attack_manifest.jsonl"

mark() {
    scenario="$1"
    phase="$2"
    timestamp="$(date +%s)"
    printf '{"timestamp":%s,"scenario":"%s","phase":"%s","target":"%s"}\n' \
        "$timestamp" "$scenario" "$phase" "$TARGET" >> "$MANIFEST"
}

run_phase() {
    scenario="$1"
    shift
    echo "[*] Starting scenario: $scenario"
    mark "$scenario" "start"
    sleep 1
    "$@" || true
    sleep 1
    mark "$scenario" "end"
    echo "[*] Completed scenario: $scenario"
    sleep 1
}

normal_traffic() {
    for i in $(seq 1 30); do
        curl -s "http://$TARGET/" > /dev/null || true
        sleep 0.2
    done
}

unauthorized_probe() {
    for path in /admin /login /wp-admin /phpmyadmin /.env /backup.zip; do
        curl -s -o /dev/null "http://$TARGET$path" || true
        sleep 0.2
    done
}

port_scan() {
    nmap -sS -T4 -p 1-1000 "$TARGET"
}

syn_flood() {
    hping3 -S -p 80 -c 1200 -i u10 "$TARGET"
}

mkdir -p "$(dirname "$MANIFEST")"
: > "$MANIFEST"

run_phase "normal" normal_traffic
run_phase "unauthorized_probe" unauthorized_probe
run_phase "port_scan" port_scan
run_phase "syn_flood" syn_flood

echo "[*] Attack Simulation Completed."
