#!/usr/bin/env bash

set -Eeuo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$PROJECT_DIR/data"
ZEEK_DIR="$DATA_DIR/zeek"
SURICATA_DIR="$DATA_DIR/suricata"

cd "$PROJECT_DIR"

if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    echo "[!] Docker Compose is required." >&2
    exit 1
fi

cleanup_testnet() {
    "${COMPOSE[@]}" -f docker-compose-testnet.yml down --remove-orphans >/dev/null 2>&1 || true
}

trap cleanup_testnet ERR

mkdir -p "$ZEEK_DIR" "$SURICATA_DIR"

echo "[*] Step 1: Preparing Python environment..."
python3 -m venv "$PROJECT_DIR/venv"
source "$PROJECT_DIR/venv/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "[*] Step 2: Cleaning old runtime outputs..."
rm -f "$DATA_DIR/capture.pcap"
rm -f "$DATA_DIR/attack_manifest.jsonl"
rm -f "$DATA_DIR/ai_predictions.json" "$DATA_DIR/ai_predictions.jsonl"
rm -f "$DATA_DIR/model_metrics.json" "$DATA_DIR/model_metrics.jsonl"
rm -f "$DATA_DIR/zeek_conn.jsonl"
rm -f "$ZEEK_DIR"/*.log
rm -f "$SURICATA_DIR"/*

echo "[*] Step 3: Starting isolated target and attacker containers..."
cleanup_testnet
"${COMPOSE[@]}" -f docker-compose-testnet.yml up -d target attacker

echo "[*] Waiting for attacker tools to finish installing..."
for attempt in $(seq 1 60); do
    if docker exec ids_attacker sh -c 'command -v curl >/dev/null && command -v nmap >/dev/null && command -v hping3 >/dev/null' >/dev/null 2>&1; then
        break
    fi
    if [ "$attempt" -eq 60 ]; then
        echo "[!] Attacker tools were not ready after 60 seconds." >&2
        exit 1
    fi
    sleep 1
done

echo "[*] Step 4: Capturing target traffic with tcpdump..."
"${COMPOSE[@]}" -f docker-compose-testnet.yml up -d monitor
sleep 3

echo "[*] Step 5: Executing normal and malicious traffic scenarios..."
docker exec ids_attacker /bin/sh /attack_script.sh

echo "[*] Stopping capture and test network..."
docker stop ids_monitor >/dev/null 2>&1 || true
sleep 2
cleanup_testnet
trap - ERR

if [ ! -s "$DATA_DIR/capture.pcap" ]; then
    echo "[!] Packet capture was not created or is empty: $DATA_DIR/capture.pcap" >&2
    exit 1
fi

echo "[*] Step 6: Extracting forensic metadata with Zeek..."
docker run --rm -v "$DATA_DIR":/data -w /data zeek/zeek:latest zeek -C -r capture.pcap
mv -f "$DATA_DIR"/*.log "$ZEEK_DIR"/

if [ ! -s "$ZEEK_DIR/conn.log" ]; then
    echo "[!] Zeek did not produce conn.log." >&2
    exit 1
fi

echo "[*] Step 7: Running Suricata IDS over the captured traffic..."
docker run --rm \
    -v "$DATA_DIR":/data \
    -v "$PROJECT_DIR/config":/config:ro \
    jasonish/suricata:latest \
    suricata -k none -r /data/capture.pcap -l /data/suricata -S /config/suricata.rules

echo "[*] Step 8: Training and validating AI detection models..."
python ai_module/train_predict.py \
    "$ZEEK_DIR/conn.log" \
    --manifest "$DATA_DIR/attack_manifest.jsonl" \
    --suricata-eve "$SURICATA_DIR/eve.json" \
    --predictions-json "$DATA_DIR/ai_predictions.json" \
    --predictions-jsonl "$DATA_DIR/ai_predictions.jsonl" \
    --zeek-jsonl "$DATA_DIR/zeek_conn.jsonl" \
    --metrics-json "$DATA_DIR/model_metrics.json" \
    --metrics-jsonl "$DATA_DIR/model_metrics.jsonl"

echo "[*] Step 9: Launching ELK Stack for forensic analysis..."
"${COMPOSE[@]}" -f docker-compose-elk.yml up -d

cat <<EOF
=========================================================
Project deployed successfully.

Elasticsearch: http://localhost:9200
Kibana:        http://localhost:5601

Create a Kibana data view for ids-logs-* and inspect:
- Suricata events
- Zeek connection metadata
- AI malicious/normal predictions
- Model validation metrics
=========================================================
EOF
