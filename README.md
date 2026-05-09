# AI-Assisted Network Traffic Forensics for Intrusion Detection

This project builds a runnable IDS lab that captures simulated network traffic, extracts forensic metadata, detects attacks with Suricata, classifies traffic with machine learning, and ships the results to ELK for investigation.

## Requirement Coverage

| Requirement | Implementation |
| --- | --- |
| Test network with simulated traffic | `docker-compose-testnet.yml` creates isolated attacker, target, and monitor containers. |
| Packet capture | `ids_monitor` runs `tcpdump` and writes `data/capture.pcap`, which can be opened in Wireshark. |
| Zeek metadata extraction | `run_pipeline.sh` runs Zeek against the PCAP and stores logs under `data/zeek/`. |
| AI malicious vs. normal classification | `ai_module/train_predict.py` trains a Scikit-learn Random Forest from Zeek features and scenario labels. |
| AI anomaly detection | The same module adds Isolation Forest anomaly scores for unknown/suspicious flows. |
| Suricata real-time IDS alerts | Suricata analyzes the captured traffic and writes `data/suricata/eve.json` and `fast.log`. |
| ELK forensic analysis | Logstash ingests Suricata events, Zeek connection metadata, AI predictions, and model metrics into `ids-logs-*`. |
| Attack validation | `attack_script.sh` writes `data/attack_manifest.jsonl`; the ML step reports validation metrics in `data/model_metrics.json`. |

## Simulated Scenarios

The attacker container generates:

- Normal HTTP browsing against the target.
- Unauthorized path probing such as `/admin`, `/login`, and `/.env`.
- TCP SYN port scanning with `nmap`.
- SYN flood traffic with `hping3`.

The scenario manifest allows the AI module to label flows as `normal` or `malicious` and produce validation metrics.

## Prerequisites

- Docker
- Docker Compose, either `docker compose` or `docker-compose`
- Python 3
- Enough memory for the ELK stack, roughly 2 GB free

## Run

```bash
chmod +x run_pipeline.sh attack_script.sh
./run_pipeline.sh
```

When the script finishes:

- Elasticsearch: `http://localhost:9200`
- Kibana: `http://localhost:5601`
- Kibana data view: `ids-logs-*`

Open `data/capture.pcap` in Wireshark if packet-level evidence is needed.

## Key Outputs

- `data/capture.pcap`: packet capture.
- `data/zeek/conn.log`: Zeek connection metadata.
- `data/suricata/eve.json`: Suricata event stream.
- `data/ai_predictions.jsonl`: one AI prediction per Zeek flow, ready for Logstash.
- `data/ai_predictions.json`: human-readable prediction array.
- `data/model_metrics.json`: readable validation metrics and per-scenario summary.
- `data/model_metrics.jsonl`: the same metrics as one Logstash-ready event.
- `data/attack_manifest.jsonl`: attack phase timing used for validation labels.

## Project Structure

```text
ids_project/
  ai_module/train_predict.py
  attack_script.sh
  config/logstash.conf
  docker-compose-elk.yml
  docker-compose-testnet.yml
  requirements.txt
  run_pipeline.sh
  data/
```

## Cleanup

Stop ELK:

```bash
docker-compose -f docker-compose-elk.yml down
```

Stop the test network if a run is interrupted:

```bash
docker-compose -f docker-compose-testnet.yml down --remove-orphans
```
