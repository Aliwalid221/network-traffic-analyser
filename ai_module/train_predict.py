#!/usr/bin/env python3
"""Train and evaluate IDS models from Zeek connection metadata."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


NUMERIC_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
]
CATEGORICAL_FEATURES = ["proto", "service", "conn_state", "history"]
OUTPUT_COLUMNS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "conn_state",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "scenario",
    "label",
    "predicted_label",
    "malicious_probability",
    "is_anomaly",
    "anomaly_score",
    "suricata_alert",
    "validation_correct",
]


def parse_zeek_log(log_path: Path) -> pd.DataFrame:
    if not log_path.exists():
        raise FileNotFoundError(f"Zeek log not found: {log_path}")

    fields: list[str] | None = None
    with log_path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
                break

    if not fields:
        raise ValueError(f"Could not find #fields header in {log_path}")

    return pd.read_csv(
        log_path,
        sep="\t",
        comment="#",
        names=fields,
        na_values=["-", "(empty)"],
        keep_default_na=True,
    )


def read_json_lines(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []

    records = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on {path}:{line_number}") from exc
    return records


def build_scenario_windows(manifest_path: Path) -> list[dict[str, Any]]:
    events = read_json_lines(manifest_path)
    starts: dict[str, int] = {}
    windows: list[dict[str, Any]] = []

    for event in events:
        scenario = event.get("scenario")
        phase = event.get("phase")
        timestamp = int(event.get("timestamp", 0))
        if not scenario or not phase or not timestamp:
            continue
        if phase == "start":
            starts[scenario] = timestamp
        elif phase == "end" and scenario in starts:
            windows.append(
                {
                    "scenario": scenario,
                    "start": starts.pop(scenario),
                    "end": timestamp,
                }
            )

    return windows


def extract_suricata_alert_flows(eve_path: Path) -> set[tuple[str, int, str, int, str]]:
    alert_flows: set[tuple[str, int, str, int, str]] = set()
    for event in read_json_lines(eve_path):
        if event.get("event_type") != "alert":
            continue
        try:
            alert_flows.add(
                (
                    str(event["src_ip"]),
                    int(event["src_port"]),
                    str(event["dest_ip"]),
                    int(event["dest_port"]),
                    str(event.get("proto", "")).lower(),
                )
            )
        except (KeyError, TypeError, ValueError):
            continue
    return alert_flows


def prepare_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    for column in NUMERIC_FEATURES:
        if column not in df:
            df[column] = 0
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)

    for column in CATEGORICAL_FEATURES:
        if column not in df:
            df[column] = "unknown"
        df[column] = df[column].fillna("unknown").astype(str)

    if "ts" in df:
        df["ts"] = pd.to_numeric(df["ts"], errors="coerce").fillna(0)
    else:
        df["ts"] = 0

    return df


def assign_labels(
    df: pd.DataFrame,
    scenario_windows: list[dict[str, Any]],
    alert_flows: set[tuple[str, int, str, int, str]],
) -> pd.DataFrame:
    df = df.copy()
    df["scenario"] = "unknown"
    df["suricata_alert"] = False

    for window in scenario_windows:
        in_window = df["ts"].between(window["start"], window["end"] + 1)
        df.loc[in_window, "scenario"] = window["scenario"]

    for index, row in df.iterrows():
        try:
            flow = (
                str(row.get("id.orig_h", "")),
                int(row.get("id.orig_p", 0)),
                str(row.get("id.resp_h", "")),
                int(row.get("id.resp_p", 0)),
                str(row.get("proto", "")).lower(),
            )
        except (TypeError, ValueError):
            continue
        df.at[index, "suricata_alert"] = flow in alert_flows

    df["label"] = "normal"
    malicious_scenario = df["scenario"].isin(
        ["unauthorized_probe", "port_scan", "syn_flood"]
    )
    df.loc[malicious_scenario | df["suricata_alert"], "label"] = "malicious"
    return df


def train_classifier(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    df = df.copy()
    feature_columns = NUMERIC_FEATURES + CATEGORICAL_FEATURES
    y = df["label"]

    preprocessor = ColumnTransformer(
        transformers=[
            ("numeric", StandardScaler(), NUMERIC_FEATURES),
            ("categorical", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL_FEATURES),
        ]
    )
    classifier = Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            (
                "model",
                RandomForestClassifier(
                    n_estimators=200,
                    random_state=42,
                    class_weight="balanced",
                    min_samples_leaf=1,
                ),
            ),
        ]
    )

    class_counts = y.value_counts()
    can_split = len(class_counts) == 2 and class_counts.min() >= 2 and len(df) >= 8

    if len(class_counts) < 2:
        df["predicted_label"] = y
        df["malicious_probability"] = (y == "malicious").astype(float)
        df["validation_correct"] = True
        metrics = {
            "mode": "rule_labels_only",
            "reason": "Only one class was present; collect both normal and attack traffic for supervised validation.",
            "records": int(len(df)),
            "class_counts": class_counts.to_dict(),
        }
        return df, metrics

    if can_split:
        train_df, test_df = train_test_split(
            df,
            test_size=0.3,
            random_state=42,
            stratify=y,
        )
        eval_df = test_df
        validation_mode = "stratified_holdout"
    else:
        train_df = df
        eval_df = df
        validation_mode = "resubstitution_small_sample"

    classifier.fit(train_df[feature_columns], train_df["label"])

    predictions = classifier.predict(df[feature_columns])
    probabilities = classifier.predict_proba(df[feature_columns])
    malicious_index = list(classifier.classes_).index("malicious")

    df["predicted_label"] = predictions
    df["malicious_probability"] = probabilities[:, malicious_index].round(4)
    df["validation_correct"] = df["predicted_label"] == df["label"]

    eval_predictions = classifier.predict(eval_df[feature_columns])
    labels = ["normal", "malicious"]
    metrics = {
        "mode": validation_mode,
        "records": int(len(df)),
        "class_counts": class_counts.to_dict(),
        "accuracy": round(float(accuracy_score(eval_df["label"], eval_predictions)), 4),
        "confusion_matrix": confusion_matrix(
            eval_df["label"], eval_predictions, labels=labels
        ).tolist(),
        "labels": labels,
        "classification_report": classification_report(
            eval_df["label"],
            eval_predictions,
            labels=labels,
            output_dict=True,
            zero_division=0,
        ),
    }
    return df, metrics


def add_anomaly_scores(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    feature_df = df[NUMERIC_FEATURES]
    if len(df) < 2:
        df["anomaly_score"] = 0.0
        df["is_anomaly"] = False
        return df

    model = IsolationForest(contamination="auto", random_state=42)
    predictions = model.fit_predict(feature_df)
    df["anomaly_score"] = model.decision_function(feature_df).round(6)
    df["is_anomaly"] = predictions == -1
    return df


def scenario_summary(df: pd.DataFrame) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for scenario, group in df.groupby("scenario"):
        summary[str(scenario)] = {
            "records": int(len(group)),
            "malicious_labels": int((group["label"] == "malicious").sum()),
            "model_malicious_predictions": int(
                (group["predicted_label"] == "malicious").sum()
            ),
            "suricata_alert_flows": int(group["suricata_alert"].sum()),
            "ai_anomalies": int(group["is_anomaly"].sum()),
        }
    return summary


def clean_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): clean_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [clean_value(item) for item in value]
    if hasattr(value, "item"):
        return clean_value(value.item())
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    return value


def clean_record(record: dict[str, Any]) -> dict[str, Any]:
    return {key: clean_value(value) for key, value in record.items()}


def write_json_lines(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(clean_record(record), sort_keys=True) + "\n")


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, default=str)
        handle.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train IDS classifiers from Zeek conn.log and write ELK-friendly outputs."
    )
    parser.add_argument("conn_log", type=Path, help="Path to Zeek conn.log")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("data/attack_manifest.jsonl"),
        help="Scenario manifest written by attack_script.sh",
    )
    parser.add_argument(
        "--suricata-eve",
        type=Path,
        default=Path("data/suricata/eve.json"),
        help="Suricata eve.json for alert correlation",
    )
    parser.add_argument(
        "--predictions-json",
        type=Path,
        default=Path("data/ai_predictions.json"),
        help="Human-readable prediction array",
    )
    parser.add_argument(
        "--predictions-jsonl",
        type=Path,
        default=Path("data/ai_predictions.jsonl"),
        help="Line-oriented predictions for Logstash",
    )
    parser.add_argument(
        "--zeek-jsonl",
        type=Path,
        default=Path("data/zeek_conn.jsonl"),
        help="Line-oriented Zeek connection metadata for Logstash",
    )
    parser.add_argument(
        "--metrics-json",
        type=Path,
        default=Path("data/model_metrics.json"),
        help="Model validation and scenario summary",
    )
    parser.add_argument(
        "--metrics-jsonl",
        type=Path,
        default=Path("data/model_metrics.jsonl"),
        help="Line-oriented model metrics for Logstash",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    df = parse_zeek_log(args.conn_log)
    df = prepare_features(df)
    windows = build_scenario_windows(args.manifest)
    alert_flows = extract_suricata_alert_flows(args.suricata_eve)
    df = assign_labels(df, windows, alert_flows)
    df, metrics = train_classifier(df)
    df = add_anomaly_scores(df)

    metrics["scenario_summary"] = scenario_summary(df)
    metrics["inputs"] = {
        "conn_log": str(args.conn_log),
        "manifest": str(args.manifest),
        "suricata_eve": str(args.suricata_eve),
        "scenario_windows": windows,
    }

    output_columns = [column for column in OUTPUT_COLUMNS if column in df.columns]
    records = df[output_columns].to_dict(orient="records")
    zeek_records = df.drop(
        columns=[
            "label",
            "predicted_label",
            "malicious_probability",
            "is_anomaly",
            "anomaly_score",
            "suricata_alert",
            "validation_correct",
        ],
        errors="ignore",
    ).to_dict(orient="records")

    write_json(args.predictions_json, [clean_record(record) for record in records])
    write_json_lines(args.predictions_jsonl, records)
    write_json_lines(args.zeek_jsonl, zeek_records)
    write_json(args.metrics_json, metrics)
    write_json_lines(args.metrics_jsonl, [metrics])

    detected = sum(1 for record in records if record.get("predicted_label") == "malicious")
    anomalies = sum(1 for record in records if record.get("is_anomaly"))
    print(f"[*] AI predictions: {args.predictions_jsonl}")
    print(f"[*] Model metrics: {args.metrics_json}")
    print(f"[*] Malicious flows predicted: {detected}")
    print(f"[*] Statistical anomalies detected: {anomalies}")


if __name__ == "__main__":
    main()
