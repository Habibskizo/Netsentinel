import json
import numpy as np
import joblib
import os
import sys
from kafka import KafkaConsumer

# ── SOAR engine ───────────────────────────────────────────────
sys.path.insert(0, "/home/lowkey/ids-project/step12")
import soar_engine

base = "/home/lowkey/ids-project/step09"
xgb_model  = joblib.load(os.path.join(base, "xgboost_model.joblib"))
encoder    = joblib.load(os.path.join(base, "label_encoder.joblib"))
iso_model  = joblib.load(os.path.join(base, "isolation_forest.joblib"))
FEATURES   = joblib.load(os.path.join(base, "features.joblib"))

CONFIDENCE_THRESHOLD = 0.80
TOPIC = "network-flows"

print("✅ XGBoost loaded.")
print("✅ Isolation Forest loaded.")
print("✅ SOAR engine loaded.")
print(f"   Features: {FEATURES}")
print(f"   Alert threshold: {CONFIDENCE_THRESHOLD*100:.0f}%\n")

consumer = KafkaConsumer(
    TOPIC,
    bootstrap_servers="localhost:9092",
    auto_offset_reset="latest",
    group_id="ml-inference-engine",
    value_deserializer=lambda m: json.loads(m.decode("utf-8")),
)

print(f"👂 Listening on topic '{TOPIC}'...\n")

for message in consumer:
    flow       = message.value
    flow_id    = flow.get("flow_id", "?")
    true_label = flow.get("true_label", None)
    src_ip     = flow.get("src_ip", "unknown")
    dst_ip     = flow.get("dst_ip", "?")
    dst_port   = flow.get("dst_port", "?")

    try:
        fv = np.array([[flow[f] for f in FEATURES]])
    except KeyError as e:
        print(f"[ERROR] Missing feature {e} in flow {flow_id} — skipping")
        continue

    # ── XGBoost inference ─────────────────────────────────────
    xgb_encoded    = xgb_model.predict(fv)[0]
    xgb_proba      = xgb_model.predict_proba(fv)[0]
    xgb_label      = encoder.inverse_transform([xgb_encoded])[0]
    xgb_confidence = float(np.max(xgb_proba))

    # ── Isolation Forest inference ────────────────────────────
    iso_raw   = iso_model.predict(fv)[0]
    iso_score = iso_model.score_samples(fv)[0]
    iso_label = "ANOMALY" if iso_raw == -1 else "NORMAL"

    # ── Combined alert logic ──────────────────────────────────
    xgb_alert = xgb_label == "DDoS" and xgb_confidence >= CONFIDENCE_THRESHOLD
    iso_alert = iso_label == "ANOMALY"

    if xgb_alert and iso_alert:
        tier  = "CRITICAL"
        alert = "  🚨 CRITICAL — both models agree: attack!"
    elif xgb_alert:
        tier  = "WARNING"
        alert = "  ⚠️  XGBoost flagged DDoS"
    elif iso_alert:
        tier  = "INVESTIGATE"
        alert = "  🔍 Isolation Forest flagged anomaly"
    else:
        tier  = None
        alert = ""

    # ── Display ───────────────────────────────────────────────
    if true_label is None or true_label == "UNKNOWN":
        print(
            f"[flow {flow_id:>4}]  "
            f"XGB={xgb_label:<8} ({xgb_confidence*100:4.1f}%)  "
            f"ISO={iso_label:<7} (score={iso_score:6.2f})  "
            f"src={src_ip}->{dst_ip}:{dst_port}  "
            f"[LIVE]{alert}"
        )
    else:
        match = "✅" if xgb_label == true_label else "❌"
        print(
            f"[flow {flow_id:>4}]  "
            f"XGB={xgb_label:<8} ({xgb_confidence*100:4.1f}%)  "
            f"ISO={iso_label:<7} (score={iso_score:6.2f})  "
            f"true={true_label:<8} {match}{alert}"
        )

    # ── SOAR remediation ──────────────────────────────────────
    if tier is not None:
        soar_engine.handle_alert(
            tier=tier,
            src_ip=src_ip,
            flow=flow,
            xgb_label=xgb_label,
            xgb_conf=xgb_confidence,
            iso_label=iso_label,
            iso_score=float(iso_score),
        )
