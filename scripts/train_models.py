"""
Regenerate XGBoost and Isolation Forest from CICIDS2017.

The trained .joblib artifacts are intentionally NOT committed to the repo
(license + size). Run this script after downloading CICIDS2017 to produce:

    src/ml/xgboost_model.joblib
    src/ml/isolation_forest.joblib
    src/ml/label_encoder.joblib
    src/ml/features.joblib

Usage:
    python scripts/train_models.py --data /path/to/cicids2017_clean.parquet
"""
from __future__ import annotations

import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "Average Packet Size",
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, help="Path to cleaned CICIDS2017 parquet/csv.")
    parser.add_argument("--out", default="src/ml", help="Output directory for .joblib files.")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Load data
    path = Path(args.data)
    if path.suffix == ".parquet":
        df = pd.read_parquet(path)
    else:
        df = pd.read_csv(path)

    # Time-ordered split (avoid leakage from random split)
    df = df.sort_values("Timestamp") if "Timestamp" in df.columns else df
    split = int(0.8 * len(df))
    train, test = df.iloc[:split], df.iloc[split:]

    X_train = train[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)
    X_test = test[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)
    y_train, y_test = train["Label"], test["Label"]

    # Encode labels
    le = LabelEncoder()
    y_train_enc = le.fit_transform(y_train)
    y_test_enc = le.transform(y_test)

    # XGBoost
    pos_weight = (y_train == "BENIGN").sum() / max((y_train != "BENIGN").sum(), 1)
    xgb = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        scale_pos_weight=pos_weight,
        eval_metric="mlogloss",
        n_jobs=-1,
    )
    xgb.fit(X_train, y_train_enc)
    print(f"XGBoost test accuracy: {xgb.score(X_test, y_test_enc):.4f}")

    # Isolation Forest — train on benign only
    benign = X_train[y_train == "BENIGN"]
    iso = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(benign)

    # Persist
    joblib.dump(xgb, out_dir / "xgboost_model.joblib")
    joblib.dump(iso, out_dir / "isolation_forest.joblib")
    joblib.dump(le, out_dir / "label_encoder.joblib")
    joblib.dump(FEATURES, out_dir / "features.joblib")
    print(f"Models saved to {out_dir}/")


if __name__ == "__main__":
    main()
