"""Train Layer 1 (Random Forest) and Layer 2 (IsolationForest).

Each class is sampled down to the same cap, otherwise the GPS dataset, which
is much larger than the rest, drowns out normal and jamming.

Only LAYER1_FEATURES are used (see derived_features.py). Training on every
column let the model identify each dataset by its location instead of the
attack. The accuracy printed here is a random row split, which flatters any
time series; evaluate_models.py gives the honest per-flight numbers.
"""
import argparse
import glob
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from config import PROCESSED_ROOT
from derived_features import LAYER1_FEATURES, add_derived_columns

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

CLASS_FOLDERS = {"normal_baseline": 0, "gps_spoofing": 1, "signal_jamming": 2,
                 "command_injection": 3, "mavlink_flooding": 4,
                 "parameter_tampering": 5}


def load_class(folder, class_id, cap):
    files = glob.glob(os.path.join(PROCESSED_ROOT, folder, "**", "*.csv"), recursive=True)
    if not files:
        return pd.DataFrame()
    per_file = max(250, cap // len(files))
    frames = []
    for path in sorted(files):
        try:
            part = pd.read_csv(path, nrows=per_file)
        except (OSError, ValueError, pd.errors.ParserError) as exc:
            print(f"  skipped {path}: {exc}")
            continue
        if "attack_enabled" in part:
            part["attack_type"] = np.where(part["attack_enabled"].astype(float) > 0, class_id, 0)
        else:
            part["attack_type"] = class_id
        frames.append(part)
    if not frames:
        return pd.DataFrame()
    data = pd.concat(frames, ignore_index=True)
    # Deterministic spread across each file, not a biased first contiguous block.
    return data.sample(n=min(cap, len(data)), random_state=42).reset_index(drop=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    cap = 6_000 if args.quick else 25_000
    frames = []
    for folder, class_id in CLASS_FOLDERS.items():
        frame = load_class(folder, class_id, cap)
        if not frame.empty:
            frames.append(frame)
            print(f"  {folder}: {len(frame):,} sampled rows")
    if not frames:
        raise SystemExit("No processed telemetry CSV files found.")

    raw = add_derived_columns(pd.concat(frames, ignore_index=True))
    feature_columns = list(LAYER1_FEATURES)
    numeric = raw[feature_columns].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
    X, y = numeric.astype(np.float32).values, raw["attack_type"].astype(int).values
    classes = np.unique(y)
    if len(classes) < 2:
        raise SystemExit("Training needs at least normal data and one attack class.")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=.2, random_state=42, stratify=y)
    model = RandomForestClassifier(n_estimators=80 if args.quick else 140, max_depth=18,
        min_samples_leaf=3, class_weight="balanced_subsample", n_jobs=-1, random_state=42)
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    print(f"Telemetry accuracy on a random row split (optimistic): {accuracy_score(y_test, pred):.2%}")
    print("For per-flight numbers run: python evaluate_models.py")
    print(classification_report(y_test, pred, zero_division=0))
    normal = X_train[y_train == 0]
    anomaly = None
    if len(normal) >= 50:
        anomaly = IsolationForest(n_estimators=100, contamination=.02, random_state=42, n_jobs=-1)
        anomaly.fit(normal[:min(len(normal), cap)])
    joblib.dump({"model": model, "features": feature_columns, "anomaly_model": anomaly,
                 "metadata": {"sample_cap_per_class": cap, "classes": classes.tolist()}}, "mirsad_ai_brain_full.pkl")
    print("Saved mirsad_ai_brain_full.pkl")


if __name__ == "__main__":
    main()
