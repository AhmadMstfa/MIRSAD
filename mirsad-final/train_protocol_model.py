"""Train Layer 4 on the protocol feature windows produced by ingest_all.py."""
import argparse, glob, os, sys
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from config import PROCESSED_ROOT
from protocol_features import FEATURE_NAMES

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.join(PROCESSED_ROOT, "protocol_layer")

def main():
    p = argparse.ArgumentParser(); p.add_argument("--quick", action="store_true"); args = p.parse_args()
    cap = 5_000 if args.quick else 20_000
    frames = []
    for folder in ("normal_baseline", "gps_spoofing", "signal_jamming", "command_injection", "mavlink_flooding"):
        files = glob.glob(os.path.join(ROOT, folder, "*.csv")); parts = []
        for f in sorted(files):
            try: parts.append(pd.read_csv(f, nrows=max(100, cap // max(1, len(files)))))
            except (OSError, ValueError, pd.errors.ParserError) as e: print(f"  skipped {f}: {e}")
        if parts:
            data = pd.concat(parts, ignore_index=True).sample(n=min(cap, sum(map(len, parts))), random_state=42)
            frames.append(data); print(f"  {folder}: {len(data):,} sampled windows")
    if not frames: print("No protocol features found; keeping the existing protocol model."); return
    data = pd.concat(frames, ignore_index=True).dropna(subset=FEATURE_NAMES + ["attack_type"])
    X, y = data[FEATURE_NAMES].astype(np.float32).values, data.attack_type.astype(int).values
    if len(np.unique(y)) < 2: print("Need at least two protocol classes; keeping existing model."); return
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=.2, random_state=42, stratify=y)
    model = RandomForestClassifier(n_estimators=80 if args.quick else 140, max_depth=16, min_samples_leaf=2, n_jobs=-1, random_state=42)
    model.fit(Xtr, ytr); print(f"Protocol validation accuracy: {accuracy_score(yte, model.predict(Xte)):.2%}")
    joblib.dump({"model": model, "features": FEATURE_NAMES, "metadata": {"sample_cap_per_class": cap}}, "mirsad_protocol_brain.pkl")
    print("Saved mirsad_protocol_brain.pkl")
if __name__ == "__main__": main()
