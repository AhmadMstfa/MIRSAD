"""Honest numbers for Layers 1 and 4, written to reports/model_evaluation.md.

A random row split on time-series logs puts near-identical neighbouring rows
in both train and test, so it reports what the model memorised, not what it
will do on a new flight. This script evaluates the way a judge would ask:

  Layer 1
    1. The old setup (every column, random row split), for comparison.
    2. A one-feature "model" that only knows latitude, to show the shortcut.
    3. The new feature set (derived_features.LAYER1_FEATURES) with
       block cross-validation: rows are grouped into 2-second blocks within
       each log, and whole blocks go to train or test.
    4. Cross-dataset: train without the live HackRF spoofing flight, then
       test on that flight only.

  Layer 4
    Leave-one-file-out: every capture file is held out in turn, so a window
    is never tested against overlapping windows from its own file.

Nothing here loads the shipped pickles; every model is trained from the CSVs.

    python evaluate_models.py
"""
import glob
import os
import sys
from datetime import date

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import GroupKFold, train_test_split

from config import PROCESSED_ROOT
from derived_features import LAYER1_FEATURES, add_derived_columns
from protocol_features import FEATURE_NAMES

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

L1_CLASSES = {"normal_baseline": 0, "gps_spoofing": 1, "signal_jamming": 2}
L1_NAMES = {0: "normal", 1: "gps_spoofing", 2: "signal_jamming"}
L4_CLASSES = {"normal_baseline": 0, "command_injection": 3, "mavlink_flooding": 4}
L4_NAMES = {0: "normal", 3: "command_injection", 4: "mavlink_flooding"}
OLD_NON_FEATURES = {"time_usec", "timestamp", "attack_enabled", "attack_type", "source_file"}
CAP_PER_FILE = 12_500   # matches train_mirsad_ai.py (25k per class over 2 files)
BLOCK_ROWS = 10         # ~2 s at the 5 Hz these logs are sampled at
RF = dict(n_estimators=140, max_depth=18, min_samples_leaf=3,
          class_weight="balanced_subsample", n_jobs=-1, random_state=42)


def forest():
    return RandomForestClassifier(**RF)


def load_layer1():
    frames = []
    for folder, cid in L1_CLASSES.items():
        for path in sorted(glob.glob(os.path.join(PROCESSED_ROOT, folder, "*.csv"))):
            df = pd.read_csv(path, nrows=CAP_PER_FILE)
            if "attack_enabled" in df:
                df["y"] = np.where(df["attack_enabled"].astype(float) > 0, cid, 0)
            else:
                df["y"] = cid
            df["source"] = os.path.basename(path)
            df["block"] = df["source"] + ":" + (np.arange(len(df)) // BLOCK_ROWS).astype(str)
            frames.append(df)
    return add_derived_columns(pd.concat(frames, ignore_index=True))


def per_class_table(y_true, y_pred, names):
    labels = sorted(names)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    lines = ["| Class | Rows | Recall | Precision |", "|---|---|---|---|"]
    for i, lab in enumerate(labels):
        support = cm[i].sum()
        recall = cm[i, i] / support if support else float("nan")
        col = cm[:, i].sum()
        precision = cm[i, i] / col if col else float("nan")
        lines.append(f"| {names[lab]} | {support:,} | {recall:.1%} | {precision:.1%} |")
    normal = labels.index(0)
    fa = 1 - cm[normal, normal] / cm[normal].sum() if cm[normal].sum() else float("nan")
    lines.append("")
    lines.append(f"False alarms on normal rows: **{fa:.1%}** of {cm[normal].sum():,}.")
    return "\n".join(lines), fa


def accuracy(y_true, y_pred):
    return float(np.mean(np.asarray(y_true) == np.asarray(y_pred)))


def layer1(out):
    d = load_layer1()
    y = d["y"].values
    out.append("## Layer 1: telemetry model\n")
    out.append("Rows per log and label:\n")
    out.append("| Log | Label | Rows | Mean latitude |\n|---|---|---|---|")
    for (src, lab), g in d.groupby(["source", "y"]):
        out.append(f"| {src[:48]} | {L1_NAMES[lab]} | {len(g):,} | {g['latitude_deg'].mean():.1f} |")
    out.append("")

    # 1. Old setup.
    old_cols = [c for c in d.columns if c not in OLD_NON_FEATURES | {"y", "source", "block"}
                and c not in LAYER1_FEATURES or c in ("velocity", "velocity_up")]
    old_cols = [c for c in old_cols if c in pd.read_csv(
        glob.glob(os.path.join(PROCESSED_ROOT, "gps_spoofing", "*.csv"))[0], nrows=1).columns]
    Xo = d[old_cols].apply(pd.to_numeric, errors="coerce").fillna(0).values
    tr, te = train_test_split(np.arange(len(d)), test_size=.2, random_state=42, stratify=y)
    m = forest().fit(Xo[tr], y[tr])
    old_acc = accuracy(y[te], m.predict(Xo[te]))
    imp = sorted(zip(m.feature_importances_, old_cols), reverse=True)[:5]
    out.append("### 1. The old setup (all columns, random row split)\n")
    out.append(f"Accuracy: **{old_acc:.1%}**. Top features: "
               + ", ".join(f"{n} ({v:.0%})" for v, n in imp) + ".\n")

    # 2. Latitude only.
    lat = d[["latitude_deg"]].values
    m = forest().fit(lat[tr], y[tr])
    lat_acc = accuracy(y[te], m.predict(lat[te]))
    out.append("### 2. Latitude alone, same split\n")
    out.append(f"Accuracy: **{lat_acc:.1%}**. A model that knows only where the log was "
               "recorded scores close to the full model, so the full model's score says "
               "little about attacks.\n")

    # 3. New features, block CV.
    Xn = d[LAYER1_FEATURES].values
    pred = np.zeros_like(y)
    for tr_i, te_i in GroupKFold(n_splits=5).split(Xn, y, d["block"]):
        pred[te_i] = forest().fit(Xn[tr_i], y[tr_i]).predict(Xn[te_i])
    table, fa3 = per_class_table(y, pred, L1_NAMES)
    out.append("### 3. Location-free features, 5-fold block cross-validation\n")
    out.append(f"Features: {', '.join(LAYER1_FEATURES)}. Accuracy: **{accuracy(y, pred):.1%}**.\n")
    out.append(table + "\n")

    # 4. Cross-dataset: hold out the live HackRF flight.
    held = d["source"].str.contains("spoofing-hackrf")
    if held.any():
        m = forest().fit(Xn[~held], y[~held])
        p4 = m.predict(Xn[held])
        yt = y[held]
        spoof = yt == 1
        hit = float(np.mean(p4[spoof] == 1)) if spoof.any() else float("nan")
        fa = float(np.mean(p4[~spoof] != 0)) if (~spoof).any() else float("nan")
        out.append("### 4. Cross-dataset: the live HackRF spoofing flight, never seen in training\n")
        out.append(f"Spoofed rows caught: **{hit:.1%}** of {int(spoof.sum())}. "
                   f"Normal rows of that flight flagged: **{fa:.1%}** of {int((~spoof).sum())}.\n")
        out.append("This is the number that predicts behaviour on a new vehicle. Row-by-row "
                   "telemetry is weak evidence of spoofing on its own, which is why the GNSS "
                   "consistency rule in Layer 3 now carries GPS spoofing in the live demo.\n")
    return {"old_acc": old_acc, "lat_acc": lat_acc}


def layer4(out):
    frames = []
    root = os.path.join(PROCESSED_ROOT, "protocol_layer")
    for folder, cid in L4_CLASSES.items():
        for path in sorted(glob.glob(os.path.join(root, folder, "*.csv"))):
            df = pd.read_csv(path)
            df["y"] = cid
            df["source"] = os.path.basename(path)
            frames.append(df)
    d = pd.concat(frames, ignore_index=True).dropna(subset=FEATURE_NAMES)
    X, y = d[FEATURE_NAMES].astype(np.float32).values, d["y"].values
    out.append("## Layer 4: protocol model\n")
    out.append("| Class | Files | Windows |\n|---|---|---|")
    for lab, g in d.groupby("y"):
        out.append(f"| {L4_NAMES[lab]} | {g['source'].nunique()} | {len(g):,} |")
    out.append("")

    tr, te = train_test_split(np.arange(len(d)), test_size=.2, random_state=42, stratify=y)
    rnd = accuracy(y[te], forest().fit(X[tr], y[tr]).predict(X[te]))

    pred = np.zeros_like(y)
    for src in d["source"].unique():
        test = (d["source"] == src).values
        if len(np.unique(y[~test])) < 2:
            continue
        pred[test] = forest().fit(X[~test], y[~test]).predict(X[test])
    table, _ = per_class_table(y, pred, L4_NAMES)
    out.append(f"Random window split (overlapping windows on both sides): {rnd:.1%}. "
               f"Leave-one-file-out: **{accuracy(y, pred):.1%}**.\n")
    out.append(table + "\n")
    out.append("Command injection has two capture files; with one held out the model has "
               "very little to learn from, so read its row as 'not detectable from message IDs "
               "alone', which matches the README. The rule engine handles it.\n")


def main():
    out = [f"# MIRSAD model evaluation ({date.today().isoformat()})\n",
           "Generated by `python evaluate_models.py` from the CSVs in "
           f"`{PROCESSED_ROOT}`. No shipped pickle is loaded.\n"]
    layer1(out)
    layer4(out)
    os.makedirs("reports", exist_ok=True)
    with open(os.path.join("reports", "model_evaluation.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    print("\n".join(out))
    print("\nWritten to reports/model_evaluation.md")


if __name__ == "__main__":
    main()
