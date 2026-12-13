"""Honest numbers for Layers 1, 3 and 4, written to reports/model_evaluation.md and .json.

A random row split on time-series logs puts near-identical neighbouring rows
in both train and test, so it reports what the model memorised, not what it
will do on a new flight. This script evaluates the way a technical judge asks:

  Layer 1
    1. The old setup (all 21 raw columns, random row split), for comparison.
    2. Latitude-only shortcut: both a 1-feature RF and the 1-line rule
       `latitude_deg > 40` for GPS spoofing.
    3. The new location-free feature set (derived_features.LAYER1_FEATURES)
       with 5-fold block cross-validation (2-second blocks per log).
    4. Cross-dataset: train without the live HackRF spoofing flight, then test
       on that flight only.

  Layer 3 (GNSS consistency rule)
    Chronological evaluation on real processed flights and any downloaded
    unseen PX4 ULog flights in Mirsad_Data/uav_attack_data_external/.

  Layer 4 (protocol model)
    Random window split vs leave-one-file-out across all capture files,
    reporting detection rate (recall), precision, and false-alarm rate.

Nothing here loads the shipped pickles; every model is trained from the CSVs.

    python evaluate_models.py
"""

import glob
import json
import math
import os
import sys
from datetime import date

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import GroupKFold, train_test_split

from config import (
    PROCESSED_ROOT,
    PROTOCOL_CONFIDENCE_THRESHOLD,
    PROTOCOL_MAX_ENTROPY,
    PROTOCOL_MIN_TOP1_RATIO,
)
from derived_features import LAYER1_FEATURES, add_derived_columns
from protocol_features import FEATURE_NAMES
from rule_engine import RuleEngine

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

L1_CLASSES = {"normal_baseline": 0, "gps_spoofing": 1, "signal_jamming": 2}
L1_NAMES = {0: "normal", 1: "gps_spoofing", 2: "signal_jamming"}
L4_CLASSES = {"normal_baseline": 0, "command_injection": 3, "mavlink_flooding": 4}
L4_NAMES = {0: "normal", 3: "command_injection", 4: "mavlink_flooding"}
OLD_NON_FEATURES = {"time_usec", "timestamp", "attack_enabled", "attack_type", "source_file"}
CAP_PER_FILE = 12_500   # matches train_mirsad_ai.py (25k per class over 2 files)
BLOCK_ROWS = 10         # ~2 s at the 5 Hz these logs are sampled at
EXTERNAL_ROOT = os.path.join("Mirsad_Data", "uav_attack_data_external")
RF = dict(n_estimators=140, max_depth=18, min_samples_leaf=3,
          class_weight="balanced_subsample", n_jobs=-1, random_state=42)


def forest():
    return RandomForestClassifier(**RF)


def load_layer1():
    frames = []
    raw_cols = None
    for folder, cid in L1_CLASSES.items():
        for path in sorted(glob.glob(os.path.join(PROCESSED_ROOT, folder, "*.csv"))):
            df = pd.read_csv(path, nrows=CAP_PER_FILE)
            if raw_cols is None:
                raw_cols = [c for c in df.columns if c not in OLD_NON_FEATURES]
            if "attack_enabled" in df:
                df["y"] = np.where(df["attack_enabled"].astype(float) > 0, cid, 0)
            else:
                df["y"] = cid
            df["source"] = os.path.basename(path)
            df["block"] = df["source"] + ":" + (np.arange(len(df)) // BLOCK_ROWS).astype(str)
            frames.append(df)
    combined = pd.concat(frames, ignore_index=True)
    return add_derived_columns(combined), raw_cols or []


def per_class_metrics(y_true, y_pred, names):
    labels = sorted(names)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    rows = {}
    lines = ["| Class | Rows | Detection / Recall | Precision |", "|---|---|---|---|"]
    for i, lab in enumerate(labels):
        support = int(cm[i].sum())
        recall = float(cm[i, i] / support) if support else float("nan")
        col = int(cm[:, i].sum())
        precision = float(cm[i, i] / col) if col else float("nan")
        rows[names[lab]] = {"support": support, "recall": round(recall, 4), "precision": round(precision, 4)}
        lines.append(f"| {names[lab]} | {support:,} | {recall:.1%} | {precision:.1%} |")
    normal = labels.index(0)
    normal_n = int(cm[normal].sum())
    fa = float(1 - cm[normal, normal] / normal_n) if normal_n else float("nan")
    lines.append("")
    lines.append(f"False-alarm rate (normal flagged as attack): **{fa:.1%}** of {normal_n:,}.")
    return "\n".join(lines), fa, rows


def accuracy(y_true, y_pred):
    return float(np.mean(np.asarray(y_true) == np.asarray(y_pred)))


def _dist_m(lat1, lon1, lat2, lon2):
    r = 6_371_000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def layer1(out):
    d, raw_cols = load_layer1()
    y = d["y"].values
    out.append("## Layer 1: telemetry model\n")
    out.append("Rows per log and label:\n")
    out.append("| Log | Label | Rows | Mean latitude |\n|---|---|---|---|")
    for (src, lab), g in d.groupby(["source", "y"]):
        out.append(f"| {src[:48]} | {L1_NAMES[lab]} | {len(g):,} | {g['latitude_deg'].mean():.1f} |")
    out.append("")

    # 1. Old setup (all 21 raw columns, random row split).
    old_cols = [c for c in raw_cols if c in d.columns]
    Xo = d[old_cols].apply(pd.to_numeric, errors="coerce").fillna(0).values
    tr, te = train_test_split(np.arange(len(d)), test_size=.2, random_state=42, stratify=y)
    m_old = forest().fit(Xo[tr], y[tr])
    p_old = m_old.predict(Xo[te])
    old_acc = accuracy(y[te], p_old)
    old_tbl, old_fa, old_rows = per_class_metrics(y[te], p_old, L1_NAMES)
    imp = sorted(zip(m_old.feature_importances_, old_cols), reverse=True)[:5]
    out.append(f"### 1. Old setup ({len(old_cols)} raw columns, random 80/20 split)\n")
    out.append(f"Accuracy: **{old_acc:.1%}**. Top features: "
               + ", ".join(f"{n} ({v:.0%})" for v, n in imp) + ".\n")
    out.append(old_tbl + "\n")

    # 2. Latitude alone (RF + explicit 1-line threshold rule).
    lat = d[["latitude_deg"]].values
    m_lat = forest().fit(lat[tr], y[tr])
    p_lat = m_lat.predict(lat[te])
    lat_acc = accuracy(y[te], p_lat)
    lat_tbl, lat_fa, lat_rows = per_class_metrics(y[te], p_lat, L1_NAMES)

    spoof_true = (y == 1)
    lat_gt_40 = (d["latitude_deg"].values > 40.0)
    tp40 = int(np.sum(lat_gt_40 & spoof_true))
    fp40 = int(np.sum(lat_gt_40 & ~spoof_true))
    prec40 = tp40 / max(1, tp40 + fp40)
    rec40 = tp40 / max(1, int(spoof_true.sum()))
    far40 = int(np.sum(lat_gt_40 & (y == 0))) / max(1, int(np.sum(y == 0)))

    out.append("### 2. Latitude shortcut proof\n")
    out.append(f"- 1-feature RF on `latitude_deg` (same split): accuracy **{lat_acc:.1%}**.\n")
    out.append(f"- Explicit 1-line rule `latitude_deg > 40` for `gps_spoofing` (all rows): "
               f"**{prec40:.1%}** precision, **{rec40:.1%}** recall, **{far40:.1%}** normal FAR.\n")
    out.append("Because spoofing rows come mainly from Zurich (lat 47.4) while normal/jamming rows come "
               "from Japan (lat 36.2), the old model learned geography instead of attacks.\n")
    out.append(lat_tbl + "\n")

    # 3. New location-free features, 5-fold block CV.
    Xn = d[LAYER1_FEATURES].values
    pred = np.zeros_like(y)
    for tr_i, te_i in GroupKFold(n_splits=5).split(Xn, y, d["block"]):
        pred[te_i] = forest().fit(Xn[tr_i], y[tr_i]).predict(Xn[te_i])
    block_acc = accuracy(y, pred)
    table, fa3, block_rows = per_class_metrics(y, pred, L1_NAMES)
    out.append("### 3. Location-free features, 5-fold block cross-validation\n")
    out.append(f"Features ({len(LAYER1_FEATURES)}): {', '.join(LAYER1_FEATURES)}. "
               f"Accuracy: **{block_acc:.1%}**.\n")
    out.append(table + "\n")

    # 4. Cross-dataset: hold out the live HackRF flight.
    held = d["source"].str.contains("spoofing-hackrf")
    cross = {}
    if held.any():
        m_cross = forest().fit(Xn[~held], y[~held])
        p4 = m_cross.predict(Xn[held])
        yt = y[held]
        spoof = yt == 1
        hit = float(np.mean(p4[spoof] == 1)) if spoof.any() else float("nan")
        fa = float(np.mean(p4[~spoof] != 0)) if (~spoof).any() else float("nan")
        out.append("### 4. Cross-dataset: live HackRF spoofing flight, never seen in training\n")
        out.append(f"Spoofed rows caught: **{hit:.1%}** of {int(spoof.sum())}. "
                   f"Normal rows of that flight flagged: **{fa:.1%}** of {int((~spoof).sum())}.\n")
        out.append("Row-by-row IMU/speed telemetry alone is weak evidence of GPS spoofing on an unseen flight; "
                   "Layer 3's GNSS consistency rule carries live spoofing detection.\n")
        cross = {
            "spoof_rows": int(spoof.sum()),
            "spoof_detection_rate": round(hit, 4),
            "normal_rows": int((~spoof).sum()),
            "normal_far": round(fa, 4),
        }

    return {
        "old_setup": {"num_features": len(old_cols), "accuracy": round(old_acc, 4),
                      "normal_far": round(old_fa, 4), "per_class": old_rows,
                      "top_features": [(n, round(float(v), 4)) for v, n in imp]},
        "latitude_only": {"rf_accuracy": round(lat_acc, 4), "rf_normal_far": round(lat_fa, 4),
                          "rule_gt40_precision": round(prec40, 4), "rule_gt40_recall": round(rec40, 4),
                          "rule_gt40_normal_far": round(far40, 4)},
        "location_free_block_cv": {"features": list(LAYER1_FEATURES), "accuracy": round(block_acc, 4),
                                   "normal_far": round(fa3, 4), "per_class": block_rows},
        "cross_dataset_hackrf": cross,
    }


def _eval_gnss_stream(df, lat_col="latitude_deg", lon_col="longitude_deg",
                      gs_col="velocity", ekf_col=None, attack_mask=None):
    rules = RuleEngine()
    hits = np.zeros(len(df), dtype=bool)
    t_arr = df["time_usec"].astype(float).values / 1e6 if "time_usec" in df else np.arange(len(df)) * 0.2
    lats = df[lat_col].astype(float).values
    lons = df[lon_col].astype(float).values
    gss = df[gs_col].astype(float).values if gs_col in df else np.zeros(len(df))
    ekfs = df[ekf_col].astype(float).values if ekf_col and ekf_col in df else np.zeros(len(df))

    for i in range(len(df)):
        res = rules._check_gnss_consistency({
            "latitude_deg": float(lats[i]),
            "longitude_deg": float(lons[i]),
            "timestamp": float(t_arr[i]),
            "groundspeed": float(gss[i]),
            "ekf_pos_horiz_variance": float(ekfs[i]),
        })
        hits[i] = res is not None

    if attack_mask is None:
        return {"rows": int(len(df)), "flagged_rows": int(hits.sum()),
                "any_false_alarm": bool(hits.any()),
                "far": round(float(hits.mean()), 4)}
    atk = np.asarray(attack_mask, dtype=bool)
    ben = ~atk
    return {
        "attack_rows": int(atk.sum()),
        "attack_detected_rows": int(hits[atk].sum()),
        "any_attack_hit": bool(hits[atk].any()) if atk.any() else False,
        "detection_rate": round(float(hits[atk].mean()), 4) if atk.any() else None,
        "benign_rows": int(ben.sum()),
        "benign_flagged_rows": int(hits[ben].sum()),
        "benign_far": round(float(hits[ben].mean()), 4) if ben.any() else None,
    }


def layer3_gnss(out):
    out.append("## Layer 3: GNSS consistency rule on real flight logs\n")
    results = {}

    benign_csv = os.path.join(PROCESSED_ROOT, "normal_baseline", "log_ingested_ace-benign-log_0_2033-8-19-16-27-30.csv")
    if os.path.exists(benign_csv):
        dfb = pd.read_csv(benign_csv)
        rb = _eval_gnss_stream(dfb, attack_mask=None)
        results["ace_benign"] = rb
        out.append(f"- **ACE benign live flight** ({rb['rows']:,} rows): false-alarm rate **{rb['far']:.1%}** ({rb['flagged_rows']} rows).")

    hackrf_csv = os.path.join(PROCESSED_ROOT, "gps_spoofing", "log_ingested_ace-spoofing-hackrf-log_5_2033-8-19-17-14-18.csv")
    if os.path.exists(hackrf_csv):
        dfh = pd.read_csv(hackrf_csv)
        mask = dfh["attack_enabled"].astype(float).values > 0
        rh = _eval_gnss_stream(dfh, attack_mask=mask)
        results["ace_hackrf"] = rh
        out.append(
            f"- **ACE HackRF spoofing CSV** (fused position only, no EKF variance column): "
            f"benign FAR **{rh['benign_far']:.1%}**, spoofed jump detection **{rh['detection_rate']:.1%}** "
            f"(note: smooth ramp spoofing without raw `ekf_pos_horiz_variance` requires EKF innovation/test-ratio telemetry)."
        )

    # Evaluate downloaded unseen PX4 ULog flights (include_diagnostics=True provides raw GPS + EKF test ratio).
    ulogs = sorted(glob.glob(os.path.join(EXTERNAL_ROOT, "**", "*.ulg"), recursive=True))
    if ulogs:
        from ulog_to_training_csv import convert
        out.append("\n### Unseen cross-platform UAVAttackData flights (PX4 VTOL / Tail-Sitter / Plane SITL)\n")
        out.append("| Flight | Scenario | Rows | Spoof Detection | Benign FAR |\n|---|---|---|---|---|")
        otu_results = {}
        for p in ulogs:
            rel = os.path.relpath(p, EXTERNAL_ROOT).replace("\\", "/")
            try:
                dfu = convert(p, include_diagnostics=True)
            except Exception as exc:
                out.append(f"| {rel} | error | 0 | n/a | {exc} |")
                continue
            lat_col = "gps_lat" if "gps_lat" in dfu else "latitude_deg"
            lon_col = "gps_lon" if "gps_lon" in dfu else "longitude_deg"
            if "GPS_Spoofing" in rel and "gt_lat" in dfu and "gps_lat" in dfu:
                dlat = (dfu["gt_lat"] - dfu["gps_lat"]) * 111320.0
                dlon = (dfu["gt_lon"] - dfu["gps_lon"]) * 111320.0 * np.cos(np.radians(dfu["gt_lat"]))
                err_m = np.hypot(dlat, dlon)
                atk_mask = (err_m > 30.0) | (dfu["ekf_pos_horiz_variance"] > 0.8)
                res = _eval_gnss_stream(dfu, lat_col=lat_col, lon_col=lon_col,
                                        gs_col="groundspeed", ekf_col="ekf_pos_horiz_variance",
                                        attack_mask=atk_mask)
                det_s = f"{res['detection_rate']:.1%}" if res["detection_rate"] is not None else "n/a"
                far_s = f"{res['benign_far']:.1%}" if res["benign_far"] is not None else "n/a"
                out.append(f"| {rel} | GPS Spoofing | {len(dfu):,} | **{det_s}** | **{far_s}** |")
                otu_results[rel] = res
            elif "Normal" in rel:
                res = _eval_gnss_stream(dfu, lat_col=lat_col, lon_col=lon_col,
                                        gs_col="groundspeed", ekf_col="ekf_pos_horiz_variance",
                                        attack_mask=None)
                out.append(f"| {rel} | Normal | {len(dfu):,} | n/a | **{res['far']:.1%}** |")
                otu_results[rel] = res
        results["otu_unseen_ulogs"] = otu_results
    out.append("")
    return results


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
    file_counts = {}
    for lab, g in d.groupby("y"):
        file_counts[L4_NAMES[lab]] = {"files": int(g["source"].nunique()), "windows": int(len(g))}
        out.append(f"| {L4_NAMES[lab]} | {g['source'].nunique()} | {len(g):,} |")
    out.append("")

    tr, te = train_test_split(np.arange(len(d)), test_size=.2, random_state=42, stratify=y)
    rnd_pred = forest().fit(X[tr], y[tr]).predict(X[te])
    rnd = accuracy(y[te], rnd_pred)

    pred = np.zeros_like(y)
    max_prob = np.ones(len(y), dtype=np.float32)
    for src in d["source"].unique():
        test = (d["source"] == src).values
        if len(np.unique(y[~test])) < 2:
            continue
        clf = forest().fit(X[~test], y[~test])
        pred[test] = clf.predict(X[test])
        max_prob[test] = np.max(clf.predict_proba(X[test]), axis=1)

    lofo_acc = accuracy(y, pred)
    table, lofo_fa, lofo_rows = per_class_metrics(y, pred, L4_NAMES)

    flood_like = (d["top1_ratio"].values >= PROTOCOL_MIN_TOP1_RATIO) | (d["entropy"].values <= PROTOCOL_MAX_ENTROPY)
    pred_gated = np.where((pred != 0) & flood_like & (max_prob >= PROTOCOL_CONFIDENCE_THRESHOLD), pred, 0)
    gated_acc = accuracy(y, pred_gated)
    gated_table, gated_fa, gated_rows = per_class_metrics(y, pred_gated, L4_NAMES)

    out.append(f"Random window split (overlapping windows on both sides): **{rnd:.1%}**. "
               f"Raw leave-one-file-out (unseen captures): **{lofo_acc:.1%}**.\n")
    out.append(table + "\n")
    out.append(f"### Production-gated leave-one-file-out (top1 >= {PROTOCOL_MIN_TOP1_RATIO} or entropy <= {PROTOCOL_MAX_ENTROPY}, conf >= {PROTOCOL_CONFIDENCE_THRESHOLD})\n")
    out.append(f"Accuracy: **{gated_acc:.1%}**.\n")
    out.append(gated_table + "\n")
    out.append("Command injection has only two capture files (`corruption` and `suspension`); with one held out "
               "the protocol model cannot generalise from message IDs alone, which matches the README. "
               "Layer 3 handles command injection.\n")
    return {
        "dataset": file_counts,
        "random_split_accuracy": round(rnd, 4),
        "leave_one_file_out": {"accuracy": round(lofo_acc, 4), "normal_far": round(lofo_fa, 4), "per_class": lofo_rows},
        "gated_leave_one_file_out": {"accuracy": round(gated_acc, 4), "normal_far": round(gated_fa, 4), "per_class": gated_rows},
    }


def main():
    out = [f"# MIRSAD model evaluation ({date.today().isoformat()})\n",
           "Generated by `python evaluate_models.py` from the CSVs in "
           f"`{PROCESSED_ROOT}` (and unseen `.ulg` flights where present). No shipped pickle is loaded.\n"]
    l1 = layer1(out)
    l3 = layer3_gnss(out)
    l4 = layer4(out)

    os.makedirs("reports", exist_ok=True)
    md_path = os.path.join("reports", "model_evaluation.md")
    json_path = os.path.join("reports", "model_evaluation.json")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump({"date": date.today().isoformat(), "layer1": l1, "layer3_gnss": l3, "layer4": l4}, fh, indent=2)

    print("\n".join(out))
    print(f"\nWritten to {md_path} and {json_path}")


if __name__ == "__main__":
    main()
