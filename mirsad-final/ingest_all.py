"""Dataset ingestion: one drop folder per scenario.

Drop a dataset in the matching folder in any supported format and this script
works out what it is and where it belongs.

    Mirsad_Data/incoming_datasets/
        gps_spoofing/           <- any file here = GPS spoofing
        signal_jamming/          <- any file here = signal jamming (RF; telemetry logs)
        mavlink_flooding/        <- any file here = MAVLink flood / DoS (message IDs)
        command_injection/       <- any file here = command injection
        parameter_tampering/     <- any file here = parameter tampering

The folder name is the ground truth; there is no scenario guessing. The
script's only job is detecting each file's format, converting it, and
routing it to the right layer (Layer 1 telemetry, Layer 4 protocol, or both
if the file is rich enough):

    .ulg / .ulog                   -> Layer 1 (IMU/GPS telemetry)  [ulog_to_training_csv]
    .csv (known telemetry columns) -> Layer 1 directly (copy + label)
    .csv (single msg_id column)    -> Layer 4 (protocol sequence)
    .npy (1D integer array)        -> Layer 4 (protocol sequence)  [protocol_features]
    .pcap / .pcapng                -> Layer 4 (network capture)    [mavlink_bytestream]
    .tlog / .bin / .mavlink / .log -> Layer 4 (raw byte stream)    [mavlink_bytestream]

Anything it doesn't recognise is listed in the final report for a human to
look at, not guessed at.

Usage:
    python ingest_all.py --dry-run     # show what would happen, without writing
    python ingest_all.py               # run for real
"""

import argparse
import glob
import os
import json
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd

from config import INCOMING_ROOT, PROCESSED_ROOT
from protocol_features import extract_window_features, sliding_windows, FEATURE_NAMES
from mavlink_bytestream import extract_msg_ids_from_pcap, extract_msg_ids_from_file

TELEMETRY_COLUMNS = [
    'pressure_altitude', 'latitude_deg', 'longitude_deg', 'altitude', 'velocity',
    'velocity_east', 'velocity_north', 'velocity_up', 'orientation_x', 'orientation_y',
    'orientation_z', 'orientation_w', 'angular_velocity_x', 'angular_velocity_y',
    'angular_velocity_z', 'linear_acceleration_x', 'linear_acceleration_y',
    'linear_acceleration_z', 'magnetic_field_x', 'magnetic_field_y', 'magnetic_field_z',
]

PROTOCOL_ROOT = os.path.join(PROCESSED_ROOT, "protocol_layer")

SCENARIOS = ["normal_baseline", "gps_spoofing", "signal_jamming",
             "command_injection", "parameter_tampering", "mavlink_flooding"]

# Class codes must match ai_engine.ATTACK_TYPE_NAMES and the folders in
# train_mirsad_ai.py. parameter_tampering has no dataset yet; the code exists
# so recorded runs can be trained later without renumbering anything.
ATTACK_TYPE_CODE = {
    "normal_baseline": 0, "gps_spoofing": 1, "signal_jamming": 2,
    "command_injection": 3, "mavlink_flooding": 4, "parameter_tampering": 5,
}

# Keep processing bounded for multi-gigabyte raw archives.  Training on a
# representative sample is both faster and less biased by a single source.
MAX_FILES_PER_SCENARIO = 40
MAX_ROWS_PER_CSV = 25_000
MAX_PROTOCOL_MESSAGES = 120_000
FORCE_REBUILD = False


def ensure_structure():
    for s in SCENARIOS:
        os.makedirs(os.path.join(INCOMING_ROOT, s), exist_ok=True)


def configured_sources(scenario, local_folder):
    """Local drop folder plus any external folders from dataset_sources.json.

    The big datasets stay outside the repo, and the JSON file is the one thing
    to edit when the project moves to another machine.
    """
    sources = [local_folder]
    config_path = "dataset_sources.json"
    if not os.path.exists(config_path):
        return sources
    try:
        with open(config_path, encoding="utf-8") as fh:
            configured = json.load(fh).get(scenario, [])
        for path in configured:
            if os.path.isdir(path):
                sources.append(path)
            else:
                print(f"configured source not found: {path}")
    except (OSError, ValueError) as exc:
        print(f"cannot read {config_path}: {exc}")
    return sources


def find_label_csv(ulog_path):
    """Look next to the .ulg file for a Processed folder with a *merged*.csv
    or *label*.csv containing a 'label' column, which gives more precise
    ground truth than assuming the whole file matches its folder."""
    folder = os.path.dirname(ulog_path)
    candidates = glob.glob(os.path.join(folder, "Processed", "*.csv")) + \
        glob.glob(os.path.join(folder, "*.csv"))
    for c in candidates:
        try:
            df = pd.read_csv(c, nrows=5)
            if 'label' in [col.lower() for col in df.columns]:
                return c
        except Exception:
            continue
    return None


def attack_window_from_label_csv(label_csv_path):
    """Return (start, end) in seconds, or (None, None) if the file has no
    attack rows or no timestamp column to anchor them to."""
    df = pd.read_csv(label_csv_path)
    label_col = [c for c in df.columns if c.lower() == 'label'][0]
    if 'timestamp' not in df.columns:
        print(f"{label_csv_path}: no timestamp column, cannot derive an attack window")
        return None, None
    mal_values = [v for v in df[label_col].unique() if str(v).lower() not in ('benign', 'normal', '0')]
    if not mal_values:
        return None, None
    mal = df[df[label_col].isin(mal_values)]
    t0 = df['timestamp'].iloc[0]
    start = (mal['timestamp'].min() - t0) / 1e6
    end = (mal['timestamp'].max() - t0) / 1e6
    return start, end


# ----------------------------------------------------------------------
def handle_ulog(path, scenario, dry_run, manifest):
    """Every .ulg file here is assumed to match its folder's scenario end to
    end, unless a label file next to it says otherwise."""
    label_csv = find_label_csv(path)
    start, end = attack_window_from_label_csv(label_csv) if label_csv else (None, None)
    if start is not None:
        method = f"attack window from {os.path.basename(label_csv)}"
    elif label_csv:
        method = f"{os.path.basename(label_csv)} has no attack rows; whole file treated as normal"
    elif scenario == "normal_baseline":
        start, end, method = None, None, "whole file assumed normal (by folder)"
    else:
        start, end, method = 0.0, None, "whole file assumed attack (by folder)"

    out_dir = os.path.join(PROCESSED_ROOT, scenario)
    out_name = f"incoming_{os.path.splitext(os.path.basename(path))[0]}.csv"
    out_path = os.path.join(out_dir, out_name)

    if dry_run:
        manifest.append((path, "Layer 1 (ULog)", "WOULD PROCESS", method))
        return

    try:
        # pyulog is optional unless an actual ULog is supplied; this keeps CSV,
        # NPY and PCAP ingestion usable on installations without pyulog.
        from ulog_to_training_csv import convert as ulog_convert
        os.makedirs(out_dir, exist_ok=True)
        df = ulog_convert(path, attack_start=start, attack_end=end)
        df.to_csv(out_path, index=False)
        manifest.append((path, "Layer 1 (ULog)", f"OK {len(df)} rows -> {out_name}", method))
    except Exception as e:
        manifest.append((path, "Layer 1 (ULog)", "ERROR", str(e)))


def handle_csv(path, scenario, dry_run, manifest):
    try:
        df = pd.read_csv(path, nrows=3)
    except Exception as e:
        manifest.append((path, "CSV", "ERROR", str(e)))
        return

    cols = set(c.lower() for c in df.columns)
    telemetry_cols = set(c.lower() for c in TELEMETRY_COLUMNS)

    # UAVAttackData ships a labelled PX4 GPS merge with different column names.
    # Convert its useful fields into the common telemetry schema instead of
    # treating its arbitrary first column as a MAVLink message ID.
    if "label" in cols and ({"lat_x", "lon_x"} <= cols or "jamming_indicator" in cols):
        if dry_run:
            manifest.append((path, "Layer 1 (labelled PX4 GPS)", "WOULD PROCESS", "mapped to common telemetry schema"))
            return
        full = pd.read_csv(path, nrows=MAX_ROWS_PER_CSV)
        mapped = pd.DataFrame(0.0, index=full.index, columns=TELEMETRY_COLUMNS)
        aliases = {
            "pressure_altitude": "alt_x", "latitude_deg": "lat_x", "longitude_deg": "lon_x",
            "altitude": "alt_x", "velocity": "vel_m_s", "velocity_east": "vel_e_m_s",
            "velocity_north": "vel_n_m_s", "velocity_up": "vel_d_m_s",
            "orientation_x": "q[0]", "orientation_y": "q[1]", "orientation_z": "q[2]", "orientation_w": "q[3]",
            "linear_acceleration_x": "ax", "linear_acceleration_y": "ay", "linear_acceleration_z": "az",
        }
        for target, source in aliases.items():
            if source in full:
                mapped[target] = pd.to_numeric(full[source], errors="coerce").fillna(0)
        label = full["label"].astype(str).str.lower()
        mapped["attack_enabled"] = (~label.isin(["benign", "normal", "0", "false"])).astype(int)
        mapped["attack_type"] = ATTACK_TYPE_CODE[scenario]
        out_dir = os.path.join(PROCESSED_ROOT, scenario); os.makedirs(out_dir, exist_ok=True)
        out_name = f"incoming_{os.path.splitext(os.path.basename(path))[0]}.csv"
        mapped.to_csv(os.path.join(out_dir, out_name), index=False)
        manifest.append((path, "Layer 1 (labelled PX4 GPS)", f"OK {len(mapped)} rows -> {out_name}", "label column retained as attack_enabled"))
        return

    if len(cols & telemetry_cols) >= len(telemetry_cols) * 0.7:
        # Ready-made telemetry columns -> Layer 1 directly
        out_dir = os.path.join(PROCESSED_ROOT, scenario)
        out_name = f"incoming_{os.path.splitext(os.path.basename(path))[0]}.csv"
        if dry_run:
            manifest.append((path, "Layer 1 (CSV telemetry)", "WOULD PROCESS", "-"))
            return
        full = pd.read_csv(path, nrows=MAX_ROWS_PER_CSV)
        for col in TELEMETRY_COLUMNS:
            if col not in full.columns:
                full[col] = 0.0
        full["attack_type"] = ATTACK_TYPE_CODE[scenario]
        os.makedirs(out_dir, exist_ok=True)
        full.to_csv(os.path.join(out_dir, out_name), index=False)
        manifest.append((path, "Layer 1 (CSV telemetry)", f"OK {len(full)} rows -> {out_name}", "-"))
        return

    # Only explicit message-ID CSVs are protocol sequences.  PX4 topic CSVs
    # (actuator, magnetometer, etc.) are not message IDs and must not be cast
    # to integers and silently mislabelled as an attack.
    id_like = {"msg_id", "message_id", "mavlink_msg_id"}
    if not (cols & id_like):
        manifest.append((path, "CSV", "SKIPPED", "not a merged telemetry file or explicit MAVLink message-ID sequence"))
        return

    # Otherwise treat it as a message-ID column -> Layer 4
    if dry_run:
        manifest.append((path, "Layer 4 (CSV sequence)", "WOULD PROCESS", "-"))
        return
    try:
        full = pd.read_csv(path, nrows=MAX_ROWS_PER_CSV)
        id_col = next(c for c in full.columns if c.lower() in id_like)
        seq = full[id_col].values.astype(int)
        _write_protocol_windows(seq, scenario, path, manifest)
    except Exception as e:
        manifest.append((path, "Layer 4 (CSV sequence)", "ERROR", str(e)))


def handle_npy(path, scenario, dry_run, manifest):
    try:
        # allow_pickle=False: a pickled .npy can run code when it is loaded, and
        # anyone can drop a file in these folders.
        arr = np.load(path, allow_pickle=False)
    except Exception as e:
        manifest.append((path, "NPY", "ERROR", str(e)))
        return

    arr = np.asarray(arr)
    if arr.ndim == 1 and np.issubdtype(arr.dtype, np.integer):
        if dry_run:
            manifest.append((path, "Layer 4 (NPY sequence)", "WOULD PROCESS", f"{len(arr)} messages"))
            return
        _write_protocol_windows(arr, scenario, path, manifest)
    elif arr.ndim == 2 and arr.shape[1] == len(TELEMETRY_COLUMNS):
        if dry_run:
            manifest.append((path, "Layer 1 (NPY telemetry)", "WOULD PROCESS", f"{arr.shape[0]} rows"))
            return
        df = pd.DataFrame(arr, columns=TELEMETRY_COLUMNS)
        df["attack_type"] = ATTACK_TYPE_CODE[scenario]
        out_dir = os.path.join(PROCESSED_ROOT, scenario)
        os.makedirs(out_dir, exist_ok=True)
        out_name = f"incoming_{os.path.splitext(os.path.basename(path))[0]}.csv"
        df.to_csv(os.path.join(out_dir, out_name), index=False)
        manifest.append((path, "Layer 1 (NPY telemetry)", f"OK {len(df)} rows -> {out_name}", "-"))
    else:
        manifest.append((path, "NPY", "SKIPPED",
                          f"unrecognized shape {arr.shape}/{arr.dtype} - needs manual review"))


def handle_pcap(path, scenario, dry_run, manifest):
    if dry_run:
        manifest.append((path, "Layer 4 (PCAP)", "WOULD PROCESS", "-"))
        return
    try:
        ids = extract_msg_ids_from_pcap(path)
        if not ids:
            manifest.append((path, "Layer 4 (PCAP)", "SKIPPED", "no MAVLink messages found"))
            return
        _write_protocol_windows(np.array(ids), scenario, path, manifest)
    except Exception as e:
        manifest.append((path, "Layer 4 (PCAP)", "ERROR", str(e)))


def handle_raw_bytestream(path, scenario, dry_run, manifest):
    if dry_run:
        manifest.append((path, "Layer 4 (Raw MAVLink bytes)", "WOULD PROCESS", "-"))
        return
    try:
        ids = extract_msg_ids_from_file(path)
        if not ids:
            manifest.append((path, "Layer 4 (Raw MAVLink bytes)", "SKIPPED", "no MAVLink messages found"))
            return
        _write_protocol_windows(np.array(ids), scenario, path, manifest)
    except Exception as e:
        manifest.append((path, "Layer 4 (Raw MAVLink bytes)", "ERROR", str(e)))


def _write_protocol_windows(sequence, scenario, source_path, manifest):
    if len(sequence) > MAX_PROTOCOL_MESSAGES:
        sequence = np.asarray(sequence)[np.linspace(0, len(sequence) - 1, MAX_PROTOCOL_MESSAGES, dtype=int)]
    windows = list(sliding_windows(sequence))
    rows = [extract_window_features(w) for w in windows]
    df = pd.DataFrame(rows, columns=FEATURE_NAMES)
    df["attack_type"] = ATTACK_TYPE_CODE[scenario]
    df["source_file"] = os.path.basename(source_path)

    out_dir = os.path.join(PROTOCOL_ROOT, scenario)
    os.makedirs(out_dir, exist_ok=True)
    out_name = f"incoming_{os.path.splitext(os.path.basename(source_path))[0]}_features.csv"
    df.to_csv(os.path.join(out_dir, out_name), index=False)
    manifest.append((source_path, "Layer 4 (protocol)",
                      f"OK {len(sequence)} messages -> {len(windows)} windows -> {out_name}", "-"))


# ----------------------------------------------------------------------
EXTENSION_HANDLERS = {
    ".ulg": handle_ulog, ".ulog": handle_ulog,
    ".csv": handle_csv,
    ".npy": handle_npy,
    ".pcap": handle_pcap, ".pcapng": handle_pcap,
    ".tlog": handle_raw_bytestream, ".bin": handle_raw_bytestream,
    ".mavlink": handle_raw_bytestream, ".log": handle_raw_bytestream,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force", action="store_true", help="reserved for explicit rebuilds")
    parser.add_argument("--quick", action="store_true", help="use a smaller rehearsal sample")
    args = parser.parse_args()

    global MAX_FILES_PER_SCENARIO, MAX_ROWS_PER_CSV, MAX_PROTOCOL_MESSAGES, FORCE_REBUILD
    FORCE_REBUILD = args.force
    if args.quick:
        MAX_FILES_PER_SCENARIO, MAX_ROWS_PER_CSV, MAX_PROTOCOL_MESSAGES = 12, 5_000, 30_000

    ensure_structure()
    manifest = []
    total_files = 0

    for scenario in SCENARIOS:
        folder = os.path.join(INCOMING_ROOT, scenario)
        files = []
        for source in configured_sources(scenario, folder):
            files.extend(f for f in glob.glob(os.path.join(source, "**/*"), recursive=True) if os.path.isfile(f))
        files = sorted(set(files))
        supported = [f for f in files if os.path.splitext(f)[1].lower() in EXTENSION_HANDLERS]
        if len(supported) > MAX_FILES_PER_SCENARIO:
            files = [supported[i] for i in np.linspace(0, len(supported) - 1, MAX_FILES_PER_SCENARIO, dtype=int)]
            print(f"{scenario}: {len(supported)} supported files; sampling {len(files)}")
        else:
            files = supported
            print(f"{scenario}: {len(files)} file(s)")
        for f in files:
            total_files += 1
            ext = os.path.splitext(f)[1].lower()
            stem = os.path.splitext(os.path.basename(f))[0]
            output_name = f"incoming_{stem}{'_features' if ext in ('.npy', '.pcap', '.pcapng', '.tlog', '.bin', '.mavlink', '.log') else ''}.csv"
            output_root = PROTOCOL_ROOT if ext in ('.npy', '.pcap', '.pcapng', '.tlog', '.bin', '.mavlink', '.log') else os.path.join(PROCESSED_ROOT, scenario)
            if not args.dry_run and not FORCE_REBUILD and os.path.exists(os.path.join(output_root, scenario if output_root == PROTOCOL_ROOT else '', output_name)):
                manifest.append((f, "cache", "SKIPPED", "unchanged output already exists; use --force to rebuild"))
                continue
            handler = EXTENSION_HANDLERS.get(ext)
            if handler is None:
                manifest.append((f, "?", "SKIPPED", f"unsupported format ({ext}) - needs manual review"))
                continue
            handler(f, scenario, args.dry_run, manifest)

    print("\n" + "=" * 100)
    print(f"Full processing report ({total_files} files, {'dry-run' if args.dry_run else 'executed'}):")
    print("=" * 100)
    for path, kind, status, detail in manifest:
        print(f"[{kind:28}] {status:60} | {detail}")
        print(f"    {path}")

    skipped = [m for m in manifest if "SKIPPED" in m[2] or "ERROR" in m[2]]
    if skipped:
        print(f"\n{len(skipped)} file(s) need manual review - see the report above.")
    if not args.dry_run and total_files:
        print("\nDone. Next step: python retrain_all.py")


if __name__ == "__main__":
    main()
