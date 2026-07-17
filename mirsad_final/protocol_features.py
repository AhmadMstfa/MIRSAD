"""Feature extraction from a message-ID sequence (raw MAVLink protocol) -
Layer 4 of the Mirsad detection stack:

    Layer 1 - ML classifier (IMU/GPS)        : ai_engine.py
    Layer 2 - Anomaly model (IsolationForest): ai_engine.py
    Layer 3 - Rule engine (RSSI/mode/params) : rule_engine.py
    Layer 4 - Protocol sequence model (here) : works only from "which message
              arrived, in what order" - catches attacks at the protocol
              level itself (flooding, DoS, corrupted message injection)
              even when flight telemetry (IMU/GPS) still looks normal.

extract_window_features() is used in two places: during training
(ingest_all.py reads any format from Mirsad_Data/incoming_datasets/) and
during live inference (mavlink_reader.py forwards recent messages here).
Keeping this in one function guarantees the model sees identical features
in both cases; any drift between them would silently break accuracy.
"""

import numpy as np

# Message IDs observed in the real training data (GUIDE / OCSLab). Any other
# ID seen live (e.g. RC_CHANNELS from ArduPilot) falls into "other" so an
# untrained message type doesn't break feature extraction.
KNOWN_MSG_IDS = [0, 1, 2, 4, 22, 24, 26, 30, 31, 32, 33, 36, 42, 46, 74, 76,
                 77, 83, 87, 105, 111, 140, 141, 147, 230, 241, 242, 245, 253]

WINDOW_SIZE = 50    # messages per analysis window
WINDOW_STRIDE = 25  # offset between windows (50% overlap during training)

FEATURE_NAMES = (
    [f'msgfreq_{mid}' for mid in KNOWN_MSG_IDS] +
    ['msgfreq_other', 'entropy', 'top1_ratio', 'unique_id_count', 'avg_repeat_run']
)


def extract_window_features(window: np.ndarray) -> list:
    """window: array of message IDs (roughly WINDOW_SIZE long). Returns a
    list of numbers in the same order as FEATURE_NAMES."""
    window = np.asarray(window)
    n = len(window)
    if n == 0:
        return [0.0] * len(FEATURE_NAMES)

    # 1) Frequency of each known ID (fraction of the window)
    freqs = []
    other_count = 0
    for mid in KNOWN_MSG_IDS:
        c = int(np.sum(window == mid))
        freqs.append(c / n)
    other_count = n - sum(int(np.sum(window == mid)) for mid in KNOWN_MSG_IDS)
    freqs.append(other_count / n)

    # 2) Shannon entropy - normal traffic is diverse (high entropy),
    #    flooding concentrates on one or two IDs (very low entropy)
    vals, counts = np.unique(window, return_counts=True)
    probs = counts / n
    entropy = float(-np.sum(probs * np.log2(probs + 1e-12)))

    # 3) Ratio of the most frequent ID - catches flooding regardless of message type
    top1_ratio = float(np.max(counts) / n)

    # 4) Number of distinct message types in the window
    unique_id_count = float(len(vals))

    # 5) Average consecutive-repeat run length (same ID back to back) -
    #    a strong flooding/corruption signal (messages arriving in blocks
    #    rather than normal interleaving)
    run_lengths = []
    run = 1
    for i in range(1, n):
        if window[i] == window[i - 1]:
            run += 1
        else:
            run_lengths.append(run)
            run = 1
    run_lengths.append(run)
    avg_repeat_run = float(np.mean(run_lengths)) if run_lengths else 1.0

    return freqs + [entropy, top1_ratio, unique_id_count, avg_repeat_run]


def sliding_windows(sequence: np.ndarray, window_size=WINDOW_SIZE, stride=WINDOW_STRIDE):
    """Split a long sequence into overlapping windows to increase training row count."""
    sequence = np.asarray(sequence)
    for start in range(0, max(1, len(sequence) - window_size + 1), stride):
        yield sequence[start:start + window_size]
