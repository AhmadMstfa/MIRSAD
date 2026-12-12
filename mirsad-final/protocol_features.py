"""Feature extraction for the protocol layer (Layer 4).

A window is a short run of MAVLink message IDs in arrival order. From it we
take how often each known ID shows up, how concentrated the traffic is
(entropy, share of the top ID), how many distinct types appear, and how long
the repeat runs are. Flooding and DoS traffic scores very differently from
normal flight: one ID takes over, entropy drops, repeat runs get long.

The same function is used by ingest_all.py (training) and mavlink_reader.py
(live), so a window is always described the same way in both places. If the
two ever drift apart, the model quietly stops working.
"""

import numpy as np

# Message IDs that appear in the datasets this layer was trained on. Anything
# else is counted as "other" so an unseen message type can't break extraction.
KNOWN_MSG_IDS = [0, 1, 2, 4, 22, 24, 26, 30, 31, 32, 33, 36, 42, 46, 74, 76,
                 77, 83, 87, 105, 111, 140, 141, 147, 230, 241, 242, 245, 253]

WINDOW_SIZE = 50    # messages per window
WINDOW_STRIDE = 25  # offset between windows (50% overlap when training)

FEATURE_NAMES = (
    [f'msgfreq_{mid}' for mid in KNOWN_MSG_IDS] +
    ['msgfreq_other', 'entropy', 'top1_ratio', 'unique_id_count', 'avg_repeat_run']
)


def extract_window_features(window: np.ndarray) -> list:
    """Turn a message-ID window into the feature vector (FEATURE_NAMES order)."""
    window = np.asarray(window)
    n = len(window)
    if n == 0:
        return [0.0] * len(FEATURE_NAMES)

    freqs = []
    for mid in KNOWN_MSG_IDS:
        freqs.append(int(np.sum(window == mid)) / n)
    known_total = sum(int(np.sum(window == mid)) for mid in KNOWN_MSG_IDS)
    freqs.append((n - known_total) / n)

    vals, counts = np.unique(window, return_counts=True)
    probs = counts / n
    entropy = float(-np.sum(probs * np.log2(probs + 1e-12)))
    top1_ratio = float(np.max(counts) / n)
    unique_id_count = float(len(vals))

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


def unknown_id_ratio(window) -> float:
    """Share of messages whose ID never appeared in the training data.

    A high value means the live stream carries message types the model has
    never seen, so its opinion is not worth much.
    """
    window = list(window)
    if not window:
        return 0.0
    known = set(KNOWN_MSG_IDS)
    return sum(1 for mid in window if mid not in known) / len(window)


def sliding_windows(sequence: np.ndarray, window_size=WINDOW_SIZE, stride=WINDOW_STRIDE):
    """Split a long sequence into overlapping windows to get more training rows."""
    sequence = np.asarray(sequence)
    for start in range(0, max(1, len(sequence) - window_size + 1), stride):
        yield sequence[start:start + window_size]
