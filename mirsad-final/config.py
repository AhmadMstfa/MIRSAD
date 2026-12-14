"""Central configuration.

Everything that depends on the machine, the network or the operator's taste
lives here, so no other module has to hardcode a host, a port or a threshold.
"""

import os

# ---------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------
# Telemetry read connection (dashboard, AI layers, radar).
TELEMETRY_CONNECTION = 'tcp:127.0.0.1:5762'

# Attack injection uses its own connection so demo traffic never mixes with
# the telemetry stream. Needs this line in MAVProxy:
#     output add 127.0.0.1:14551
ATTACK_CONNECTION = 'udpin:127.0.0.1:14551'

# ---------------------------------------------------------------------
# Flask server
# ---------------------------------------------------------------------
# Local only by default: the attack endpoints inject real MAVLink commands and
# have no authentication. Set this to '0.0.0.0' only on a network you trust.
FLASK_HOST = '127.0.0.1'
FLASK_PORT = int(os.environ.get('MIRSAD_PORT', '5000'))
FLASK_DEBUG = False

AI_MODEL_PATH = "mirsad_ai_brain_full.pkl"

# ---------------------------------------------------------------------
# Data folders
# ---------------------------------------------------------------------
DATA_ROOT = "Mirsad_Data"

# Input: raw datasets, one folder per scenario.
INCOMING_ROOT = "Mirsad_Data/incoming_datasets"

# Output: written by ingest_all.py / retrain_all.py, overwritten on each run.
PROCESSED_ROOT = "Mirsad_Data/processed"

SSE_INTERVAL_SECONDS = float(os.environ.get('MIRSAD_SSE_INTERVAL', '0.5'))

# Delay before retrying a dropped SITL connection instead of giving up.
MAVLINK_RECONNECT_DELAY_SECONDS = 3

# ---------------------------------------------------------------------
# Decision engine (see countermeasures.py / app.py)
# ---------------------------------------------------------------------
# Seconds the operator has to pick a manual response before the default
# countermeasure fires on its own.
DECISION_TIMEOUT_SECONDS = float(os.environ.get('MIRSAD_DECISION_TIMEOUT', '15'))

# After a decision is resolved for one attack type, don't open another window
# for the same type until this many seconds pass, so a sustained attack does
# not spam the operator.
DECISION_COOLDOWN_SECONDS = float(os.environ.get('MIRSAD_DECISION_COOLDOWN', '20'))

# ---------------------------------------------------------------------
# Rule engine thresholds (rule_engine.py): direct checks on raw fields that
# are not part of the ML feature set.
# ---------------------------------------------------------------------
RULE_JAMMING_RSSI_THRESHOLD = 40          # below this = weak signal
RULE_JAMMING_NOISE_THRESHOLD = 120        # above this = high noise floor
RULE_JAMMING_CONSECUTIVE_HITS = 3         # required streak before alerting

RULE_PARAM_WPNAV_SPEED_MAX = 1000.0       # normal cruise is typically 250-500
RULE_PARAM_FENCE_ENABLE_SAFE = 1.0
RULE_PARAM_FS_THR_ENABLE_SAFE = 1.0

# Flight modes considered normal in flight. A sudden switch to LAND/RTL from
# one of these while airborne is a strong sign of an unauthorised command.
RULE_CMD_INJECTION_SAFE_MODES = ('GUIDED', 'AUTO', 'LOITER', 'STABILIZE', 'ALT_HOLD', 'POSHOLD')
RULE_CMD_INJECTION_MIN_ALT = 3.0          # metres of relative altitude; must be airborne
TRUSTED_GCS_SYSIDS = (255,)               # GCS system IDs allowed to command RTL/LAND
RULE_CMD_OPERATOR_WINDOW_SECONDS = 10.0   # window after an operator/MIRSAD RTL/LAND command
RULE_CMD_FAILSAFE_WINDOW_SECONDS = 10.0   # window after an autopilot failsafe event
RULE_FAILSAFE_BATTERY_PCT = 15.0          # low-battery threshold treated as valid failsafe

# GNSS consistency (GPS spoofing without the ML model). A position fix that
# moves further than the vehicle could have flown, or an EKF that stops
# trusting its position, is location-independent evidence of spoofing.
RULE_GPS_MAX_JUMP_SPEED = 60.0            # m/s implied by two fixes; ~3x a fast multirotor
RULE_GPS_MIN_JUMP_METRES = 30.0           # ignore GNSS noise below this
RULE_GPS_SPEED_MARGIN = 15.0              # implied speed must exceed groundspeed by this much too
RULE_GPS_EKF_VARIANCE_THRESHOLD = 0.8     # ArduPilot's FS_EKF_THRESH default
RULE_GPS_EKF_CONSECUTIVE_HITS = 3

# ---------------------------------------------------------------------
# Protocol layer (Layer 4) gating
# ---------------------------------------------------------------------
# The shipped protocol model was trained on GUIDE/OCSLab captures, whose
# message mix differs from a live SITL stream. On unfamiliar traffic it
# labels normal telemetry as jamming with high confidence, so a prediction
# alone is not enough to raise an alarm. A window also has to look like a
# protocol-level flood: one message ID dominating, or entropy collapsing.
PROTOCOL_MIN_WINDOW_MESSAGES = 40
PROTOCOL_CONFIDENCE_THRESHOLD = 0.80
PROTOCOL_CONSECUTIVE_HITS = 3             # agreeing windows before alerting
PROTOCOL_MIN_TOP1_RATIO = 0.45            # single ID share of the window
PROTOCOL_MAX_ENTROPY = 2.0                # bits; normal traffic sits near 3.7
PROTOCOL_MAX_UNKNOWN_RATIO = 0.35         # share of IDs outside the training set
