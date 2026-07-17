"""Central configuration. Everything environment-specific lives here so
individual modules never hardcode hosts, ports, or thresholds."""

# Telemetry read connection (dashboard / radar)
TELEMETRY_CONNECTION = 'tcp:127.0.0.1:5762'

# Separate connection for injecting demo attacks, kept isolated from the
# telemetry channel above. Requires in MAVProxy: output add 127.0.0.1:14551
ATTACK_CONNECTION = 'udpin:127.0.0.1:14551'

# Flask server
FLASK_HOST = '0.0.0.0'
FLASK_PORT = 5000
FLASK_DEBUG = False

AI_MODEL_PATH = "mirsad_ai_brain_full.pkl"

DATA_ROOT = "Mirsad_Data"

# Input: raw datasets are dropped here, organized by scenario folder.
INCOMING_ROOT = "Mirsad_Data/incoming_datasets"

# Output: generated automatically by ingest_all.py / retrain_all.py. Do not
# edit these files by hand; they are overwritten on the next run.
PROCESSED_ROOT = "Mirsad_Data/processed"

SSE_INTERVAL_SECONDS = 0.5

# Delay before retrying a dropped SITL connection instead of giving up.
MAVLINK_RECONNECT_DELAY_SECONDS = 3

# ---------------------------------------------------------------------
# Decision Engine timings (see countermeasures.py / app.py)
# ---------------------------------------------------------------------
# Seconds the operator has to pick a manual response before the default
# countermeasure fires automatically.
DECISION_TIMEOUT_SECONDS = 15

# Once a decision is resolved (manual or automatic) for a given attack type,
# suppress new decision windows for that type until this cooldown elapses,
# so a sustained attack doesn't spam the operator every cycle.
DECISION_COOLDOWN_SECONDS = 20

# ---------------------------------------------------------------------
# Rule engine thresholds (rule_engine.py) - direct signature checks on raw
# telemetry fields that are not part of the ML model's feature set.
# ---------------------------------------------------------------------
RULE_JAMMING_RSSI_THRESHOLD = 40          # below this = weak signal
RULE_JAMMING_NOISE_THRESHOLD = 120        # above this = high noise floor
RULE_JAMMING_CONSECUTIVE_HITS = 3         # required streak before alerting

RULE_PARAM_WPNAV_SPEED_MAX = 1000.0       # normal cruise is typically 250-500
RULE_PARAM_FENCE_ENABLE_SAFE = 1.0
RULE_PARAM_FS_THR_ENABLE_SAFE = 1.0

# Flight modes considered active/safe. A sudden switch to LAND/RTL from one
# of these while airborne is a strong signal of an unauthorized command.
RULE_CMD_INJECTION_SAFE_MODES = ('GUIDED', 'AUTO', 'LOITER', 'STABILIZE', 'ALT_HOLD', 'POSHOLD')
RULE_CMD_INJECTION_MIN_ALT = 3.0          # meters; must actually be airborne
