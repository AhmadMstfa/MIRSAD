# MIRSAD (مِرصاد)

UAV cyber-defense shield for ArduPilot SITL. Detects GPS spoofing, signal
jamming, command injection, and parameter tampering against a simulated
vehicle, and gives an operator a bounded window to choose a response before
a default countermeasure fires automatically.

## Architecture

Detection runs through four independent layers rather than a single model,
so coverage doesn't collapse to zero for scenarios without a labeled dataset
yet:

| Layer | Component | Input | Notes |
|---|---|---|---|
| 1 | Random Forest classifier | IMU/GPS telemetry | Most accurate, but only for attack types with training data |
| 2 | IsolationForest | Same telemetry features | Trained only on normal flight; flags statistical outliers outside the known classes |
| 3 | Rule engine | Raw fields not in the model (RSSI, flight mode, sensitive parameters) | Signature/threshold checks; needs no training data |
| 4 | Protocol sequence model | MAVLink message-ID sequence | Catches attacks visible only at the protocol level (flooding, corrupted/suspended traffic) |

When more than one layer fires, a known ML classification takes priority
over the rule engine, which takes priority over an anomaly-only signal
(reported as "unclassified" rather than dropped). See `ai_engine.py` for the
exact precedence.

Current per-scenario coverage:

| Scenario | Layer 1 | Layer 3 | Layer 4 |
|---|---|---|---|
| GPS spoofing | yes | - | - |
| Signal jamming | yes | yes (RSSI/noise) | yes |
| Command injection | - | yes (mode transition) | yes |
| Parameter tampering | - | yes (parameter watch) | - |

Any scenario with at least one layer covered is detected during a demo;
Layer 1 becomes the leading signal automatically as soon as training data
exists for that scenario.

## Decision engine

Detection alone doesn't act on the vehicle. When any layer detects an
attack, the dashboard opens a decision window (`DECISION_TIMEOUT_SECONDS`
in `config.py`, default 15s) showing the attack type, the detecting layer,
a countdown, and 2-3 response options with one marked as default. If the
operator picks an option before the timer runs out, it's logged as manual;
otherwise the default fires automatically and is logged as such. A cooldown
period (`DECISION_COOLDOWN_SECONDS`, default 20s) then prevents the same
attack type from reopening a decision window immediately, so a sustained
attack doesn't spam the operator every cycle.

Response options are defined per attack type in `countermeasures.py` via
`get_options()` and can be added or changed without touching `app.py` or the
dashboard template.

## Setup

```bash
pip install -r requirements.txt
```

1. Start ArduPilot SITL as usual.
2. In MAVProxy, add a channel dedicated to attack injection (required - the
   attack console won't work without it):
   ```
   output add 127.0.0.1:14551
   ```
3. Run the server:
   ```bash
   python app.py
   ```
4. Open `http://127.0.0.1:5000` for the Blue Team dashboard and
   `http://127.0.0.1:5000/attack-console` for the Red Team console.

## Dataset pipeline

All real training data goes under one input directory, organized by
scenario:

```
Mirsad_Data/incoming_datasets/
    normal_baseline/
    gps_spoofing/
    signal_jamming/
    command_injection/
    parameter_tampering/
```

The folder a file is placed in is the ground truth label; the pipeline does
not guess scenarios from content. Its only job is detecting each file's
format and routing it to the right layer:

| Format | Example source | Routed to |
|---|---|---|
| `.ulg` / `.ulog` | PX4 ULog | Layer 1 (telemetry) |
| `.csv` (telemetry columns) | Any pre-built telemetry CSV | Layer 1 (telemetry) |
| `.npy` (integer sequence) | Message-ID sequence datasets | Layer 4 (protocol) |
| `.pcap` / `.pcapng` | MAVLink network capture | Layer 4 (protocol) |
| `.tlog` / `.bin` / `.mavlink` / `.log` | Mission Planner / QGroundControl / SITL recordings | Layer 4 (protocol) |

Mixed formats in the same folder are fine. `Mirsad_Data/processed/` holds
the generated output and is never edited by hand - it's overwritten on each
run.

```bash
python ingest_all.py --dry-run   # preview what each file will do, no writes
python retrain_all.py             # ingest + train Layer 1 + train Layer 4
```

`retrain_all.py` prints a per-scenario readiness report and warns explicitly
if any scenario still has no training data in a given layer.

For large corpora (the supplied GPS spoofing data alone runs into the
thousands of CSV files and multiple GB), `--quick` on `ingest_all.py` and
`retrain_all.py` samples a bounded spread of files and caps rows/windows per
class instead of loading everything into memory:

```bash
python ingest_all.py --dry-run --quick
python retrain_all.py --quick     # fast rehearsal
python retrain_all.py             # full bounded training run
```

`dataset_sources.json` points at external dataset folders outside the
project tree so the repository itself stays small; update the paths there
if the data moves to a different machine.

### Recording real data directly from SITL

For scenarios without an external dataset (currently command injection and
parameter tampering), record telemetry straight from your own SITL session:

```bash
# start the attack from /attack-console, then in another terminal:
python record_scenario.py --attack-type command_injection --minutes 5
python record_scenario.py --attack-type parameter_tampering --minutes 5

python train_mirsad_ai.py
```

`record_baseline.py` records normal (non-attack) flight the same way, which
helps the model learn the actual baseline for your environment rather than
relying solely on an external dataset recorded under different conditions.

Parameter tampering in particular only has a visible effect on telemetry
while the vehicle is actively moving (`mode AUTO` with a loaded mission, or
`GUIDED` with a continuous motion command) - a stationary hover won't show a
measurable change from a `WPNAV_SPEED` edit.

### Scenario 4 (MAVLink flooding)

Parameter tampering has no public dataset suitable for the protocol layer,
so Layer 4's fourth class is a clearly labeled synthetic flooding sequence
instead, generated with:

```bash
python generate_demo_flooding_data.py
```

This is appropriate for a controlled demo only, not a claim of real-world
training data; the console marks it as demo data and the button that would
launch it live is disabled.

## Project layout

```
mirsad/
├── app.py                    Flask app, SSE streaming, decision engine
├── mavlink_reader.py         Unified live telemetry from SITL
├── ai_engine.py              Layers 1 + 2 + 4, and final result merging
├── rule_engine.py            Layer 3: signature/threshold checks
├── protocol_features.py      Shared feature extraction for Layer 4 (training + live)
├── mavlink_bytestream.py     Manual MAVLink framing for pcap/tlog/bin sources
├── attacks.py                The four demo attack scenarios
├── attack_manager.py         Active-attack state and lifecycle
├── countermeasures.py        Response options per attack type
├── config.py                 Connection strings, thresholds, timings
├── ingest_all.py             Dataset ingestion for all supported formats
├── retrain_all.py            Full pipeline: ingest + train Layer 1 + train Layer 4
├── train_mirsad_ai.py        Trains Layer 1 (RF) + Layer 2 (IsolationForest)
├── train_protocol_model.py   Trains Layer 4
├── ulog_to_training_csv.py   PX4 ULog -> training CSV converter
├── record_baseline.py        Records normal flight from SITL
├── record_scenario.py        Records an active attack scenario from SITL
├── generate_demo_flooding_data.py   Synthetic Layer 4 demo data for scenario 4
├── templates/
│   ├── dashboard.html        Blue Team detection dashboard
│   └── attack_console.html   Red Team attack console
└── Mirsad_Data/
    ├── incoming_datasets/    Input - place raw data here
    └── processed/            Output - generated by ingest_all.py, do not edit
```

`mirsad_ai_brain_full.pkl` and `mirsad_protocol_brain.pkl` are the trained
Layer 1/2 and Layer 4 models respectively, loaded automatically by
`ai_engine.py` on startup if present in the project root.

## Notes for a live SITL demo

- Load an actual mission (`wp load your_mission.txt`, `mode AUTO`) rather
  than leaving the vehicle hovering in place, so parameter tampering has a
  visible effect on telemetry.
- `module load map` in MAVProxy on a second screen gives a physical view of
  vehicle movement alongside the dashboard's radar.
- A battery fail-safe (`param set SIM_BATT_VOLTAGE <low value>`) makes a
  reasonable bonus scenario outside the four core attack types if time
  allows, showing the architecture isn't limited to cyber threats.
