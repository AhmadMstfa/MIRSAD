# MIRSAD

UAV cyber-defense shield for ArduPilot SITL. It watches a simulated vehicle,
detects four kinds of attack, and gives the operator a bounded window to pick
a response before a default one fires.

## Detection layers

Four independent layers, so one weak spot doesn't blind the whole system:

| Layer | File | What it looks at |
|---|---|---|
| 1 | `ai_engine.py` | Random Forest on IMU/GPS telemetry |
| 2 | `ai_engine.py` | IsolationForest, trained on normal flight only |
| 3 | `rule_engine.py` | Raw fields the model never sees: RSSI, flight mode, parameters |
| 4 | `ai_engine.py` | Random Forest on MAVLink message-ID sequences |

When more than one layer fires, a named telemetry classification wins over a
named protocol classification, which wins over a rule hit, which wins over an
anomaly. An anomaly with no name is still reported, as "unclassified".

### What the shipped build actually detects

| Scenario | Detected | By |
|---|---|---|
| GPS spoofing | yes | Layer 1 |
| Signal jamming | yes | Layer 1, Layer 3 (RSSI/noise), Layer 4 (flood signature) |
| Command injection | yes | Layer 3 (sudden LAND/RTL while airborne) |
| Parameter tampering | yes | Layer 3 (WPNAV_SPEED, FENCE_ENABLE, FS_THR_ENABLE) |
| MAVLink flooding | after a retrain | Layer 4, on the synthetic sequence in the repo |

Two things about Layer 4 worth knowing before a demo:

* The shipped `mirsad_protocol_brain.pkl` was trained on normal, jamming and
  command-injection windows. It has **no flooding class**: the synthetic
  flooding data ships in `Mirsad_Data/incoming_datasets/mavlink_flooding/` but
  was never folded into that pickle. `python retrain_all.py` adds it.
* Its command-injection class could not be separated from normal traffic in
  the training features (the two are statistically identical), so it is not
  trusted on its own. Command injection is caught by the rule engine.

### Why Layer 4 is gated

The protocol model was trained on GUIDE/OCSLab captures. A live SITL stream
carries a different mix of message IDs, and on that traffic the model labels
normal flight as jamming with 0.9+ confidence. Trusting it blindly meant the
dashboard showed an attack, and fired a countermeasure, when nothing was
happening.

So a Layer 4 prediction only counts when the window also looks like a
protocol-level flood (one ID taking over, or entropy collapsing) and when it
has said the same thing for three windows in a row. The thresholds live in
`config.py` under "Protocol layer gating". Retraining on captures from your own
SITL setup is the real fix; the gate is what keeps the demo honest until then.

## Decision engine

Detection alone doesn't act on the vehicle. When a layer detects an attack the
dashboard opens a decision window (`DECISION_TIMEOUT_SECONDS`, 15s by default)
showing the attack type, the layer that found it, a countdown, and two or three
responses with one marked as the default. If the operator picks one in time it
is logged as manual; otherwise the default fires and is logged as automatic. A
cooldown (`DECISION_COOLDOWN_SECONDS`, 20s) stops the same attack type from
reopening the window every cycle.

Response options live in `countermeasures.py` (`get_options()`), so adding or
changing one doesn't touch `app.py` or the templates.

## Interface

Two pages, both in English, both plain HTML/CSS/JS with no build step and no
webfonts, so they render the same offline:

* `/` is the Blue Team dashboard: telemetry, radar, threat assessment, the
  response decision window, layer health and the response log.
* `/attack-console` is the Red Team console: the four injectable scenarios plus
  the flooding dataset, each with its MAVLink vector, the layers that should
  catch it, and its live state (READY, CONNECTING, RUNNING, FAILED).

### The state strip

The header always shows one of five states, so the console can be read from
across a room:

| State | Means |
|---|---|
| NO LINK | no MAVLink connection to the vehicle |
| NOMINAL | link up, nothing detected |
| WATCH | something needs a look but no detection: stale telemetry, a running Red Team scenario, the protocol model still confirming, or no 3D GNSS fix |
| ALERT | a layer detected an attack |
| DECISION PENDING | a response window is open; the countdown is running |

### The radar

North-up, centred on the first position fix (marked HOME). Rings auto-scale to
the vehicle's distance and are labelled in metres, bearing ticks are every 30
degrees, and the blip sits at the real bearing and distance from home. The line
off the blip is the reported heading, and the fading trail is the recent track.
The row under the radar gives bearing, range, heading and relative altitude as
numbers, so the plot is not the only source.

Layout is three columns on a wide screen, two below 1180 px, and a single
scrolling column on a phone. Nothing depends on a fixed viewport width.

## Setup

```bash
pip install -r requirements.txt
```

1. Start ArduPilot SITL.
2. In MAVProxy, give the attack console its own output channel. Without this
   the Red Team console can't inject anything and will show FAILED:
   ```
   output add 127.0.0.1:14551
   ```
3. Run the server:
   ```bash
   python app.py
   ```
4. Open `http://127.0.0.1:5000` for the Blue Team dashboard and
   `http://127.0.0.1:5000/attack-console` for the Red Team console.

The server binds to `127.0.0.1` by default because the attack endpoints send
real MAVLink commands and have no authentication. To open the dashboard from
another machine on your own network, set `FLASK_HOST = '0.0.0.0'` in
`config.py`.

## Dataset pipeline

Training data goes under one input directory, one folder per scenario:

```
Mirsad_Data/incoming_datasets/
    normal_baseline/
    gps_spoofing/
    signal_jamming/
    command_injection/
    parameter_tampering/
    mavlink_flooding/
```

The folder is the label. The pipeline doesn't guess scenarios from content; it
detects each file's format and sends it to the layer that can use it:

| Format | Example source | Goes to |
|---|---|---|
| `.ulg` / `.ulog` | PX4 ULog | Layer 1 |
| `.csv` with telemetry columns | any prepared telemetry CSV | Layer 1 |
| `.csv` with a message-ID column | explicit ID sequences | Layer 4 |
| `.npy` integer sequence | message-ID datasets | Layer 4 |
| `.pcap` / `.pcapng` | MAVLink network capture | Layer 4 |
| `.tlog` / `.bin` / `.mavlink` / `.log` | Mission Planner, QGroundControl, SITL | Layer 4 |

Mixed formats in one folder are fine. `Mirsad_Data/processed/` is written by
the pipeline and overwritten on each run, so don't hand-edit it.

```bash
python ingest_all.py --dry-run   # show what each file would do, write nothing
python retrain_all.py            # ingest, train Layer 1, train Layer 4
python retrain_all.py --quick    # small sample, fast rehearsal
```

`retrain_all.py` prints a per-scenario readiness report and warns when a
scenario has no training data for a layer.

For big corpora, `--quick` samples a bounded spread of files and caps rows and
windows per class instead of loading everything into memory.

`dataset_sources.json` points at dataset folders outside the repo so the
repository stays small. Edit those paths when you move the project to another
machine; a missing path is reported, not fatal.

### Recording data from SITL

Two scenarios (command injection, parameter tampering) have no external
dataset. Record them from your own SITL session instead:

```bash
# start the attack from /attack-console, then in another terminal:
python record_scenario.py --attack-type parameter_tampering --minutes 5
python train_mirsad_ai.py
```

`record_baseline.py` records normal flight the same way, which teaches the
model the baseline of your environment instead of an external dataset recorded
somewhere else.

Parameter tampering only shows up in telemetry while the vehicle is moving
(`mode AUTO` with a mission loaded, or `GUIDED` with a continuous motion
command). A stationary hover won't show a measurable change from a
`WPNAV_SPEED` edit.

### The flooding sequence

There is no public MAVLink flooding capture, so Layer 4's fourth class uses a
synthetic sequence generated by:

```bash
python generate_demo_flooding_data.py
```

It is demo data and labelled as such in the console. Replace it with a real
capture when you have one.

## Project layout

```
mirsad/
├── app.py                    Flask app, SSE, decision engine
├── mavlink_reader.py         Live telemetry from SITL
├── ai_engine.py              Layers 1, 2 and 4, and result merging
├── rule_engine.py            Layer 3
├── protocol_features.py      Feature extraction for Layer 4 (training and live)
├── mavlink_bytestream.py     Message IDs out of pcap/tlog/bin files
├── attacks.py                The four demo attacks
├── attack_manager.py         Which attack is running, and in what state
├── countermeasures.py        Response options per attack type
├── config.py                 Connections, thresholds, timings
├── ingest_all.py             Dataset ingestion for every supported format
├── retrain_all.py            Ingest, then train Layer 1 and Layer 4
├── train_mirsad_ai.py        Trains Layer 1 and Layer 2
├── train_protocol_model.py   Trains Layer 4
├── ulog_to_training_csv.py   PX4 ULog to training CSV
├── record_baseline.py        Records normal flight from SITL
├── record_scenario.py        Records an active attack from SITL
├── generate_demo_flooding_data.py   Synthetic flooding data for the demo
├── tests/                    Unit tests for the rules and decision engine
├── templates/
│   ├── dashboard.html        Blue Team dashboard
│   └── attack_console.html   Red Team console
└── Mirsad_Data/
    ├── incoming_datasets/    Input
    └── processed/            Output, generated by ingest_all.py
```

`mirsad_ai_brain_full.pkl` (Layers 1 and 2) and `mirsad_protocol_brain.pkl`
(Layer 4) are loaded at startup if they are in the project root.

## Notes for a live demo

* Load a real mission (`wp load your_mission.txt`, `mode AUTO`) instead of
  hovering in place, otherwise parameter tampering has nothing to show.
* `module load map` in MAVProxy on a second screen gives a physical view of the
  vehicle next to the dashboard's radar.
* A battery fail-safe (`param set SIM_BATT_VOLTAGE <low value>`) makes a
  reasonable fifth scenario if you have time; the architecture isn't limited to
  the four.

## Troubleshooting

**The Red Team console says FAILED.** MAVProxy has no output channel on 14551,
so the attack never reached the vehicle. Run `output add 127.0.0.1:14551` in
MAVProxy and start the attack again.

**Layer 4 shows NOT LOADED.** `mirsad_protocol_brain.pkl` is missing from the
project root. Run `python retrain_all.py`, or copy the pickle in.

**A warning about scikit-learn versions when the models load.** The pickles were
built with a different scikit-learn version than the one you have. It usually
loads fine; if predictions look wrong, retrain with your installed version
(`python retrain_all.py`).

**`dataset_sources.json` prints "configured source not found".** Those are
absolute paths from the machine the data was collected on. Fix them or remove
the entry; the folder inside the repo still works.

## Tests

```bash
python -m unittest discover -s tests
```

Covers the rule engine, the decision state machine and the Layer 4 gate. It
does not need SITL.
