# MIRSAD

UAV cyber-defense shield for ArduPilot SITL. It watches a simulated vehicle,
detects four kinds of attack, and gives the operator a bounded window to pick
a response before a default one fires.

## Detection layers

Four independent layers, so one weak spot doesn't blind the whole system:

| Layer | File | What it looks at |
|---|---|---|
| 1 | `ai_engine.py`, `derived_features.py` | Random Forest on 5 location-free features (`velocity`, `horizontal_speed`, `velocity_up`, `\|a\|`, `\|w\|`) |
| 2 | `ai_engine.py` | IsolationForest, trained on normal flight only |
| 3 | `rule_engine.py` | Raw fields the model never sees: GNSS consistency (position jump + EKF variance), RSSI/noise, operator/failsafe-aware flight mode, parameters |
| 4 | `ai_engine.py` | Random Forest on MAVLink message-ID sequences (real GUIDE/HCRL HITL flood captures) |

When more than one layer fires, a named telemetry classification wins over a
named protocol classification, which wins over a rule hit, which wins over an
anomaly. An anomaly with no name is still reported, as "unclassified".

### What the build actually detects

| Scenario | Detected | By |
|---|---|---|
| GPS spoofing | yes | Layer 3 GNSS consistency rule (jump speed + EKF variance streak) and Layer 1 |
| Signal jamming | yes | Layer 3 (RSSI/noise) and Layer 4 (flood signature when present) |
| MAVLink flooding | yes | Layer 4 (trained on real GUIDE/HCRL heartbeat, ping, and request floods) |
| Command injection | yes | Layer 3 (uncommanded/untrusted-sysid LAND/RTL while airborne; ignores operator RTL & failsafes) |
| Parameter tampering | yes | Layer 3 (WPNAV_SPEED, FENCE_ENABLE, FS_THR_ENABLE) |

Two things about Layer 4 worth knowing:

* Layer 4 now trains on real hardware-in-the-loop (GUIDE/HCRL) heartbeat, ping,
  and request flood captures under `Mirsad_Data/incoming_datasets/mavlink_flooding/`
  (class 4; legacy class 2 protocol predictions also map to `mavlink_flooding`).
  The synthetic flooding generator was moved to `Mirsad_Data/demo_only/`.
* Its command-injection class cannot be separated cleanly from normal traffic on
  message IDs alone when tested on unseen capture files, so Layer 3 handles
  command injection.

### Honest evaluation metrics (`python evaluate_models.py`)

Run `python evaluate_models.py` to reproduce `reports/model_evaluation.md` and
`reports/model_evaluation.json` from the CSVs without loading any shipped pickle:

| Evaluation | Metric | Result |
|---|---|---|
| Legacy Layer 1 (21 cols, random split) | Accuracy / Normal FAR | 99.7% / 0.0% (memorised Zurich lat 47.4 vs Japan lat 36.2) |
| Shortcut proof (`latitude_deg > 40` rule) | Spoof Precision / Recall | 91.8% / 99.2% |
| Fixed Layer 1 (5 location-free cols, 5-fold block CV) | Accuracy / Normal FAR | 94.9% / 14.7% |
| Fixed Layer 1 cross-dataset (unseen HackRF flight) | Spoof Recall / Normal FAR | 20.2% / 3.1% (why Layer 3 GNSS carries live spoofing) |
| Layer 3 GNSS rule (4 unseen PX4 `.ulg` flights) | Spoof Recall / Normal FAR | 62.2–62.8% (100% of flights) / 0.0% on normal flights |
| Layer 4 Raw Leave-One-File-Out | Accuracy / Normal FAR | 78.1% / 32.6% |
| Layer 4 Gated Leave-One-File-Out | Flood Precision / Recall / Normal FAR | 100.0% / 66.1% / 0.0% |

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
python retrain_all.py   # builds mirsad_ai_brain_full.pkl and mirsad_protocol_brain.pkl locally
```

The ~46 MB `.pkl` model binaries are excluded from git (`mirsad_ai_brain_full.pkl` and
`mirsad_protocol_brain.pkl` are in `.gitignore`); generate them locally with
`python retrain_all.py` (or fetch them from GitHub Releases if provided).

### Option A: Zero-SITL Replay Mode (recommended for reliable demos)

Stream real recorded flight telemetry and real GUIDE/HCRL MAVLink captures through
the full 4-layer stack without needing ArduPilot SITL or MAVProxy:

```bash
python app.py --replay
```

Optional flags: `--replay-speed 2.0`, `--replay-scenario gps_spoofing`,
`--replay-csv <path>`, `--replay-tlog <path>`. Switch scenarios directly from the
dashboard replay bar or `/attack-console`.

### Option B: Live ArduPilot SITL

1. Start ArduPilot SITL. If demonstrating `GPS_INPUT` spoofing injection, set
   `GPS1_TYPE=14` in SITL so the autopilot accepts MAVLink `GPS_INPUT` frames.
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
   - **Note on Console Bridge:** RF jamming is not visible on software SITL telemetry;
     if an attack runs on the injection channel without returning on telemetry, the
     dashboard marks it explicitly as `CONSOLE BRIDGE (DEMO)` (`BRIDGE ONLY`,
     confidence `N/A`) rather than faking a sensor detection.
   - **MAVLink2 Signing:** Command-injection countermeasures include both
     `Accept commands only from the GCS system ID` (`MAV_OPTIONS=1`) and
     `Enable MAVLink2 signing (SETUP_SIGNING)` (provisions a 32-byte key from
     `MIRSAD_SIGNING_KEY_HEX` or `secrets.token_bytes(32)` and enables local signing).

### Backup video checklist (demo day)
1. Start `python app.py --replay` and open `http://127.0.0.1:5000`.
2. Record 10s of `Normal` flight (`NOMINAL` state, live radar track).
3. Trigger `GPS Spoof` -> show `L3 RULES` detection (`GNSS inconsistent`) -> pick `Isolate GPS, dead reckoning, RTL`.
4. Trigger `Flooding` -> show `L4 PROTOCOL` `mavlink_flooding` detection -> pick `Hold in LOITER`.
5. Trigger `Cmd Inject` -> show `Enable MAVLink2 signing (SETUP_SIGNING)` in the response log.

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

Layer 4 now trains on real hardware-in-the-loop flood captures (`heartbeat`,
`ping`, and `request` floods from the public GUIDE/HCRL dataset) in
`Mirsad_Data/incoming_datasets/mavlink_flooding/`. The synthetic generator
(`python generate_demo_flooding_data.py`) writes to `Mirsad_Data/demo_only/`
so synthetic data never enters model training.

## Project layout

```
mirsad-final/
├── app.py                    Flask app, SSE, decision engine, --replay mode
├── mavlink_reader.py         Live telemetry, STATUSTEXT failsafes, GCS command tracking
├── replay_reader.py          Zero-SITL replay reader using recorded logs & captures
├── ai_engine.py              Layers 1, 2 and 4, and result merging
├── derived_features.py       Location-free Layer 1 feature builder
├── rule_engine.py            Layer 3 (GNSS consistency, RF jamming, params, cmd injection)
├── protocol_features.py      Feature extraction for Layer 4 (training and live)
├── mavlink_bytestream.py     Message IDs out of pcap/tlog/bin files
├── evaluate_models.py        Honest block-CV, cross-dataset, Layer 3 & gated LOFO metrics
├── attacks.py                The four demo attacks (CommandInjection uses sysid 99)
├── attack_manager.py         Which attack is running, and in what state
├── countermeasures.py        Response options incl. GCS lock & SETUP_SIGNING
├── config.py                 Connections, thresholds, trusted GCS sysids, timings
├── ingest_all.py             Dataset ingestion (allow_pickle=False on .npy)
├── retrain_all.py            Ingest, then train Layer 1 and Layer 4
├── train_mirsad_ai.py        Trains Layer 1 (location-free) and Layer 2
├── train_protocol_model.py   Trains Layer 4
├── ulog_to_training_csv.py   PX4 ULog converter (vehicle_imu & sensor_combined support)
├── business/                 One-pager, 12-slide pitch deck (.md & .pptx), 25s Q&A drill
├── reports/                  Generated model_evaluation.md and model_evaluation.json
├── tests/                    34 unit tests (no SITL needed)
├── templates/
│   ├── dashboard.html        Blue Team dashboard
│   └── attack_console.html   Red Team console
└── Mirsad_Data/
    ├── incoming_datasets/    Input
    ├── demo_only/            Synthetic demo-only sequence (excluded from training)
    └── processed/            Output, generated by ingest_all.py
```

`mirsad_ai_brain_full.pkl` (Layers 1 and 2) and `mirsad_protocol_brain.pkl`
(Layer 4) are loaded at startup if present locally (retrain with `python retrain_all.py`).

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
python -I -m unittest discover -s tests -v
```

34 unit tests covering `derived_features`, the GNSS consistency rule,
operator/failsafe-aware command injection, Layer 4 class mapping & gating,
countermeasures (`MAV_OPTIONS=1` & `SETUP_SIGNING`), `.npy` pickle security,
the decision state machine, and zero-SITL replay mode. Does not need SITL.
