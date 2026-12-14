# Video 3 — Full Team Tutorial & Judge-Defense Training Script

- **Target Runtime:** 12–15 minutes (segmented into 6 modular lessons + a live Q&A drill)
- **Target Viewer:** A new teammate or presenter who starts from zero knowledge of drones, MAVLink, or machine learning and needs to confidently run demos and defend MIRSAD in front of strict technical and business judges.

---

## Module 1 — Domain Background from Zero (`00:00–02:15`)

| Shot | Timecode | Visual / Diagram | Spoken Training Script |
|---|---|---|---|
| **1.1** | `00:00–00:45` | Simple diagram: Drone (`ArduPilot` / `PX4` flight controller) ↔ Radio Telemetry Link (`MAVLink`) ↔ Ground Control Station (`GCS` laptop running Mission Planner / QGroundControl / MIRSAD). | *"Welcome to the MIRSAD onboarding tutorial. Start with the basics: an autonomous drone has a flight controller—usually running open-source **ArduPilot** or **PX4**—that reads GPS and IMU sensors and controls the motors. To talk to the ground laptop—called the **Ground Control Station (GCS)**—it sends tiny packets over radio using a protocol called **MAVLink**."* |
| **1.2** | `00:45–01:35` | Animation showing an attacker laptop transmitting unsigned `COMMAND_LONG` and spoofed RF GPS waves. Callout: `CVE-2026-1579 (CVSS 9.8)`. | *"Here is the core vulnerability: by default, MAVLink has **no encryption and no authentication**. Any attacker within radio or IP range who guesses the system ID—usually 255—can inject fake commands like `LAND` or overwrite geofence parameters. In March 2026, CISA published **CVE-2026-1579** (CVSS 9.8) on this exact issue because MAVLink 2.0 message signing is off by default. On top of that, GPS signals are unencrypted radio broadcasts—between January and April 2024, over 43,000 GPS spoofing incidents hit the Middle East, including 14,512 around Cairo."* |
| **1.3** | `01:35–02:15` | Architecture overview box: `Standard MAVLink (TCP/UDP/Serial) → MIRSAD (GCS or Companion SBC) → Safe Mitigation`. | *"Notice what MIRSAD is **not**: we do not modify ArduPilot or PX4 firmware, and we do not add heavy hardware boxes to the drone. MIRSAD is pure software sitting on the Ground Control Station or onboard companion computer, watching every MAVLink packet and sensor reading in real time."* |

---

## Module 2 — File-by-File Component Walkthrough (`02:15–05:30`)

| Shot | Timecode | Screen / Files Highlighted | Spoken Training Script |
|---|---|---|---|
| **2.1** | `02:15–03:00` | Show `mirsad-final/` tree and highlight `app.py`, `config.py`, `mavlink_reader.py`, `replay_reader.py`. | *"Let's walk through the codebase so you know what every file does. `config.py` holds all ports, thresholds, the 15-second decision timeout, and the 20-second cooldown in one place. `mavlink_reader.py` connects to live ArduPilot SITL or a real Pixhawk over TCP, UDP, or serial, tracks the latest telemetry fields, and records operator RTL/LAND commands plus `STATUSTEXT` failsafes. `replay_reader.py` is our zero-SITL backup engine: when you run `python app.py --replay`, it streams real recorded ACE flight CSVs and GUIDE/HCRL `.npy` captures at 5 Hz so demos never fail even without a flight simulator."* |
| **2.2** | `03:00–04:15` | Open `ai_engine.py`, `derived_features.py`, `rule_engine.py`, `protocol_features.py`. Highlight `_combine()` lines 293–346. | *"Detection lives in four files. First, `derived_features.py` computes five location-free physical features—`velocity`, `horizontal_speed`, `velocity_up`, `linear_acceleration_norm`, and `angular_velocity_norm`—stripping out coordinates and magnetometer readings. `ai_engine.py` loads **Layer 1** (Random Forest on those 5 features) and **Layer 2** (IsolationForest trained only on normal flight for unknown anomalies). Next, `rule_engine.py` is **Layer 3**: deterministic physics and safety rules watching fields ML never sees—GPS haversine jumps, EKF variance, radio RSSI/noise, `WPNAV_SPEED`/`FENCE_ENABLE`/`FS_THR_ENABLE` tampering, and airborne mode changes from untrusted system IDs. Finally, `protocol_features.py` plus `_predict_protocol` in `ai_engine.py` form **Layer 4**: a Random Forest over 50-message MAVLink ID windows gated by `top1_ratio >= 0.45` or `entropy <= 2.0`. When multiple layers fire at once, `_combine()` merges them in strict priority: **Layer 1 ML → Layer 4 Protocol ML → Layer 3 Rules → Layer 2 Anomaly**."* |
| **2.3** | `04:15–05:30` | Open `countermeasures.py`, `attack_manager.py`, `templates/dashboard.html`, `templates/attack_console.html`. | *"When an attack is confirmed, `DecisionEngine` in `app.py` opens a 15-second window and pulls response options from `countermeasures.py`—including `GPS_TYPE=0` inertial dead-reckoning + RTL, `MAV_OPTIONS=1` GCS ID lock, real 32-byte `SETUP_SIGNING` MAVLink2 key provisioning, `LOITER` hold, parameter restoration, and `Monitor only`. Meanwhile, `attack_manager.py` and `attacks.py` power `/attack-console` on a completely separate UDP injection port (`14551`), while `templates/dashboard.html` streams everything live over Server-Sent Events (`/stream`)."* |

---

## Module 3 — Why Every Key Design Decision Was Made (`05:30–08:00`)

| Shot | Timecode | Visual / Code Reference | Spoken Training Script |
|---|---|---|---|
| **3.1** | `05:30–06:20` | Show `reports/model_evaluation.md` table (`Legacy 99.7%` vs `Lat > 40` vs `Location-free 94.9%`). | *"Why did we throw away a 99.7% accuracy score? Because during auditing, we noticed Zurich spoofing logs were recorded at latitude 47.4 while Japan normal logs were at 36.2—even `accel_z` signs differed. A single line `latitude_deg > 40` got 91.8% precision! Judges spot data leakage immediately. Stripping all 16 coordinate, orientation, and magnetometer columns dropped random-split illusion down to an honest 94.9% block cross-validation—and 20.2% on an unseen HackRF flight—which proved why we needed Layer 3's location-independent GNSS physics rule."* |
| **3.2** | `06:20–07:05` | Show `config.py` protocol gate thresholds (`PROTOCOL_MIN_TOP1_RATIO`, `PROTOCOL_MAX_ENTROPY`) and `ML_CONSECUTIVE_HITS = 3`. | *"Why do we require 3 consecutive hits and gate Layer 4? Because Layer 4 was trained on GUIDE/HCRL hardware-in-the-loop captures whose normal message mix differs from ArduPilot SITL. Without the flood gate, Layer 4 had a **32.6% false-alarm rate** on normal captures. Adding the entropy/top-1 flood gate plus a 3-window streak dropped false alarms to **0.0%** across all 11,717 normal windows while keeping **100.0% precision** on unseen floods."* |
| **3.3** | `07:05–08:00` | Show `countermeasures.py` (`cmd_enable_signing` vs `cmd_lock_to_gcs`) and `app.py` (`_apply_attack_console_signal`). | *"Two more deliberate engineering choices: First, an older label called `MAV_OPTIONS=1` 'enforce signing.' Per ArduPilot docs, `MAV_OPTIONS=1` only restricts commands to `SYSID_GCS`—an attacker spoofing ID 255 still gets through. We renamed that honestly and built real `SETUP_SIGNING` provisioning. Second, because `output add` in MAVProxy is one-way and software SITL cannot show RF jamming, `_apply_attack_console_signal` marks console-only triggers honestly as `CONSOLE BRIDGE (DEMO)` with `N/A` confidence—never faking an AI score."* |

---

## Module 4 — Honest Weaknesses & Limitations (`08:00–09:30`)

| Shot | Timecode | Visual / Checklist | Spoken Training Script |
|---|---|---|---|
| **4.1** | `08:00–09:30` | Bullet summary of the 4 honest limitations from `model_evaluation.md` and `README.md`. | *"Never bluff a judge. Know our four real limitations cold: **One**, smooth ramp GPS spoofing without EKF innovation/variance telemetry can evade Layer 3 if the fix drifts slower than 60 m/s—that's why our Q1 2027 Pixhawk HIL testbed captures raw `EKF_STATUS_REPORT` messages. **Two**, Layer 4's `command_injection` class only had two capture files (`corruption` and `suspension`), so it cannot generalize on message IDs alone; Layer 3's stateful mode/sysid rule owns command injection today. **Three**, Layer 1 telemetry ML has no training CSV for `parameter_tampering`, so Layer 3 `PARAM_VALUE` rules cover it with 100% deterministic clarity. **Four**, our automated countermeasures have been verified in replay, SITL, and unit tests—not yet on an outdoor Pixhawk airframe, which requires a Ministry of Defense permitted range in Egypt."* |

---

## Module 5 — Top Judge Questions & Strongest Honest Answers (`09:30–12:15`)

| Shot | Timecode | On-Screen Card | Spoken Training Script |
|---|---|---|---|
| **5.1** | `09:30–10:30` | **Q1:** Who pays in Egypt? **Q2:** Why not just enable MAVLink2 signing? | *"When a judge asks **'Who signs the cheque in Egypt given MoD drone laws?'**, answer directly: 'Under Law 216/2017 and Decree 931/2018, the Ministry of Defense licenses all drone operations—so we sell B2G/B2B2G through authorized integrators like AOI, EDEX OEMs, and MoD-permitted energy, border, or Nile Delta agriculture fleets.' When they ask **'Why not just enable MAVLink2 signing for free?'**, say: 'We actually provision `SETUP_SIGNING` inside MIRSAD—but signing is off by default (CVE-2026-1579), and signing cannot detect RF GPS spoofing, RF jamming, flood DoS, or a compromised GCS.'"* |
| **5.2** | `10:30–11:30` | **Q3:** Unseen flight numbers? **Q4:** False alarms in flight? | *"When asked for **unseen-flight numbers**, cite `evaluate_models.py`: 'We threw out our leaky 99.7% split. On four unseen PX4 VTOL, Plane, and Tail-Sitter flights, Layer 3 achieved **0.0% normal FAR** and **100% spoofed-flight detection**. On unseen protocol captures, gated Layer 4 hit **0.0% normal FAR** and **100.0% precision**.' When asked **'What if it triggers falsely in flight?'**, point to three layers of safety: 3-hit streaks plus operator-RTL and low-battery failsafe whitelisting, the 15-second manual `Monitor only` override, and conservative defaults—never cutting motors in mid-air."* |
| **5.3** | `11:30–12:15` | **Q5:** Competitors (`D-Fend`, `Darkhive`, `infiniDome`) & **Q6:** The Ask. | *"On competitors: 'D-Fend hijacks enemy drones; Darkhive is closed US DoD; infiniDome is expensive anti-jam GPS hardware. MIRSAD is the software-only shield for friendly open-autopilot fleets.' And close clearly on the Ask: 'A 90-day bench HIL & permitted-range pilot partner plus ~150,000 EGP ($3,000) for a Pixhawk and companion SBC testbed.'"* |

---

## Module 6 — Team Rehearsal Q&A Drill (`12:15–13:30`)

Run this 5-round lightning drill out loud as a team before stepping on stage (25 seconds max per answer):

1. **Moderator:** *"Your model scored 99.7% before—why does your slide say 62.5% and 94.9%?"*
   - **Trainee Target Answer:** State the Zurich vs. Japan latitude shortcut (`lat > 40` = 91.8% precision), how `derived_features.py` removed all 16 leaky columns, and cite **0.0% normal FAR** on 4 unseen PX4 `.ulg` flights + **0.0% normal FAR / 100% precision** on gated Layer 4 LOFO.
2. **Moderator:** *"If an operator hits RTL on the ground controller during flight, doesn't MIRSAD falsely flag Command Injection?"*
   - **Trainee Target Answer:** Cite `mavlink_reader.py` tracking `COMMAND_LONG`, `SET_MODE`, `STATUSTEXT` failsafes, `TRUSTED_GCS_SYSIDS=(255,)`, and the 10-second operator/failsafe suppression window in `rule_engine.py`.
3. **Moderator:** *"What happens if Layer 3 and Layer 4 both detect an attack during Signal Jamming?"*
   - **Trainee Target Answer:** Explain `ai_engine._combine()` priority (`L1 ML > L4 Protocol ML > L3 Rules > L2 Anomaly`)—Layer 4 (`MAVLINK FLOODING`) wins over Layer 3 (`SIGNAL JAMMING`), opening one 15-second decision window without duplicate popups.
4. **Moderator:** *"Have you flown MIRSAD outdoors in Egypt yet?"*
   - **Trainee Target Answer:** Say **no** clearly—under Egypt Law 216/2017, outdoor flight requires MoD permits. Validation uses real outdoor HackRF/ACE logs, 4 unseen PX4 SITL flights, GUIDE/HCRL HITL captures, and `--replay` mode, with Pixhawk bench HIL targeted for Q1 2027.
5. **Moderator:** *"How does MIRSAD help civilians in Beheira and the Nile Delta?"*
   - **Trainee Target Answer:** Connects MoD-licensed agricultural, canal, power-grid, and emergency drones to civilian safety—preventing GPS-spoofed or hijacked UAV crashes over populated communities with zero added hardware cost.
