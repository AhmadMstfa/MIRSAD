# MIRSAD — Judge Q&A Drill (25-Second Spoken Answers)

Every answer below is tuned to **~55–65 words** (~25 seconds spoken at a calm pace), grounded in verified citations and measured repository metrics.

---

## Part A: Business, Regulatory & Operations Questions

### 1. Who signs the cheque in Egypt, given Ministry of Defense control?
**25-Second Answer:**
> "Under Egypt's Law 216 of 2017 and Decree 931 of 2018, the Ministry of Defense licenses all drone activity. So we don't sell directly to hobbyists—we sell B2G and B2B2G through licensed domestic integrators like the Arab Organization for Industrialization and MoD-permitted energy or agriculture operators. Our software runs on their existing Ground Control Stations, turning compliance into an immediate fleet-resilience upgrade."

- **Proof / Citation:** Law 216/2017, Prime Minister's Decree 931/2018 (up to 7-year penalties for unlicensed drones); EDEX Dec 2025 local UAV localization deals with AOI.
- **Trap to avoid:** Never claim MIRSAD is a consumer drone app in Egypt.

### 2. Why not just enable MAVLink2 signing for free?
**25-Second Answer:**
> "We actually help operators turn MAVLink2 signing on—our countermeasure pushes `SETUP_SIGNING` with a 32-byte key. But signing only authenticates protocol packets; it's still off by default, as CISA's March 2026 CVE-2026-1579 advisory highlighted, and it cannot detect RF GPS spoofing, RF jamming, link-flooding DoS, or a compromised GCS changing safety parameters. MIRSAD defends all four layers."

- **Proof / Citation:** CISA Advisory ICSA-26-090-02 / CVE-2026-1579 (CVSS 9.8, Mar 31 2026); `countermeasures.py` `cmd_enable_signing`.
- **Trap to avoid:** Don't dismiss MAVLink2 signing—embrace it as one tool inside MIRSAD's broader shield.

### 3. Does it run on real hardware or only SITL?
**25-Second Answer:**
> "Today MIRSAD is validated on ArduPilot/PX4 MAVLink streams, real outdoor hardware-in-the-loop and HackRF logs from ACE/UAVAttackData, and an offline recorded-flight replay mode. Because MIRSAD only consumes standard MAVLink telemetry over serial, UDP, or TCP—no autopilot firmware forks—moving from SITL to a Pixhawk companion computer or GCS laptop is a connection-string change, ready for our hardware-in-the-loop pilot."

- **Proof / Citation:** `mavlink_reader.py` (`tcp:`/`udp:`/`serial`), `replay_reader.py`, unseen PX4 `.ulg` + GUIDE/HCRL HITL evaluations in `reports/model_evaluation.md`.
- **Trap to avoid:** Never claim you flew an unauthorized outdoor drone in Egypt.

### 4. Show detection and false-alarm rates on a flight you never trained on.
**25-Second Answer:**
> "We threw out our original 99.7% random-split score because it memorized Zurich vs Japan coordinates. On four completely unseen PX4 VTOL, Plane, and Tail-Sitter flights, our Layer 3 GNSS rule achieved **0.0% false alarms** on normal flights and caught **100% of spoofed flights** (62–63% of spoofed rows). On unseen protocol captures, our gated Layer 4 hits **0.0% false alarms** and **100% precision**."

- **Proof / Citation:** `reports/model_evaluation.md` & `.json` (ACE HackRF cross-dataset: 20.2% ML-only -> Layer 3 GNSS takes over; OTU unseen `.ulg`: 0.0% normal FAR, 62.2–62.8% spoof detection; Layer 4 gated LOFO: 0.0% normal FAR, 66.1% recall, 100.0% precision).
- **Trap to avoid:** Never quote 99.7% without immediately calling it out as the *leaky* baseline you caught and fixed!

### 5. How is this different from D-Fend (or Darkhive / infiniDome)?
**25-Second Answer:**
> "D-Fend is *counter-UAS*—ground hardware that hijacks hostile rogue drones. MIRSAD is *friendly-fleet cyber defense*—software protecting your own drones from spoofing, jamming, and takeover. Unlike Darkhive, which is locked to US DoD stacks, or infiniDome's hardware-only GNSS boxes, MIRSAD is software-only, costs zero weight or power, and covers sensor, RF, and protocol layers on open ArduPilot and PX4 fleets."

- **Proof / Citation:** D-Fend (\$31M Dec 2024), Darkhive (\$21M Series A Sep 2024), infiniDome/Septentrio hardware, MarketsandMarkets ME UAV (\$1.70B→\$3.31B).

### 6. What happens when it's wrong in flight (auto-countermeasure after 15 seconds)?
**25-Second Answer:**
> "Three safeguards prevent a false alarm from hurting the mission. First, every detector requires multi-frame confirmation—3 consecutive hits for Layer 1, Layer 4, RF jamming, and EKF variance—plus operator-command and failsafe whitelisting so normal RTLs don't trigger. Second, the operator gets a 15-second override window with `Monitor only`. Third, auto-defaults are conservative—`LOITER` hold or parameter restore, never mid-air motor cut."

- **Proof / Citation:** `config.py` (`DECISION_TIMEOUT_SECONDS=15`, `CONSECUTIVE_HITS=3`), `rule_engine.py` operator/failsafe checks, `countermeasures.py`.

### 7. Who on the team has drone or defense experience?
**25-Second Answer:**
> "We're a three-engineer independent team combining AI, software engineering, and cybersecurity: Ahmed Moustafa leads AI and cybersecurity, Ali Mohamed drives AI and cybersecurity defense, and Mahmoud Hesham leads ML and software architecture. We reached the finals in both the Damietta and Kafr El-Sheikh Hackathons, and stress-tested MIRSAD against real outdoor HackRF spoofing flights, HITL MAVLink captures, and 4 unseen PX4 flights."

### 8. What's the ask?
**25-Second Answer:**
> "We're looking for two things: a **90-day bench and permitted-range pilot** with one Egyptian UAV integrator—such as an AOI partner or MoD-licensed agricultural or inspection fleet—and a **~150,000 EGP ($3,000) hardware testbed grant** to acquire a Pixhawk and companion computer for live hardware-in-the-loop validation of `SETUP_SIGNING` and inertial failover before field deployment."

### 9. Damanhour Scientific Forum Core Question: How does MIRSAD serve the community?
**25-Second Answer (English):**
> "Drones increasingly support agriculture, canal and power-grid inspection, and emergency response across Beheira and the Nile Delta—yet Cairo alone saw 14,512 GPS spoofing incidents and MAVLink has a 9.8-CVSS hijack flaw. A spoofed or hijacked drone is a physical hazard over populated areas. MIRSAD protects civilian safety, food and infrastructure operations, and licensed Egyptian fleets through software alone."

**إجابة 25 ثانية (بالعربي — للملتقى العلمي بدمنهور):**
> «النهاردة الدرونز المرخصة بتدخل في الزراعة الذكية، مراقبة الترع والشبكات الكهربائية، والاستجابة للطوارئ في البحيرة والدلتا—لكن القاهرة وحدها سجلت 14,512 حادثة تزييف GPS، وبروتوكول MAVLink فيه ثغرة خطيرة (CVSS 9.8). لو درون اتخطف أو اتزيف موقعه فوق منطقة سكنية بيتحول لخطر مباشر على حياة الناس. مرصاد بيحمي أرواح المدنيين ومشاريع البنية التحتية والزراعة ببرمجيات مصرية بدون أي تكلفة هاردوير إضافية.»

---

## Part B: Sharp Technical-Judge Follow-Ups

### T1. How did you prove Layer 1 was cheating on location, and how did you fix it?
**25-Second Answer:**
> "In our audit, `latitude_deg > 40` alone achieved **91.8% precision and 99.2% recall** because Zurich spoofing logs sat at 47.4° while Japan normal logs sat at 36.2°, with flipped vertical accelerometer signs. We built `derived_features.py` to strip all 16 coordinate, heading, magnetometer, and signed-axis columns, retraining Layer 1 purely on 5 location-free speed and vector-norm features."

### T2. Why did you relabel Layer 4's "signal jamming" class to `mavlink_flooding`?
**25-Second Answer:**
> "Inspecting the raw GUIDE/HCRL captures showed those 9 files were heartbeat, ping, and request floods—not RF jamming, which isn't even visible in message-ID sequences. We moved them into `mavlink_flooding/`, mapped protocol class 2 to `mavlink_flooding`, moved the synthetic file to `demo_only/`, and added dedicated Loiter/RTL flood countermeasures."

### T3. Doesn't `MAV_OPTIONS=1` enforce MAVLink signing?
**25-Second Answer:**
> "No—per ArduPilot docs, `MAV_OPTIONS` bit 0 only restricts a channel to `SYSID_GCS` (default 255), which an attacker can trivially spoof. We renamed that option honestly to *Accept commands only from the GCS system ID*, and implemented a working `SETUP_SIGNING` countermeasure (`cmd_enable_signing`) that provisions a 32-byte key and enables local MAVLink2 packet signing."

### T4. How do you stop Command Injection from firing when the pilot hits RTL or battery failsafe triggers?
**25-Second Answer:**
> "`mavlink_reader.py` now parses `COMMAND_LONG`, `SET_MODE`, and `STATUSTEXT` failsafe messages, plus `POST /api/operator/mode-intent` and MIRSAD's own countermeasure callbacks. If an airborne `RTL` or `LAND` matches a recent trusted GCS command or an active failsafe/low battery, it's suppressed; if it comes from an untrusted system ID like 99, it fires immediately."
