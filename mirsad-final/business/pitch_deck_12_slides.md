# MIRSAD — 12-Slide Pitch Deck Script & Visual Guide

*(Matches `MIRSAD_Pitch_Deck_12_Slides.pptx` generated from verified metrics in `reports/model_evaluation.json`.)*

---

## Slide 1 — Title
- **Headline:** **MIRSAD** — Cyber-Defense & Resilience Shield for Autonomous UAVs
- **Subhead:** Software-only, multi-layer intrusion detection and operator-bounded mitigation for ArduPilot & PX4 fleets.
- **Speaker Notes:** MIRSAD protects friendly autonomous drones from GPS spoofing, RF jamming, command hijacking, parameter tampering, and MAVLink floods—without adding hardware weight or power.

## Slide 2 — The Problem & Why Now
- **CVE-2026-1579 (CISA ICSA-26-090-02, Mar 31, 2026):** **CVSS 9.8 Critical** authentication bypass in MAVLink (signing is **off by default**), exposing UAVs to remote command injection and shell takeover.
- **Regional GNSS Warfare:** **43,000+ GPS spoofing incidents** in the Middle East (Jan–Apr 2024), including **14,512 around Cairo** (Arabian Business / SkAI Data Services / ZHAW / OpenSky).
- **Why Signing Alone Fails:** Protocol signing cannot stop RF GPS spoofing, RF jamming, link flooding DoS, or a compromised ground-station parameter push.

## Slide 3 — Solution: 4-Layer Defense + Bounded Response
- **Architecture Flow:** MAVLink / Companion Telemetry → **L1 Telemetry RF** (location-free) + **L2 Anomaly IF** + **L3 Physics & Rules** + **L4 Protocol ML** → **15s Decision Window** → Safe Autopilot Mitigation.
- **Key Differentiator:** Software-only on GCS or companion computer; zero SWaP-C penalty; no autopilot firmware forks.

## Slide 4 — How MIRSAD Detects All 5 Threats
- **GPS Spoofing:** L3 GNSS Consistency (haversine jump speed > 60 m/s & > groundspeed + 15 m/s, plus 3-read EKF variance > 0.8) + L1 dynamics.
- **Signal Jamming:** L3 `RADIO_STATUS` RSSI/noise streak + L4 flood gate.
- **MAVLink Flooding:** L4 Random Forest over 50-msg ID windows (real GUIDE/HCRL HITL captures) + entropy/top1 flood gate.
- **Command Injection:** L3 airborne mode-transition rule with trusted `SYSID_GCS` & failsafe whitelisting.
- **Parameter Tampering:** L3 `PARAM_VALUE` watchdog (`WPNAV_SPEED`, `FENCE_ENABLE`, `FS_THR_ENABLE`).

## Slide 5 — Automated, Safe Mitigations (Human-on-the-Loop)
- **15-Second Decision Window + 20s Cooldown:** Prevents false-alarm loops; operator can click `Monitor only` or choose a specific action before conservative default fires.
- **Real Protocol Hardening:** Includes both `MAV_OPTIONS=1` (lock to `SYSID_GCS`) and real **MAVLink2 `SETUP_SIGNING`** (32-byte key provisioning + local packet signing).
- **Safe Fallbacks:** `GPS_TYPE=0` inertial dead-reckoning + RTL, safe parameter restoration, `LOITER` hold.

## Slide 6 — Honest Validation (Zero Data Leakage)
- **Embedded Chart:** `business/metrics_chart.png` (generated from `reports/model_evaluation.json`).
- **Proof of Rigor:** Caught and removed geographic shortcut (`latitude_deg > 40` alone scored 91.8% precision / 99.2% recall in legacy data).
- **Unseen Cross-Platform Results:**
  - **Layer 3 GNSS on 4 unseen PX4 `.ulg` flights (VTOL / Plane / Tail-Sitter):** **0.0% normal FAR**, **100% flight detection** (62.2%–62.8% spoofed rows caught).
  - **Layer 4 Gated Leave-One-File-Out (14 captures, 47,173 windows):** **0.0% normal FAR** (down from 32.6% raw), **100.0% precision**, **66.1% flooding recall**.

## Slide 7 — Live / Offline Replay Demo Architecture
- **Zero-SITL Replay Mode (`python app.py --replay`):** Replays real ACE flight logs and GUIDE/HCRL MAVLink captures at 5 Hz through the live Flask/SSE dashboard and simulated countermeasures.
- **Transparent Telemetry Engineering:** Live SITL console bridge clearly labelled `CONSOLE BRIDGE (DEMO)` (`N/A` confidence) whenever RF jamming cannot be seen on software SITL paths.

## Slide 8 — Market Size (Top-Down Backdrop & Bottom-Up Wedge)
- **Regional Backdrop:** Middle East UAV market growing from **USD 1.70B (2025)** to **USD 3.31B (2030)** at **14.2% CAGR** (MarketsandMarkets).
- **Bottom-Up Serviceable Wedge (MENA Defense & Licensed Industrial Fleets):**
  - Year 1–3 Target: **1,500** addressable ArduPilot/PX4 airframes × **\$1,200/yr** = **\$1.80M ARR** + **5 OEM integration deals** (~**\$250k** NRE) = **\$2.05M SAM**.
  - Regional Scale (10,000 airframes): **\$12.0M ARR**.

## Slide 9 — Egypt Regulatory Reality & Go-To-Market
- **Egypt Law 216/2017 & Decree 931/2018:** Ministry of Defense permits required for all UAV manufacture, import, and operation (1–7 year penalties).
- **Our GTM Turns Regulation Into a Moat:**
  1. Software development & simulation (`SITL` / Replay) requires zero restricted flight hardware.
  2. Partner directly with MoD-authorized integrators—**Arab Organization for Industrialization (AOI)** and domestic UAV OEMs at **EDEX Cairo** (biennial; Dec 2025 showcased local AOI UAV co-production).
  3. Land licensed energy, border, and agriculture inspection operators as pilot fleets.

## Slide 10 — Competitive Landscape
- **D-Fend Solutions (\$31M, Dec 2024):** Counter-UAS *takeover* of enemy drones (ground defense, not friendly fleet protection).
- **Darkhive (\$21M Series A, Sep 2024):** US DoD closed UAS software stack (not open to regional COTS fleets).
- **Cyviation:** Aircraft cybersecurity auditing (discovered CVE-2026-1579), not tactical UAV runtime shield.
- **infiniDome / Septentrio:** Anti-jam GNSS hardware (BOM cost & SWaP penalty; blind to protocol/command attacks).
- **Built-in MAVLink2 Signing:** Free, off by default, protocol-only.
- **MIRSAD:** Software-only + multi-layer (L1–L4) + ArduPilot/PX4 + MENA-ready.

## Slide 11 — Business Model & Roadmap
- **Revenue Model:** **\$1,200/drone/year** fleet subscription + **\$25k–\$75k** OEM/defense integration & custom calibration fee.
- **Roadmap:**
  - **Q1 2027:** Bench Hardware-in-the-Loop (Pixhawk + companion SBC) verification of `SETUP_SIGNING` & `GPS_TYPE=0`.
  - **Q2 2027:** 90-day permitted-range pilot with 1 Egyptian OEM / licensed operator.
  - **Q3–Q4 2027:** EDEX / GCC fleet expansion & Arabic-region RF/GNSS threat pack.

## Slide 12 — Team, Community Impact & The Ask (Damanhour Scientific Forum)
- **Team & Track Record:**
  - **Ahmed Moustafa** (Team Leader — AI Engineer & Cybersecurity Specialist)
  - **Mahmoud Hesham** (Software Engineer & ML Engineer)
  - **Ali Mohamed** (AI Engineer & Cybersecurity Specialist)
  - Finalists at **Damietta Hackathon** & **Kafr El-Sheikh Hackathon**.
- **Community-Service Impact (Damanhour Scientific Forum):**
  - Prevents hijacked or spoofed UAVs from crashing in populated areas.
  - Protects MoD-permitted precision-agriculture (Beheira / Nile Delta), water-canal, power-grid, and emergency-response drones from GPS spoofing and link takeover without added hardware cost.
- **The Ask:** **90-day bench HIL & permitted-range pilot partner** + **~EGP 150k (\$3k) bench HIL seed grant** (Pixhawk + companion SBC & licensed operator validation).
