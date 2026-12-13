# MIRSAD — Executive One-Pager

**Multi-Layer Intrusion & Resilience Shield for Autonomous Drones**  
*Software-only cyber-defense and operator-bounded response for ArduPilot and PX4 fleets.*

---

## 1. The Urgent Problem & Why Now

Open-source and commercial-off-the-shelf (COTS) autopilots (ArduPilot, PX4) dominate regional tactical, inspection, and industrial UAVs—yet their default telemetry protocol (**MAVLink**) ships **unauthenticated**.

- **Critical Protocol Vulnerability (March 31, 2026):** **CVE-2026-1579** (CISA Advisory **ICSA-26-090-02**, CVSS **9.8 Critical**, discovered by Cyviation) exposes unauthenticated MAVLink links to remote command injection and shell/flight takeover. The vendor mitigation—MAVLink 2.0 message signing—is **off by default**.
- **Active Regional GNSS Warfare:** Between January and April 2024, **43,000+ GPS spoofing incidents** hit Middle East airspace, including **14,512 around Cairo** (Arabian Business, citing SkAI Data Services / ZHAW / OpenSky).
- **The Gap:** Enabling MAVLink signing stops unauthenticated commands, *not* RF GPS spoofing, RF jamming, compromised ground-station parameters, or link-flooding DoS. Hardware anti-jam units add weight, power, and \$2k–\$10k+ per airframe.

## 2. The MIRSAD Solution

MIRSAD runs on the **Ground Control Station (GCS)** or an **onboard companion computer** with zero airframe hardware changes, fusing **four independent detection layers** with a **15-second operator-in-the-loop response engine**:

| Layer | Mechanism | Threats Covered |
|---|---|---|
| **L1 — Telemetry ML** | Location-free Random Forest (`velocity`, `horizontal_speed`, `velocity_up`, `|a|`, `|w|`) | Telemetry anomalies & jamming dynamics (no geographic leakage) |
| **L2 — Anomaly ML** | IsolationForest trained on normal baseline flight | Novel / zero-day flight-envelope deviations |
| **L3 — Physics & Rules** | GNSS jump/EKF variance consistency, RF RSSI/noise, safety param watch (`WPNAV_SPEED`, `FENCE_ENABLE`, `FS_THR_ENABLE`), untrusted/uncommanded mode changes | GPS spoofing, RF jamming, parameter tampering, command injection |
| **L4 — Protocol ML** | Random Forest over 50-message MAVLink ID windows + flood/unknown-ID gate | MAVLink heartbeat/ping/request flooding DoS |

When any layer triggers, MIRSAD opens a **15-second decision window** proposing ranked mitigations (e.g., `GPS_TYPE=0` inertial fallback + RTL, safe parameter restoration, `LOITER` hold, `MAV_OPTIONS=1` GCS lock, or real **MAVLink2 `SETUP_SIGNING`** provisioning), firing the safe default automatically if the operator does not intervene.

## 3. Honest, Judge-Verified Benchmark Numbers

All metrics below come from `python evaluate_models.py` (no random-split leakage, no geographic shortcuts):

- **Catching & Fixing Data Leakage (Layer 1):** The legacy 21-feature model achieved 99.7% on a random split solely by memorizing flight coordinates (`latitude_deg > 40` alone scored 91.8% precision / 99.2% recall because Zurich spoofing logs sat at lat 47.4 vs Japan normal logs at lat 36.2). Removing all location/orientation/mag shortcuts yields **94.9%** 5-fold block-CV accuracy (20.2% row recall on the unseen live HackRF flight, motivating Layer 3 GNSS rules).
- **Unseen Cross-Platform Flight Validation (Layer 3 GNSS Rule):** Across 4 held-out **PX4 VTOL, Plane, and Tail-Sitter SITL** flights from `UAVAttackData`: **0.0% false-alarm rate (FAR)** on unseen normal flights (4,409 rows) and **0.03–0.04% benign FAR**, while detecting **100% of GPS spoofing flights** (**62.2%–62.8%** of spoofed rows caught).
- **Unseen Protocol Captures (Layer 4 Gated LOFO):** Across 14 real HITL/network captures (47,173 windows): raw leave-one-file-out has a 32.6% normal FAR; MIRSAD's production flood gate drops normal FAR to **0.0%** (0 of 11,717 normal windows) while achieving **100.0% precision** and **66.1% recall** on unseen `mavlink_flooding` captures.

## 4. Market & Egypt Regulatory Reality

- **Regional Backdrop:** Middle East UAV market projected at **USD 1.70B (2025) → USD 3.31B (2030)** at **14.2% CAGR** (MarketsandMarkets).
- **Egypt Regulatory Gatekeeper:** Under **Law No. 216 of 2017** and **Prime Minister's Decree No. 931 of 2018**, manufacturing, importing, or operating drones requires **Ministry of Defense (MoD)** permits (violations carry 1–7 years imprisonment).
- **Go-to-Market Wedge:** Sell *with* the regulator, not around it—target **MoD/defense integrators** (e.g., **Arab Organization for Industrialization (AOI)** and domestic UAV OEMs showcased at **EDEX Cairo**) plus licensed government/industrial inspection fleets (energy, border/maritime, precision agriculture). Software simulation development (`SITL` / recorded replay) requires zero restricted flight hardware during R&D.

## 5. Competitive Differentiation

| Competitor / Alternative | Focus | Gap MIRSAD Fills |
|---|---|---|
| **D-Fend Solutions** ($31M Dec 2024) | Counter-UAS *takeover* of hostile rogue drones | Protects *ground sites* from enemy drones; does not protect *your own fleet* |
| **Darkhive** ($21M Series A Sep 2024) | US DoD DevSecOps & secure UAS platform | Closed US DoD stack; not available to MENA ArduPilot/PX4 fleets |
| **Cyviation** | Aircraft cybersecurity audits (found CVE-2026-1579) | Enterprise aviation advisory/assessment, not lightweight tactical UAV runtime defense |
| **infiniDome / Septentrio** | Anti-jam GNSS hardware modules | Hardware BOM, SWaP-C penalty, ignores protocol/command/parameter attacks |
| **Built-in MAVLink2 Signing** | Free protocol packet authentication | Off by default; stops spoofing of commands only—blind to GPS spoofing, RF jamming, and flooding |

**MIRSAD's Wedge:** Software-only, multi-layer (sensor + RF + protocol + rules), zero SWaP penalty, native ArduPilot/PX4 support, Arabic/MENA threat intelligence & local integration.

## 6. Business Model & Bottom-Up Sizing

- **Pricing:** **\$1,200 / drone / year** fleet license (GCS + onboard agent) + **\$25,000–\$75,000** OEM / defense integration & custom calibration NRE.
- **Bottom-Up Serviceable Market (MENA Friendly-Fleet Wedge):**
  - ~**1,500** active defense, border, energy, and licensed inspection UAVs across Egypt & GCC addressable in Year 1–3 × \$1,200/yr = **\$1.8M ARR** software base + **5 OEM integration deals** (~\$250k NRE) ≈ **\$2.05M initial SAM**; scaling to **10,000 regional ArduPilot/PX4 airframes** = **\$12M ARR**.
- **Pilot Structure:** 90-day paid/co-sponsored SITL + bench-HIL pilot with one Egyptian defense OEM (via AOI/EDEX contacts) or licensed energy/agriculture operator.

---

## 7. Team, Track Record & Damanhour Scientific Forum Alignment

- **Core Team:**
  - **Ahmed Moustafa** — Team Leader | AI Engineer & Cybersecurity Specialist
  - **Mahmoud Hesham** — Software Engineer & ML Engineer
  - **Ali Mohamed** — AI Engineer & Cybersecurity Specialist
- **Proven Track Record:** Finalists in both the **Damietta Hackathon** and the **Kafr El-Sheikh Hackathon** (independent student engineering team).
- **Community & Societal Impact (Damanhour Scientific Forum — *Community-Service Project*):**
  - **Public Safety:** Prevents hijacked or GPS-spoofed autonomous drones from losing control and crashing into populated neighborhoods, roads, or critical public facilities via bounded 15-second safe mitigations (`LOITER` hold / inertial `RTL`).
  - **Agricultural & Infrastructure Resilience (Beheira & Nile Delta):** Protects MoD-permitted precision-agriculture, irrigation-canal, power-line, and emergency-response UAV fleets operating in regional GNSS-interference zones (14,512 Cairo spoofing incidents) at zero hardware cost.
  - **Sovereign Compliance:** Pure-software Egyptian defense & safety shield aligned with Law 216/2017 and Decree 931/2018.
- **Next Validation Milestone:** Live bench Hardware-in-the-Loop (Pixhawk + companion SBC) testing and structured interviews with MoD-licensed Egyptian agricultural/survey UAV operators.
- **Backup Demo:** 90-second recording via `python app.py --replay` (Nominal → GPS Spoofing → Decision Window → MAVLink Flooding → MAVLink2 Signing).
