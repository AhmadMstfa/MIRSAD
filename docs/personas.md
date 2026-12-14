# MIRSAD — User Personas & End-to-End Scenarios

This document defines the three user personas who interact with **MIRSAD** (the Blue Team dashboard at `/` and the Red Team attack console at `/attack-console`) and every scenario—including failure, timeout, cooldown, isolation, and priority-conflict paths—that the end-to-end test suite verifies.

---

## Personas

### 1. Operator (Blue Team)
- **Primary Interface:** Blue Team dashboard (`/`).
- **Goal:** Monitor live or replayed UAV telemetry, airspace radar, and the four independent detection layers (`L1 TELEMETRY`, `L2 ANOMALY`, `L3 RULES`, `L4 PROTOCOL`). When an attack is detected, review the proposed mitigations during the 15-second decision window and either execute a chosen response or let the conservative default fire automatically.
- **Constraints:** Needs unambiguous attack classification, clear identification of which layer fired, a visible countdown, and a verifiable audit trail in the countermeasure log without alert spam during sustained attacks.

### 2. Red-Team Tester
- **Primary Interface:** Red Team console (`/attack-console`), switching to `/` to observe defense behavior.
- **Goal:** Launch and stop realistic attack scenarios (`gps_spoofing`, `signal_jamming`, `command_injection`, `parameter_tampering`, and `mavlink_flooding` in replay mode) to prove each detection layer catches its target threat and to verify that unconnected console scripts cannot fabricate false alerts on a clean flight.

### 3. Judge / Demo Viewer
- **Primary Interface:** Starts on `/` (Blue Team dashboard), navigates via the header link to `/attack-console` and back.
- **Goal:** Understand within 60 seconds what MIRSAD protects, how the four independent detection layers operate, whether telemetry is live SITL or recorded replay (`REPLAY` badge), and how Red Team injection stays cleanly separated from Blue Team detection and response.

---

## Scenarios & Expected Behavior

### Scenario 1 — Clean Flight Produces No Alert & Unconnected Console Cannot Spoof an Alert
- **Personas:** Operator, Red-Team Tester, Judge.
- **Preconditions:** System is running in `normal` flight baseline.
- **Steps:**
  1. Operator opens `/`.
  2. Verify header status is `NOMINAL` (`#stateText`), verdict card shows `NOMINAL` (`#vTitle`), decision window (`#decision`) is closed, and countermeasure log (`#log`) is empty.
  3. An unconnected Red Team console attack is registered on the injection channel without affecting vehicle telemetry (`connected=False`).
  4. Wait across multiple telemetry/SSE cycles.
- **Expected Result:** Dashboard remains `NOMINAL`. No alert banner, no decision window, and no countermeasure log entry appear because `DecisionEngine._apply_attack_console_signal` only bridges connected injectors and clean flight telemetry triggers zero layers.

### Scenario 2 — Red-Team Launch → Blue-Team Detection → Operator Manual Choice
- **Personas:** Red-Team Tester + Operator.
- **Preconditions:** Clean flight on `/`.
- **Steps:**
  1. Red-Team Tester opens `/attack-console`, clicks **Start attack** on scenario `04 Parameter Tampering` (`parameter_tampering`).
  2. Verify card pill changes to `RUNNING` and `#sumRunning` increments to `1`.
  3. Operator views `/`.
  4. Verify verdict title (`#vTitle`) displays `PARAMETER TAMPERING`, detecting layer (`#vLayer`) displays `L3 RULES`, state chip shows `DECISION PENDING`, and decision window (`#decision.on`) opens with a live `#dSeconds` countdown.
  5. Operator clicks **Restore safe parameters** (`param_watchdog_revert`) before the countdown expires.
- **Expected Result:** Decision window closes (`#decision` loses `.on`), countermeasure log (`#log`) records `RESTORE SAFE PARAMETERS` tagged `MANUAL`, and countermeasure count increments to `1`.

### Scenario 3 — Operator Decision Timeout Runs Default Automatically (`AUTO`)
- **Persona:** Operator.
- **Preconditions:** Clean flight; decision timeout active.
- **Steps:**
  1. Trigger `gps_spoofing` (via Red Team console or replay controls).
  2. On `/`, verify alert shows `GPS SPOOFING`, detecting layer shows `L3 RULES` or `L1 TELEMETRY`, and the decision countdown (`#dSeconds`) decreases continuously without operator input.
  3. Wait until the decision window expires.
- **Expected Result:** Decision window closes automatically, MIRSAD executes the conservative default response (`GPS ISOLATION + DEAD RECKONING + RTL`), and the countermeasure log records the entry tagged `AUTO`.

### Scenario 4 — Cooldown Suppresses Repeat Alert on Sustained Attack
- **Persona:** Operator.
- **Preconditions:** An attack (`command_injection` or `gps_spoofing`) is active.
- **Steps:**
  1. Wait for the alert and decision window on `/`.
  2. Operator selects `Monitor only` (`monitor_only`) to log the event without touching flight controls while the attack remains active.
  3. Observe `/` for several SSE cycles within the configured cooldown period (`DECISION_COOLDOWN_SECONDS`).
- **Expected Result:** The resolved countermeasure log stays at `1` (`MANUAL`) and `#decision` does **not** reopen for the same attack type during the cooldown window, preventing operator overload.

### Scenario 5 — Multi-Layer Simultaneous Fire Resolved by Layer Priority
- **Personas:** Red-Team Tester + Operator.
- **Preconditions:** All four layers loaded (`L1`–`L4`); clean flight baseline.
- **Steps:**
  1. Red-Team Tester launches `02 Signal Jamming` (`signal_jamming`), which injects both degraded `RADIO_STATUS` (`RSSI=12`, `noise=195`, triggering **Layer 3 Rules**) and a high-rate ping/heartbeat flood (`hitl_100000_ping_sequences`, triggering **Layer 4 Protocol ML**).
  2. Wait for both L3 and L4 streaks (`3` consecutive confirmations) to converge on `/`.
- **Expected Result:** Per `ai_engine._combine()` priority (`L1 ML > L4 Protocol ML > L3 Rules > L2 Anomaly`), **Layer 4 (`L4 PROTOCOL`)** wins over Layer 3: verdict layer (`#vLayer`) displays `L4 PROTOCOL` and verdict title (`#vTitle`) displays `MAVLINK FLOODING`.

### Scenario 6 — Judge / Demo Viewer First-Minute Comprehension & Navigation
- **Persona:** Judge / Demo Viewer.
- **Preconditions:** App running in replay mode (`--replay`).
- **Steps:**
  1. Open `/`.
  2. Inspect top header status, `REPLAY` badge, airspace radar SVG (`#radar`), live telemetry values, all four detection layer pills (`L1`–`L4`), and replay scenario bar.
  3. Click the **Red Team console** navigation link (`/attack-console`), verify all five scenarios (`01`–`05`) are listed with vectors and layer badges, and verify zero browser console errors or uncaught page errors occur on either page.
- **Expected Result:** Within one minute, a first-time viewer sees the full architecture—four independent layers, real telemetry/replay status, airspace radar, and clean Red/Blue separation—with zero client errors.
