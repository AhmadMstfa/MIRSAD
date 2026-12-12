# Changelog

## Cleanup pass, December 2026

Everything below was found by reading the code and running it, not by guessing:
the Flask app was started, both pages loaded, the models were loaded from the
pickles in the repo, and a fake ArduPilot vehicle (MAVLink over TCP, plus a fake
MAVProxy output on 14551) was used to drive real telemetry through the
detection stack and watch the responses come back.

### Bugs fixed

**Layer 4 raised false alarms on normal traffic.** The shipped protocol model
labels ordinary SITL-style message traffic as signal jamming with 0.91-0.97
confidence, because it was trained on captures with a different message mix. In
a test run this opened a jamming decision window on a vehicle that was only
receiving normal telemetry, and fired LOITER 15 seconds later. Layer 4 now has
to clear a gate before it can escalate: the window must look like a protocol
flood (top ID share >= 0.45 or entropy <= 2.0), the prediction must repeat for
three windows, and the window must not be dominated by message IDs the model
never saw. Thresholds are in `config.py`. Verified with `tests/test_detection.py`
and a live run.

**Command injection fired on the ground.** `rule_engine.py` used
`t.get('relative_alt') or t.get('altitude')`. On the ground relative altitude is
0.0, which is falsy, so the check fell back to absolute altitude (~120 m) and a
LAND on the ground counted as an injected command. It now uses relative
altitude only. Regression test included.

**The Red Team console reported attacks that never reached the vehicle.** The
dashboard bridge treated any started scenario as a detection with confidence
1.0, even when the injection thread had failed to connect (no MAVProxy output
channel). It now requires the attack to be running *and* connected. The console
also shows FAILED with the reason, which it never did before, because failed
attacks were deleted before the status endpoint read them.

**Parameter tampering could never be ingested.** `SCENARIOS` and
`ATTACK_TYPE_CODE` in `ingest_all.py` omitted it, so the folder was never
created and anything dropped there was skipped. Added, with class code 5 in
`ai_engine.py` and `train_mirsad_ai.py` so recorded runs can be trained later
without renumbering.

**Message-ID CSVs read the wrong column.** `handle_csv` used `iloc[:, 0]`
instead of the ID column it had just detected.

**Label files without a timestamp crashed ingestion.**
`attack_window_from_label_csv` now returns "no window" and says why.

**The countermeasure log froze after 15 entries.** The dashboard skipped
redraws when the list length hadn't changed, but the server caps the list at 15,
so it stopped updating. It now compares the newest entry, and the "responses
fired" counter uses a real total from the server.

**Layer numbering contradicted itself.** The README and `ai_engine.py` called
the rule engine Layer 3 and the anomaly model Layer 2, while the dashboard said
"Layer 2/3" and the console said "Layer 2". Everything now uses: 1 telemetry
model, 2 anomaly model, 3 rules, 4 protocol. `ai_engine.py` also said "three
detection layers" in a file with four.

### Quality

- The decision engine no longer runs MAVLink sends while holding its lock, so a
  response (the parameter watchdog sleeps 300 ms) doesn't stall the dashboard
  feed.
- Attack threads count send failures instead of swallowing every exception, and
  report connection state, so "RUNNING" now means the link is up.
- The GPS attack loads its dataset on its own thread, not inside the Flask
  request that starts it.
- `FLASK_HOST` defaults to `127.0.0.1`. The attack endpoints send real MAVLink
  commands with no authentication, so binding every interface by default was
  asking for trouble. `0.0.0.0` is documented in the README for LAN use.
- The in-memory countermeasure log is capped at 200 entries.
- `attack_manager.stop()` returns 404 for an attack that isn't running, instead
  of a fake success.
- Added `.gitignore` and `tests/` (16 unit tests, no SITL needed).

### UI

- The radar maps position to metres around the first fix instead of a made-up
  multiplier, so the blip distance means something.
- The altitude row shows relative altitude, which is what the parameter
  tampering demo depends on.
- Arabic text uses `dir="auto"` so mixed Arabic/English lines render in the
  right order.
- Responsive breakpoints: the three columns stack below 1080px, the console
  cards below 820px.
- The System Health panel shows Layer 4's actual status (idle, confirming, not
  flood like, unfamiliar traffic) instead of only "loaded".
- Decision buttons disable while a choice is in flight and show the server's
  error if it fails.
- Server-provided strings are escaped before going into the page.

### Docs

- The README now says what the shipped build really detects. Layer 4 has no
  flooding class until you retrain, and its command-injection class is not
  trusted on its own; command injection is caught by the rule engine.
- Added a troubleshooting section: missing MAVProxy channel, missing protocol
  pickle, scikit-learn version warning, dead paths in `dataset_sources.json`.
- Comments and docstrings rewritten in a plainer voice throughout. No
  "previously we did X" narration, no design essays above five-line functions.

### Not changed, on purpose

- The models were not retrained and no new data was added. The pickles are the
  same ones that shipped; the gate is what keeps them honest for now.
- `dataset_sources.json` still points at the original machine's paths. They are
  reported as missing rather than silently dropped; edit them on the machine
  that holds the data.
- `cmd_signing_enforce` still sends `MAV_OPTIONS=1`. Whether a given ArduPilot
  build honours it as "require signed packets" is firmware-dependent, so the
  log line now says what was sent instead of claiming the vehicle refused
  anything.
- The parameter watchdog restores known-safe defaults (500 / 1 / 1), not the
  values from before the attack, because those were never stored.

### What was not verified

- No real ArduPilot SITL or MAVProxy was available, so the MAVLink paths were
  exercised against a fake vehicle that speaks the same protocol. Packet
  contents, mode changes and parameter acks are realistic, but ArduPilot's own
  reaction to them (whether it actually enters LOITER, whether `GPS_TYPE=0`
  sticks) was not observed.
- The pickles load and predict, but they were trained on data from another
  setup, so their accuracy on your SITL traffic is unknown. Layer 4's numbers
  in particular are the reason for the new gate.
- Both pages were rendered in headless Chrome at desktop width (1440x1000 for
  the dashboard, 1440x1250 for the console) with live data and a pending
  decision, and inspected. Narrow widths were not confirmed: headless Chrome
  stopped producing output below about 400px wide on this machine, so the
  mobile layout needs a look on an actual phone.

## Interface pass, December 2026

Both pages were rebuilt. The behaviour is the same; what changed is how it is
presented, plus the English strings behind it.

### What the interface is now

- English only. Every label, reason string, countermeasure name and status word
  is English, in the templates and in the Python that feeds them.
- No emoji, no icon glyphs, no pictograms. Hierarchy comes from type size,
  letter-spacing, rules and alignment. The only graphics are the radar and the
  CSS state dots.
- One accent colour (a desaturated teal) for structure, selection and live data,
  with three semantic state colours: green for nominal, amber for watch, red for
  alert and decision pending. Colour is never the only signal; every state also
  carries a word.
- Monospaced, tabular numerals for every live value, so digits stop shifting
  when telemetry updates.
- System font stack, no webfonts: the pages look the same offline and on a demo
  machine with no internet.

### Radar

The plot used to place a dot by a rough lat/lon delta with no scale and no
bearing. It is now a north-up plot centred on the first fix (HOME): rings that
auto-scale to the vehicle's distance with metre labels, bearing ticks every 30
degrees, the blip at its real bearing and distance, a heading vector, and a
fading track of recent positions. Bearing, range, heading and relative altitude
are also printed as numbers under the plot.

### Layout

Three columns above 1180 px, two between 1180 and 880, one below 880, with a
compact phone layout under 480. The decision panel sits beside the radar rather
than under it, so an open window is always on screen at 1440x900 without
scrolling.

### Backend changes behind the interface

- Detection reasons and countermeasure labels are English. The JSON field
  `attack_type_ar` became `attack_type_label`.
- `/api/status` now returns a `layers` block (state of L1-L4), which the layer
  panel reads.
- Fixed: the Red Team console's RUNNING/FAILED counters could stay at 0 while a
  card showed RUNNING, because the polling loop threw on the dataset-only card
  and never reached the summary line.

### Verified

- Ran with a fake vehicle replaying a recorded normal-flight CSV over MAVLink,
  with a fake MAVProxy output on 14551. Nominal state, a jamming decision
  window, a manual response and a scenario running from the console were all
  exercised.
- FAILED state verified by starting a scenario against a port with no heartbeat;
  it reports the MAVProxy `output add` hint instead of pretending to run.
- 16 unit tests pass (`python -m unittest discover -s tests`).
- Both pages inspected as rendered screenshots at 1440x900 and 390x844.

### Not verified

- No real ArduPilot SITL or MAVProxy here, so the vehicle's own reaction to the
  injected commands is still unobserved.
- The screenshots come from headless Chrome against the fake vehicle; a quick
  look on the actual demo laptop and phone is still worth doing.
