"""Generate metrics_chart.png and MIRSAD_Pitch_Deck_12_Slides.pptx from reports/model_evaluation.json."""

import json
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
EVAL_JSON = os.path.join(ROOT_DIR, "reports", "model_evaluation.json")
CHART_PATH = os.path.join(BASE_DIR, "metrics_chart.png")
PPTX_PATH = os.path.join(BASE_DIR, "MIRSAD_Pitch_Deck_12_Slides.pptx")

BG = RGBColor(0x09, 0x0B, 0x0C)
SURFACE = RGBColor(0x0E, 0x11, 0x12)
SURFACE2 = RGBColor(0x14, 0x19, 0x1B)
LINE = RGBColor(0x27, 0x2D, 0x30)
INK = RGBColor(0xDD, 0xE3, 0xE4)
INK2 = RGBColor(0x96, 0xA1, 0xA3)
ACCENT = RGBColor(0x86, 0xB0, 0xAB)
NOMINAL = RGBColor(0x6F, 0x9D, 0x72)
WATCH = RGBColor(0xC9, 0xA2, 0x27)
ALERT = RGBColor(0xC4, 0x55, 0x4D)


def load_metrics():
    with open(EVAL_JSON, encoding="utf-8") as fh:
        return json.load(fh)


def build_chart(m):
    l1 = m["layer1"]
    l3 = m["layer3_gnss"]
    l4 = m["layer4"]

    vtol_det = l3["otu_unseen_ulogs"]["PX4-VTOL-SITL/GPS_Spoofing/log_13_2020-8-2-15-42-58.ulg"]["detection_rate"] * 100
    plane_det = l3["otu_unseen_ulogs"]["PX4-PLANE-SITL/GPS_Spoofing/log_7_2020-8-2-20-07-58.ulg"]["detection_rate"] * 100
    l4_raw_far = l4["leave_one_file_out"]["normal_far"] * 100
    l4_gated_far = l4["gated_leave_one_file_out"]["normal_far"] * 100
    l4_gated_rec = l4["gated_leave_one_file_out"]["per_class"]["mavlink_flooding"]["recall"] * 100
    l4_gated_prec = l4["gated_leave_one_file_out"]["per_class"]["mavlink_flooding"]["precision"] * 100

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2), dpi=180)
    fig.patch.set_facecolor("#090b0c")
    for ax in (ax1, ax2):
        ax.set_facecolor("#0e1112")
        ax.tick_params(colors="#96a1a3", labelsize=8.5)
        for sp in ("top", "right"):
            ax.spines[sp].set_visible(False)
        for sp in ("bottom", "left"):
            ax.spines[sp].set_color("#272d30")
        ax.set_ylim(0, 112)
        ax.grid(axis="y", color="#1b2022", linestyle="--", linewidth=0.7)

    labels1 = ["Legacy 21-col\n(Leaky Split)", "Lat > 40 Only\n(Shortcut)", "L1 Loc-Free\n(5-fold Block CV)", "L3 GNSS\n(Unseen VTOL/Plane)"]
    vals1 = [l1["old_setup"]["accuracy"] * 100, l1["latitude_only"]["rule_gt40_recall"] * 100,
             l1["location_free_block_cv"]["accuracy"] * 100, (vtol_det + plane_det) / 2]
    colors1 = ["#c4554d", "#c9a227", "#86b0ab", "#6f9d72"]
    b1 = ax1.bar(labels1, vals1, color=colors1, width=0.55)
    ax1.set_title("GPS Spoofing / Telemetry Validation (%)", color="#dde3e4", fontsize=10.5, fontweight="bold", pad=10)
    for bar, v in zip(b1, vals1):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + 2.5, f"{v:.1f}%", ha="center", color="#dde3e4", fontsize=8.5, fontweight="bold")

    labels2 = ["Raw LOFO\nNormal FAR", "Gated LOFO\nNormal FAR", "Gated LOFO\nFlood Recall", "Gated LOFO\nFlood Precision"]
    vals2 = [l4_raw_far, l4_gated_far, l4_gated_rec, l4_gated_prec]
    colors2 = ["#c4554d", "#6f9d72", "#86b0ab", "#6f9d72"]
    b2 = ax2.bar(labels2, vals2, color=colors2, width=0.55)
    ax2.set_title("Layer 4 Unseen Capture LOFO (%)", color="#dde3e4", fontsize=10.5, fontweight="bold", pad=10)
    for bar, v in zip(b2, vals2):
        ax2.text(bar.get_x() + bar.get_width() / 2, v + 2.5, f"{v:.1f}%", ha="center", color="#dde3e4", fontsize=8.5, fontweight="bold")

    plt.tight_layout(pad=1.6)
    plt.savefig(CHART_PATH, facecolor=fig.get_facecolor())
    plt.close(fig)


def new_slide(prs, num, kicker, title, notes=""):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = BG

    # Top accent bar & header
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.06))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.65), Inches(0.32), Inches(10.5), Inches(0.35))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = f"MIRSAD  //  {kicker.upper()}"
    p.font.size = Pt(11)
    p.font.bold = True
    p.font.color.rgb = ACCENT

    num_box = slide.shapes.add_textbox(Inches(11.8), Inches(0.32), Inches(0.9), Inches(0.35))
    np_p = num_box.text_frame.paragraphs[0]
    np_p.alignment = PP_ALIGN.RIGHT
    np_p.text = f"{num:02d} / 12"
    np_p.font.size = Pt(11)
    np_p.font.color.rgb = INK2

    ttb = slide.shapes.add_textbox(Inches(0.65), Inches(0.68), Inches(12.0), Inches(0.75))
    ttf = ttb.text_frame
    ttf.word_wrap = True
    tp = ttf.paragraphs[0]
    tp.text = title
    tp.font.size = Pt(26)
    tp.font.bold = True
    tp.font.color.rgb = INK

    if notes:
        slide.notes_slide.notes_text_frame.text = notes
    return slide


def add_card(slide, left, top, width, height, heading, bullets, accent_color=ACCENT, body_size=14):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = SURFACE
    shape.line.color.rgb = LINE
    shape.line.width = Pt(1)

    stripe = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(0.05))
    stripe.fill.solid()
    stripe.fill.fore_color.rgb = accent_color
    stripe.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(left + 0.22), Inches(top + 0.16), Inches(width - 0.44), Inches(height - 0.26))
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = heading
    p0.font.size = Pt(15)
    p0.font.bold = True
    p0.font.color.rgb = accent_color
    p0.space_after = Pt(8)

    for b in bullets:
        p = tf.add_paragraph()
        p.text = f"•  {b}" if not b.startswith("•") else b
        p.font.size = Pt(body_size)
        p.font.color.rgb = INK
        p.space_after = Pt(6)


def add_stat_tile(slide, left, top, width, height, value, label, color=ACCENT):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = SURFACE2
    shape.line.color.rgb = LINE
    shape.line.width = Pt(1)

    tb = slide.shapes.add_textbox(Inches(left + 0.18), Inches(top + 0.18), Inches(width - 0.36), Inches(height - 0.3))
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = value
    p0.font.size = Pt(28)
    p0.font.bold = True
    p0.font.color.rgb = color
    p1 = tf.add_paragraph()
    p1.text = label
    p1.font.size = Pt(12)
    p1.font.color.rgb = INK2


def build_deck(m):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    l1 = m["layer1"]
    l3 = m["layer3_gnss"]
    l4 = m["layer4"]
    vtol_det = l3["otu_unseen_ulogs"]["PX4-VTOL-SITL/GPS_Spoofing/log_13_2020-8-2-15-42-58.ulg"]["detection_rate"] * 100
    plane_det = l3["otu_unseen_ulogs"]["PX4-PLANE-SITL/GPS_Spoofing/log_7_2020-8-2-20-07-58.ulg"]["detection_rate"] * 100

    # Slide 1: Cover
    s1 = new_slide(prs, 1, "Overview", "MIRSAD: Cyber-Defense Shield for Autonomous UAVs",
                   "Introduce MIRSAD: software-only, 4-layer intrusion detection and bounded mitigation for ArduPilot and PX4 drone fleets.")
    add_card(s1, 0.65, 1.7, 12.0, 2.2, "MISSION", [
        "Protect friendly military, border, energy, and inspection UAV fleets from GPS spoofing, RF jamming, command hijacking, parameter tampering, and MAVLink DoS floods.",
        "Zero airframe hardware changes, zero weight/power penalty—runs directly on the Ground Control Station (GCS) or companion computer.",
    ], ACCENT, 16)
    add_stat_tile(s1, 0.65, 4.25, 2.85, 1.6, "4 LAYERS", "Telemetry, Anomaly, Rules & Protocol ML", ACCENT)
    add_stat_tile(s1, 3.7, 4.25, 2.85, 1.6, "5 THREATS", "Spoofing, Jamming, Flood, Cmd Inject, Params", ALERT)
    add_stat_tile(s1, 6.75, 4.25, 2.85, 1.6, "15s WINDOW", "Operator-in-the-loop bounded mitigation", WATCH)
    add_stat_tile(s1, 9.8, 4.25, 2.85, 1.6, "0.0% FAR", "Unseen normal flight & gated protocol FAR", NOMINAL)

    # Slide 2: Problem & Why Now
    s2 = new_slide(prs, 2, "The Problem", "Unauthenticated Links & Active Regional GNSS Warfare",
                   "Cite CISA advisory ICSA-26-090-02 (Mar 31, 2026) and Arabian Business / SkAI Data Services / ZHAW / OpenSky 2024 Middle East spoofing counts.")
    add_stat_tile(s2, 0.65, 1.65, 3.8, 1.75, "CVSS 9.8", "CVE-2026-1579 / CISA ICSA-26-090-02 (Mar 31, 2026)\nMAVLink ships unauthenticated by default", ALERT)
    add_stat_tile(s2, 4.75, 1.65, 3.8, 1.75, "43,000+", "Middle East GPS spoofing incidents (Jan–Apr 2024)\nSkAI Data Services / ZHAW / OpenSky", WATCH)
    add_stat_tile(s2, 8.85, 1.65, 3.8, 1.75, "14,512", "GPS spoofing incidents recorded around Cairo\n(Arabian Business regional aviation data)", ALERT)
    add_card(s2, 0.65, 3.7, 12.0, 3.1, "WHY BUILT-IN MITIGATIONS ARE NOT ENOUGH", [
        "MAVLink 2.0 packet signing is off by default across deployed ArduPilot/PX4 fleets—and requires key management.",
        "Even when enabled, protocol signing ONLY authenticates packets: it cannot detect RF GPS spoofing, RF jamming, link-flooding DoS, or a compromised GCS pushing unsafe parameters.",
        "Hardware anti-jam GNSS antennas add $2k–$10k+ BOM and SWaP penalties smaller tactical and inspection airframes cannot carry.",
    ], ACCENT, 15)

    # Slide 3: Solution Architecture
    s3 = new_slide(prs, 3, "Solution", "Four Independent Detection Layers + Bounded Response",
                   "Walk through L1-L4 fusion and the 15-second operator decision engine.")
    add_card(s3, 0.65, 1.65, 5.85, 2.4, "LAYER 1 — TELEMETRY RANDOM FOREST", [
        "Trained exclusively on 5 location-free speed & vector-norm features (velocity, horizontal_speed, velocity_up, |a|, |w|).",
        "No coordinates, heading, or magnetometer shortcuts.",
    ], ACCENT, 14)
    add_card(s3, 6.8, 1.65, 5.85, 2.4, "LAYER 2 — NORMAL-ENVELOPE ANOMALY", [
        "IsolationForest trained strictly on baseline normal flight.",
        "Flags zero-day flight-envelope deviations as 'unclassified anomaly' rather than dropping unknown threats.",
    ], WATCH, 14)
    add_card(s3, 0.65, 4.3, 5.85, 2.55, "LAYER 3 — PHYSICS & PROTOCOL RULES", [
        "GNSS consistency: physical jump speed (>60 m/s & > groundspeed + 15) + 3-read EKF variance (>0.8).",
        "RF jamming (RSSI/noise), safety params (WPNAV_SPEED, FENCE, FS_THR), and untrusted/uncommanded LAND/RTL.",
    ], NOMINAL, 14)
    add_card(s3, 6.8, 4.3, 5.85, 2.55, "LAYER 4 — MAVLINK SEQUENCE ML", [
        "Random Forest on 50-message MAVLink ID windows trained on real HITL flood captures (GUIDE/HCRL).",
        "Gated by flood concentration (top1 >= 0.45 or entropy <= 2.0), unknown-ID ceiling, and 3-window streak.",
    ], ALERT, 14)

    # Slide 4: Threat Coverage Matrix
    s4 = new_slide(prs, 4, "Coverage", "What Each Layer Catches Across the 5 Attack Vectors",
                   "Highlight that no single layer is a silver bullet; physics rules and protocol ML cover what telemetry ML misses.")
    cards4 = [
        ("01  GPS SPOOFING", ["Caught by: L3 GNSS Consistency + L1 Telemetry", "Detects physically impossible fix jumps & EKF variance divergence anywhere on Earth"], ALERT),
        ("02  SIGNAL JAMMING", ["Caught by: L3 RADIO_STATUS Rules + L4 Flood Gate", "Requires 3-read RSSI < 40 & noise > 120 streak to prevent transient dropouts"], WATCH),
        ("03  MAVLINK FLOODING", ["Caught by: L4 Protocol Model (Class 4)", "Trained on real HITL heartbeat, ping & request floods; 0.0% normal FAR under gate"], ACCENT),
        ("04  COMMAND INJECTION", ["Caught by: L3 Mode-Transition Rule", "Flags airborne LAND/RTL from untrusted sysid (99); suppresses operator RTL & failsafes"], ALERT),
        ("05  PARAMETER TAMPERING", ["Caught by: L3 PARAM_VALUE Watchdog", "Catches WPNAV_SPEED > 1000, FENCE_ENABLE=0, FS_THR_ENABLE=0 immediately"], WATCH),
    ]
    for idx, (h, bl, col) in enumerate(cards4):
        col_i = idx % 2
        row_i = idx // 2
        w = 12.0 if idx == 4 else 5.85
        x = 0.65 if (idx == 4 or col_i == 0) else 6.8
        y = 1.65 + row_i * 1.82
        add_card(s4, x, y, w, 1.66, h, bl, col, 13)

    # Slide 5: Mitigations & Safety
    s5 = new_slide(prs, 5, "Resilience", "Bounded Mitigations & Real MAVLink2 Signing",
                   "Explain how MIRSAD balances fast automated defense with flight safety (no mid-air motor cut, 15s human override).")
    add_card(s5, 0.65, 1.65, 5.85, 5.2, "BOUNDED 15-SECOND DECISION ENGINE", [
        "Any detection opens a 15s countdown (20s cooldown per attack type) so the pilot retains command authority.",
        "Operator can select any ranked response or 'Monitor only' to override false positives.",
        "Conservative auto-defaults if link/pilot is busy: inertial fallback + RTL, LOITER hold, or safe parameter restore.",
        "Multi-frame streaks (3 consecutive reads/windows) prevent single-packet noise from triggering.",
    ], NOMINAL, 14)
    add_card(s5, 6.8, 1.65, 5.85, 5.2, "HONEST COUNTERMEASURES & SIGNING", [
        "GPS Spoofing: GPS_TYPE=0 + EK3_SRC1_POSXY=0 (inertial dead-reckoning) + RTL.",
        "Jamming / Flooding: Hold in LOITER or precautionary RTL.",
        "Parameter Tampering: Reset WPNAV_SPEED=500, FENCE_ENABLE=1, FS_THR_ENABLE=1.",
        "Command Injection: Honest GCS ID lock (MAV_OPTIONS=1) PLUS working MAVLink2 SETUP_SIGNING (32-byte key provisioning & local packet signing).",
    ], ACCENT, 14)

    # Slide 6: Honest Validation + Embedded Chart
    s6 = new_slide(prs, 6, "Validation", "Honest Metrics: Eliminating Shortcuts, Testing Unseen Flights",
                   "Present measured results from evaluate_models.py. Emphasize catching the 99.7% geographic shortcut and proving 0% FAR on unseen flights.")
    s6.shapes.add_picture(CHART_PATH, Inches(0.65), Inches(1.55), width=Inches(12.0))
    add_card(s6, 0.65, 5.55, 12.0, 1.45, "KEY VALIDATION TAKEAWAYS (python evaluate_models.py)", [
        f"Legacy 21-col model (99.7%) relied on location (lat > 40 alone: {l1['latitude_only']['rule_gt40_precision']*100:.1f}% prec, {l1['latitude_only']['rule_gt40_recall']*100:.1f}% rec). Location-free L1 scores {l1['location_free_block_cv']['accuracy']*100:.1f}% block CV and {l1['cross_dataset_hackrf']['spoof_detection_rate']*100:.1f}% on unseen HackRF—so L3 GNSS carries live spoofing.",
        f"Unseen PX4 VTOL & Plane ULogs (L3 GNSS): {vtol_det:.1f}% & {plane_det:.1f}% spoofed-row recall (100% of flights caught), 0.0% FAR on normal flights. Gated L4 LOFO: 0.0% normal FAR, 100.0% precision, 66.1% flood recall.",
    ], NOMINAL, 12.5)

    # Slide 7: Zero-SITL Replay & Demo Credibility
    s7 = new_slide(prs, 7, "Operations", "Zero-SITL Replay Mode & Transparent Demo Architecture",
                   "Explain how replay mode eliminates demo risk and how the live console bridge is honestly labelled.")
    add_card(s7, 0.65, 1.65, 5.85, 5.2, "BULLETPROOF REPLAY MODE (--replay)", [
        "Streams real recorded ACE flight logs and real GUIDE/HCRL MAVLink sequences at 5 Hz without ArduPilot SITL.",
        "Exercises genuine L1–L4 detectors and SimulatedReplayConnection countermeasures end-to-end.",
        "One-click scenario switching on the Blue Team dashboard & Red Team console.",
        "34 automated unit tests + live Flask SSE smoke test verify zero-SITL behavior.",
    ], ACCENT, 14)
    add_card(s7, 6.8, 1.65, 5.85, 5.2, "ENGINEERING HONESTY IN LIVE SITL", [
        "Explicitly documents that GPS_INPUT spoofing in ArduPilot SITL requires GPS1_TYPE=14.",
        "RF jamming is physically unobservable on software SITL telemetry links.",
        "When Red Team console injections do not return via MAVProxy telemetry, the dashboard flags CONSOLE BRIDGE (DEMO) / BRIDGE ONLY with Confidence: N/A.",
        "46 MB model binaries removed from git tracking; reproducible via python retrain_all.py.",
    ], WATCH, 14)

    # Slide 8: Market Size (Bottom-Up + Macro)
    s8 = new_slide(prs, 8, "Market", "Middle East UAV Growth & Bottom-Up Serviceable Wedge",
                   "Anchor with MarketsandMarkets ME UAV forecast ($1.70B -> $3.31B, 14.2% CAGR) then immediately prove bottom-up fleet math.")
    add_stat_tile(s8, 0.65, 1.65, 3.8, 1.7, "$1.70B → $3.31B", "Middle East UAV Market (2025–2030)\n14.2% CAGR (MarketsandMarkets)", ACCENT)
    add_stat_tile(s8, 4.75, 1.65, 3.8, 1.7, "$2.05M SAM", "Initial MENA Wedge (Yr 1–3)\n1,500 UAVs × $1.2k/yr + 5 OEM deals", NOMINAL)
    add_stat_tile(s8, 8.85, 1.65, 3.8, 1.7, "$12.0M ARR", "Regional Scale Target\n10,000 ArduPilot/PX4 airframes", WATCH)
    add_card(s8, 0.65, 3.65, 12.0, 3.2, "BOTTOM-UP UNIT ECONOMICS & FLEET SIZING", [
        "Fleet License: $1,200 / drone / year (GCS + onboard companion agent + regional threat signature updates).",
        "OEM / Defense Integration NRE: $25,000–$75,000 per platform family (custom EKF thresholds, MAVLink dialect tuning, HIL sign-off).",
        "Year 1–3 Addressable Wedge: ~1,500 active defense, border, oil/gas, and licensed inspection drones across Egypt & GCC.",
        "At 80%+ software gross margin, 10 fleet contracts (150 drones avg) + 5 OEM integrations build a capital-efficient regional defense-tech base.",
    ], ACCENT, 14)

    # Slide 9: Egypt Regulation & GTM
    s9 = new_slide(prs, 9, "Go-To-Market", "Turning Egypt Law 216/2017 & EDEX Into Our Channel",
                   "Address the Egypt regulatory question head-on: MoD controls drones under Law 216/2017 & Decree 931/2018; sell through AOI/EDEX & licensed operators.")
    add_card(s9, 0.65, 1.65, 5.85, 5.2, "EGYPT REGULATORY REALITY", [
        "Law No. 216 of 2017 + Prime Minister Decree No. 931 of 2018: Ministry of Defense is the sole permitting authority for UAV import, manufacture, and operation.",
        "Unauthorized drone activity carries 1–7 years imprisonment + confiscation.",
        "Result: Consumer/unlicensed drone apps have zero legal market in Egypt; buyer MUST be MoD, state integrators, or MoD-permitted enterprise operators.",
        "Software-only SITL/replay R&D stays 100% compliant during development.",
    ], ALERT, 14)
    add_card(s9, 6.8, 1.65, 5.85, 5.2, "PARTNER-LED B2G / B2B2G CHANNEL", [
        "Primary OEM Channel: Arab Organization for Industrialization (AOI) & local Egyptian UAV manufacturers showcased at EDEX Cairo (biennial; Dec 2025 featured AOI UAV co-production).",
        "Value to OEMs: Ship MIRSAD pre-bundled as a sovereign cyber-resilience layer on locally built tactical & inspection UAVs.",
        "Primary Fleet Pilots: MoD-licensed energy corridor, maritime/border, and precision agriculture operators.",
    ], NOMINAL, 14)

    # Slide 10: Competitive Landscape
    s10 = new_slide(prs, 10, "Competition", "Friendly-Fleet Software Shield vs. Counter-UAS & Hardware",
                    "Contrast MIRSAD against D-Fend, Darkhive, Cyviation, infiniDome/Septentrio, and free MAVLink2 signing.")
    comp = [
        ("D-Fend Solutions ($31M, Dec 2024)", ["Counter-UAS RF takeover of hostile enemy drones.", "Does NOT protect your own fleet from attacks."], ALERT),
        ("Darkhive ($21M Series A, Sep 2024)", ["US DoD closed DevSecOps & UAS software platform.", "Unavailable to MENA ArduPilot/PX4 fleets."], WATCH),
        ("infiniDome / Septentrio", ["Anti-jam GNSS hardware modules.", "High BOM/SWaP cost; blind to protocol/command attacks."], WATCH),
        ("Cyviation & Free MAVLink2 Signing", ["Cyviation: aviation cyber audits (found CVE-2026-1579).", "MAVLink2 signing: off by default, protocol-only."], ACCENT),
    ]
    for i, (h, bl, col) in enumerate(comp):
        x = 0.65 if i % 2 == 0 else 6.8
        y = 1.65 + (i // 2) * 1.95
        add_card(s10, x, y, 5.85, 1.8, h, bl, col, 13.5)
    add_card(s10, 0.65, 5.6, 12.0, 1.35, "MIRSAD'S UNFAIR ADVANTAGE", [
        "Software-only + Multi-Layer (Sensor + RF + Protocol + Rules) + Open ArduPilot/PX4 Fleet Compatibility + Arabic/MENA Spoofing Intelligence & Sovereign Local Integration.",
    ], NOMINAL, 15)

    # Slide 11: Roadmap
    s11 = new_slide(prs, 11, "Roadmap", "From Validated Simulation to Permitted-Range Fleet Pilot",
                    "Lay out a realistic 12-month engineering and pilot roadmap.")
    add_card(s11, 0.65, 1.7, 3.8, 5.0, "PHASE 1  //  Q1 2027", [
        "Bench Hardware-in-the-Loop (Pixhawk + companion SBC).",
        "Verify ArduPilot & PX4 firmware execution of SETUP_SIGNING, MAV_OPTIONS=1, and GPS_TYPE=0.",
        "Package .pkl model release assets & edge installer.",
    ], ACCENT, 14)
    add_card(s11, 4.75, 1.7, 3.8, 5.0, "PHASE 2  //  Q2 2027", [
        "90-day permitted-range flight pilot with 1 Egyptian OEM (AOI/EDEX) or licensed industrial fleet.",
        "Collect live regional RF/GNSS baseline & spoofing signatures.",
        "Validate <0.1% operational FAR over 50+ flight hours.",
    ], WATCH, 14)
    add_card(s11, 8.85, 1.7, 3.8, 5.0, "PHASE 3  //  Q3–Q4 2027", [
        "Commercial fleet rollout ($1,200/drone/yr) + OEM NRE bundles.",
        "Expand to GCC energy & maritime UAV operators.",
        "EDEX Cairo showcase & multi-drone swarm GCS telemetry view.",
    ], NOMINAL, 14)

    # Slide 12: Team, Community Impact & The Ask
    s12 = new_slide(prs, 12, "Team & Community Impact", "Damanhour Scientific Forum: Team, Impact & Pilot Ask",
                    "Highlight the independent student engineering team, Damietta & Kafr El-Sheikh finalist track record, and how MIRSAD serves the community under Law 216/2017.")
    add_card(s12, 0.65, 1.65, 5.85, 2.55, "TEAM & HACKATHON TRACK RECORD", [
        "Ahmed Moustafa — Team Leader | AI Engineer & Cybersecurity Specialist",
        "Mahmoud Hesham — Software Engineer & ML Engineer",
        "Ali Mohamed — AI Engineer & Cybersecurity Specialist",
        "Finalists at Damietta Hackathon & Kafr El-Sheikh Hackathon.",
    ], ACCENT, 13.5)
    add_card(s12, 6.8, 1.65, 5.85, 2.55, "COMMUNITY IMPACT  //  DAMANHOUR FORUM", [
        "Public Safety: Prevents spoofed/hijacked UAV crashes in populated areas via 15s bounded mitigations.",
        "Agri & Infrastructure (Beheira / Nile Delta): Protects licensed crop, canal, power-grid & emergency drones.",
        "Sovereign Egyptian software compliant with Law 216/2017.",
    ], NOMINAL, 13.5)
    add_card(s12, 0.65, 4.45, 12.0, 2.35, "THE ASK & NEXT MILESTONE", [
        "1. Pilot Partner: 90-day bench HIL & permitted-range flight pilot with 1 Egyptian OEM (AOI/EDEX) or MoD-licensed agri/inspection operator.",
        "2. Hardware Testbed (~EGP 150k / $3k seed): Pixhawk flight controller + companion SBC for live bench HIL sign-off & operator interviews.",
        "3. Data Collaboration: Permitted regional GNSS interference telemetry logs for ongoing calibration.",
    ], WATCH, 14)

    prs.save(PPTX_PATH)
    print(f"Saved chart to {CHART_PATH} and 12-slide deck to {PPTX_PATH}")


if __name__ == "__main__":
    metrics = load_metrics()
    build_chart(metrics)
    build_deck(metrics)
