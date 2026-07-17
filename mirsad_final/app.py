"""Flask entry point for Mirsad.

Wires together live telemetry (mavlink_reader), the three-layer detection
engine (ai_engine), the demo attack console (attack_manager), and the
Decision Engine below, then streams everything to the dashboard over SSE.

Usage:
    1. Start ArduPilot SITL.
    2. In MAVProxy: output add 127.0.0.1:14551 (separate attack channel)
    3. pip install -r requirements.txt
    4. python app.py
    5. Open http://127.0.0.1:5000
"""

import json
import threading
import time

from flask import Flask, Response, jsonify, render_template

from mavlink_reader import MavlinkReader
from attack_manager import AttackManager
from countermeasures import MirsadCountermeasures
from ai_engine import AIEngine, ATTACK_TYPE_LABELS_AR
from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SSE_INTERVAL_SECONDS,
    DECISION_TIMEOUT_SECONDS, DECISION_COOLDOWN_SECONDS,
)

app = Flask(__name__)

reader = MavlinkReader()
attack_manager = AttackManager()
ai_engine = AIEngine()


class DecisionEngine:
    """Owns the detect -> decide -> respond lifecycle in one place, independent
    of how many dashboard tabs are open. Previously each SSE stream ran its own
    copy of the response logic, so two open tabs could trigger the same
    countermeasure twice."""

    def __init__(self, reader, ai_engine, attack_manager):
        self.reader = reader
        self.ai_engine = ai_engine
        self.attack_manager = attack_manager
        self.countermeasures = None

        self._lock = threading.Lock()
        self.latest_telemetry = {}
        self.latest_prediction = ai_engine._empty_result()
        self.countermeasure_log = []
        self.pending_decision = None   # dict or None
        self._last_resolved = {}       # attack_type -> timestamp of last resolution

        self._stop_flag = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _get_countermeasures(self):
        if self.countermeasures is None and self.reader.connection is not None:
            self.countermeasures = MirsadCountermeasures(self.reader.connection)
        return self.countermeasures

    def _loop(self):
        while not self._stop_flag.is_set():
            telemetry = self.reader.get_telemetry()
            msg_id_window = self.reader.get_msg_id_window()
            prediction = self.ai_engine.predict(telemetry, msg_id_window=msg_id_window)
            prediction = self._apply_attack_console_signal(prediction)

            with self._lock:
                self.latest_telemetry = telemetry
                self.latest_prediction = prediction
                self._tick_decision(prediction)

            time.sleep(SSE_INTERVAL_SECONDS)

    def _apply_attack_console_signal(self, prediction):
        """Bridge the isolated Red-Team transport into the defensive view.

        The attack console intentionally uses a different MAVLink connection from
        the telemetry reader.  MAVProxy ``output add`` is one-way (vehicle ->
        observer), so packets injected through that observer connection are not
        guaranteed to come back on the reader's TCP stream.  Without this bridge
        the UI could report an active scenario while the detection engine only
        saw normal vehicle telemetry.

        This is deliberately limited to scenarios started through this local
        demo console.  Real detections from ML/rules/protocol retain priority.
        """
        if prediction.get('attack_detected'):
            return prediction

        active = self.attack_manager.active_names()
        if not active:
            return prediction

        # Keep the first started scenario deterministic if more than one card is
        # active.  The full active list is still exposed by /api/status.
        attack_type = active[0]
        return {
            'attack_detected': True,
            'attack_type': attack_type,
            'attack_type_ar': ATTACK_TYPE_LABELS_AR.get(attack_type, attack_type),
            'confidence': 1.0,
            'source': 'attack_console',
            'reason': (
                'تم تفعيل سيناريو Red Team محلياً. تم ربطه بمحرك التقييم لأن '
                'قناة الحقن المنفصلة لا تُعاد دائماً إلى مسار Telemetry.'
            ),
        }

    # ------------------------------------------------------------------
    def _tick_decision(self, prediction):
        now = time.time()

        # 1) A pending decision timed out -> fire the default automatically.
        if self.pending_decision and now >= self.pending_decision['deadline']:
            self._resolve(self.pending_decision['attack_type'],
                          option_id=None, auto=True)
            return

        # 2) A pending decision is still open -> leave it alone.
        if self.pending_decision:
            return

        attack_type = prediction.get('attack_type')
        if not prediction.get('attack_detected') or attack_type is None:
            return

        # 3) Cooldown: don't reopen a decision for a type just resolved.
        last = self._last_resolved.get(attack_type, 0)
        if now - last < DECISION_COOLDOWN_SECONDS:
            return

        cm = self._get_countermeasures()
        if cm is None:
            return
        options = cm.options_public(attack_type)
        if not options:
            return

        self.pending_decision = {
            'attack_type': attack_type,
            'attack_type_ar': prediction.get('attack_type_ar'),
            'source': prediction.get('source'),
            'reason': prediction.get('reason'),
            'confidence': prediction.get('confidence'),
            'options': options,
            'created_at': now,
            'deadline': now + DECISION_TIMEOUT_SECONDS,
        }

    def _resolve(self, attack_type, option_id, auto):
        cm = self._get_countermeasures()
        if cm is None:
            self.pending_decision = None
            return {'error': 'no active drone connection yet'}

        result = cm.respond_to(attack_type, option_id=option_id)
        result['auto'] = auto
        result['attack_type'] = attack_type
        self.countermeasure_log.append(result)
        self._last_resolved[attack_type] = time.time()
        self.pending_decision = None
        return result

    # ------------------------------------------------------------------
    def resolve_manual(self, option_id):
        with self._lock:
            if not self.pending_decision:
                return {'error': 'no pending decision'}, 400
            attack_type = self.pending_decision['attack_type']
            valid_ids = {o['id'] for o in self.pending_decision['options']}
            if option_id not in valid_ids:
                return {'error': 'invalid option'}, 400
            result = self._resolve(attack_type, option_id=option_id, auto=False)
            return result, 200

    def snapshot(self):
        with self._lock:
            pending = None
            if self.pending_decision:
                pending = dict(self.pending_decision)
                pending['remaining_seconds'] = max(0, round(pending['deadline'] - time.time(), 1))
            return {
                'telemetry': dict(self.latest_telemetry),
                'prediction': dict(self.latest_prediction),
                'countermeasure_log': list(self.countermeasure_log[-15:]),
                'pending_decision': pending,
            }


engine = DecisionEngine(reader, ai_engine, attack_manager)


# ---------------------------------------------------------------------
@app.route('/')
def dashboard():
    return render_template('dashboard.html')


@app.route('/attack-console')
def attack_console():
    return render_template('attack_console.html')


@app.route('/api/status')
def status():
    snap = engine.snapshot()
    return jsonify({
        'connected': reader.connected,
        'telemetry': snap['telemetry'],
        'prediction': snap['prediction'],
        'ai_ready': ai_engine.is_ready(),
        'ai_multiclass': ai_engine.is_multiclass,
        'protocol_layer_ready': ai_engine.protocol_model is not None,
        'active_attacks': attack_manager.active_names(),
        'attack_status': attack_manager.status_detail(),
        'countermeasure_log': snap['countermeasure_log'],
        'pending_decision': snap['pending_decision'],
    })


@app.route('/stream')
def stream():
    def event_stream():
        while True:
            snap = engine.snapshot()
            payload = {
                'connected': reader.connected,
                'telemetry': snap['telemetry'],
                'prediction': snap['prediction'],
                'active_attacks': attack_manager.active_names(),
                'countermeasure_log': snap['countermeasure_log'],
                'pending_decision': snap['pending_decision'],
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(SSE_INTERVAL_SECONDS)

    return Response(event_stream(), mimetype='text/event-stream')


@app.route('/api/attack/<attack_name>/start', methods=['POST'])
def start_attack(attack_name):
    result, code = attack_manager.start(attack_name)
    return jsonify(result), code


@app.route('/api/attack/<attack_name>/stop', methods=['POST'])
def stop_attack(attack_name):
    result, code = attack_manager.stop(attack_name)
    return jsonify(result), code


@app.route('/api/decision/<option_id>', methods=['POST'])
def resolve_decision(option_id):
    """Operator picks a manual response before the default fires automatically."""
    result, code = engine.resolve_manual(option_id)
    return jsonify(result), code


# ---------------------------------------------------------------------
if __name__ == '__main__':
    reader.start()
    engine.start()
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG, threaded=True)
