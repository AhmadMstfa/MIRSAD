"""Flask entry point.

Wires live telemetry (mavlink_reader), the detection layers (ai_engine), the
Red Team console (attack_manager) and the decision engine together, and
streams the result to the dashboard over SSE.

Run:
    1. ArduPilot SITL up.
    2. In MAVProxy: output add 127.0.0.1:14551
    3. pip install -r requirements.txt
    4. python app.py
    5. http://127.0.0.1:5000
"""

import json
import threading
import time

from flask import Flask, Response, jsonify, render_template

from mavlink_reader import MavlinkReader
from attack_manager import AttackManager
from countermeasures import MirsadCountermeasures
from ai_engine import AIEngine, ATTACK_TYPE_LABELS
from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SSE_INTERVAL_SECONDS,
    DECISION_TIMEOUT_SECONDS, DECISION_COOLDOWN_SECONDS,
)

app = Flask(__name__)

reader = MavlinkReader()
attack_manager = AttackManager()
ai_engine = AIEngine()

# Keep the in-memory response history bounded; the dashboard only shows the
# last few anyway.
MAX_COUNTERMEASURE_LOG = 200


class DecisionEngine:
    """Owns detect -> decide -> respond.

    One instance for the whole app, so two open dashboard tabs can't fire the
    same countermeasure twice.
    """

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
        self._last_resolved = {}       # attack_type -> timestamp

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
                due = self._tick_decision(prediction)

            # MAVLink sends happen outside the lock: a response can block for a
            # few hundred milliseconds and the dashboard should keep updating.
            if due:
                self._execute(due['attack_type'], due['option_id'], due['auto'])

            time.sleep(SSE_INTERVAL_SECONDS)

    def _apply_attack_console_signal(self, prediction):
        """Let the Red Team console show up on the Blue Team dashboard.

        The console injects on its own connection. MAVProxy's `output add` is
        one-way, so those packets don't necessarily come back on the telemetry
        stream and the detector would see nothing. This only covers scenarios
        started from this console, and only once the attack thread is actually
        connected; a real detection always wins.
        """
        if prediction.get('attack_detected'):
            return prediction

        active = self.attack_manager.connected_names()
        if not active:
            return prediction

        attack_type = active[0]
        return {
            'attack_detected': True,
            'attack_type': attack_type,
            'attack_type_label': ATTACK_TYPE_LABELS.get(attack_type, attack_type),
            'confidence': 1.0,
            'source': 'attack_console',
            'reason': (
                'Local Red Team scenario running on the injection channel. '
                'Injected traffic does not always return on the telemetry path, '
                'so the console signal is shown here.'
            ),
        }

    # ------------------------------------------------------------------
    def _tick_decision(self, prediction):
        """Advance the decision state machine. Returns an action to run, if any."""
        now = time.time()

        # A window ran out: fire its default.
        if self.pending_decision and now >= self.pending_decision['deadline']:
            action = {'attack_type': self.pending_decision['attack_type'],
                      'option_id': None, 'auto': True}
            self.pending_decision = None
            self._last_resolved[action['attack_type']] = now
            return action

        if self.pending_decision:
            return None

        attack_type = prediction.get('attack_type')
        if not prediction.get('attack_detected') or attack_type is None:
            return None

        # Cooldown, so a sustained attack doesn't reopen the window every cycle.
        if now - self._last_resolved.get(attack_type, 0) < DECISION_COOLDOWN_SECONDS:
            return None

        cm = self._get_countermeasures()
        if cm is None:
            return None
        options = cm.options_public(attack_type)
        if not options:
            return None

        self.pending_decision = {
            'attack_type': attack_type,
            'attack_type_label': prediction.get('attack_type_label'),
            'source': prediction.get('source'),
            'reason': prediction.get('reason'),
            'confidence': prediction.get('confidence'),
            'options': options,
            'created_at': now,
            'deadline': now + DECISION_TIMEOUT_SECONDS,
        }
        return None

    def _execute(self, attack_type, option_id, auto):
        cm = self._get_countermeasures()
        if cm is None:
            return {'error': 'no vehicle connection yet', 'attack_type': attack_type}

        result = cm.respond_to(attack_type, option_id=option_id)
        result['auto'] = auto
        result['attack_type'] = attack_type
        with self._lock:
            self.countermeasure_log.append(result)
            del self.countermeasure_log[:-MAX_COUNTERMEASURE_LOG]
            self._last_resolved[attack_type] = time.time()
        return result

    def resolve_manual(self, option_id):
        with self._lock:
            if not self.pending_decision:
                return {'error': 'no pending decision'}, 400
            attack_type = self.pending_decision['attack_type']
            valid_ids = {o['id'] for o in self.pending_decision['options']}
            if option_id not in valid_ids:
                return {'error': 'invalid option'}, 400
            self.pending_decision = None

        return self._execute(attack_type, option_id=option_id, auto=False), 200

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
                'countermeasure_count': len(self.countermeasure_log),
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
        'protocol_layer_status': ai_engine.last_protocol_status,
        'layers': ai_engine.layer_status(),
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
                'countermeasure_count': snap['countermeasure_count'],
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
    """The operator picked a response before the default fired."""
    result, code = engine.resolve_manual(option_id)
    return jsonify(result), code


# ---------------------------------------------------------------------
if __name__ == '__main__':
    reader.start()
    engine.start()
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG, threaded=True)
