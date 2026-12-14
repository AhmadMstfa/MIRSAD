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

import argparse
import json
import os
import threading
import time

from flask import Flask, Response, jsonify, render_template, request

from mavlink_reader import MavlinkReader
from attack_manager import AttackManager
from countermeasures import MirsadCountermeasures
from ai_engine import AIEngine, ATTACK_TYPE_LABELS
from rule_engine import RuleEngine
from replay_reader import ReplayReader, REPLAY_SCENARIOS
from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SSE_INTERVAL_SECONDS,
    DECISION_TIMEOUT_SECONDS, DECISION_COOLDOWN_SECONDS,
)

app = Flask(__name__)

reader = (
    ReplayReader()
    if os.environ.get('MIRSAD_REPLAY', '').strip() in ('1', 'true', 'yes')
    else MavlinkReader()
)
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
            self.countermeasures = MirsadCountermeasures(
                self.reader.connection,
                on_command_sent=getattr(self.reader, 'record_operator_command', None),
            )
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
        connected; a real detection always wins. Marked explicitly as
        bridge_only with no synthetic confidence score.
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
            'confidence': None,
            'bridge_only': True,
            'source': 'attack_console',
            'reason': (
                'Local Red Team console bridge (demo only — not a live sensor or protocol detection). '
                'In SITL, GPS_INPUT requires GPS1_TYPE=14 and RF jamming is not visible on software telemetry.'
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
            self._last_resolved[attack_type] = time.time()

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


def _reset_detection_state():
    ai_engine.rule_engine = RuleEngine()
    ai_engine._ml_attack_candidate = None
    ai_engine._ml_attack_streak = 0
    ai_engine._protocol_candidate = None
    ai_engine._protocol_streak = 0
    with engine._lock:
        engine.pending_decision = None
        engine._last_resolved.clear()
        engine.latest_prediction = ai_engine._empty_result()


def configure_replay(speed=1.0, scenario='normal', csv_path=None, tlog_path=None):
    """Switch the running app to zero-SITL ReplayReader mode."""
    global reader
    if reader is not None and getattr(reader, 'is_replay', False):
        reader.stop()
    reader = ReplayReader(
        speed=speed,
        initial_scenario=scenario,
        csv_path=csv_path,
        tlog_path=tlog_path,
    )
    engine.reader = reader
    engine.countermeasures = None
    _reset_detection_state()
    return reader


def _replay_active_attacks():
    if not getattr(reader, 'is_replay', False):
        return attack_manager.active_names()
    sc = getattr(reader, 'scenario', 'normal')
    return [sc] if sc != 'normal' else []


def _replay_attack_status():
    if not getattr(reader, 'is_replay', False):
        return attack_manager.status_detail()
    sc = getattr(reader, 'scenario', 'normal')
    if sc == 'normal':
        return {}
    return {sc: {'state': 'RUNNING', 'error': None, 'connected': True, 'send_errors': 0}}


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
    is_replay = bool(getattr(reader, 'is_replay', False))
    return jsonify({
        'connected': reader.connected,
        'replay_mode': is_replay,
        'replay_scenario': getattr(reader, 'scenario', None) if is_replay else None,
        'telemetry': snap['telemetry'],
        'prediction': snap['prediction'],
        'ai_ready': ai_engine.is_ready(),
        'ai_multiclass': ai_engine.is_multiclass,
        'protocol_layer_ready': ai_engine.protocol_model is not None,
        'protocol_layer_status': ai_engine.last_protocol_status,
        'layers': ai_engine.layer_status(),
        'active_attacks': _replay_active_attacks(),
        'attack_status': _replay_attack_status(),
        'countermeasure_log': snap['countermeasure_log'],
        'pending_decision': snap['pending_decision'],
    })


@app.route('/stream')
def stream():
    def event_stream():
        while True:
            snap = engine.snapshot()
            is_replay = bool(getattr(reader, 'is_replay', False))
            payload = {
                'connected': reader.connected,
                'replay_mode': is_replay,
                'replay_scenario': getattr(reader, 'scenario', None) if is_replay else None,
                'telemetry': snap['telemetry'],
                'prediction': snap['prediction'],
                'active_attacks': _replay_active_attacks(),
                'countermeasure_log': snap['countermeasure_log'],
                'countermeasure_count': snap['countermeasure_count'],
                'pending_decision': snap['pending_decision'],
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(SSE_INTERVAL_SECONDS)

    return Response(event_stream(), mimetype='text/event-stream')


@app.route('/api/attack/<attack_name>/start', methods=['POST'])
def start_attack(attack_name):
    if getattr(reader, 'is_replay', False):
        _reset_detection_state()
        result, code = reader.set_scenario(attack_name)
        return jsonify(result), code
    result, code = attack_manager.start(attack_name)
    return jsonify(result), code


@app.route('/api/attack/<attack_name>/stop', methods=['POST'])
def stop_attack(attack_name):
    if getattr(reader, 'is_replay', False):
        _reset_detection_state()
        result, code = reader.set_scenario('normal')
        return jsonify(result), code
    result, code = attack_manager.stop(attack_name)
    return jsonify(result), code


@app.route('/api/replay/scenario/<scenario>', methods=['POST'])
def set_replay_scenario(scenario):
    """Switch the active recorded replay scenario without SITL."""
    if not getattr(reader, 'is_replay', False):
        return jsonify({'error': 'replay mode is not enabled (start with --replay)'}), 400
    _reset_detection_state()
    result, code = reader.set_scenario(scenario)
    return jsonify(result), code


@app.route('/api/operator/mode-intent', methods=['POST'])
def operator_mode_intent():
    """Register an authorised operator RTL/LAND/LOITER command."""
    body = request.get_json(silent=True) or {}
    mode = str(body.get('mode', '')).strip().upper()
    if mode not in ('RTL', 'LAND', 'LOITER'):
        return jsonify({'error': 'mode must be RTL, LAND or LOITER'}), 400
    if hasattr(reader, 'record_operator_command'):
        reader.record_operator_command(mode)
    return jsonify({'status': 'recorded', 'mode': mode}), 200


@app.route('/api/decision/<option_id>', methods=['POST'])
def resolve_decision(option_id):
    """The operator picked a response before the default fired."""
    result, code = engine.resolve_manual(option_id)
    return jsonify(result), code


def _test_mode_enabled():
    return os.environ.get('MIRSAD_TEST_MODE', '').strip() in ('1', 'true', 'yes')


@app.route('/api/test/reset', methods=['POST'])
def test_reset():
    """Reset detection, replay scenario, and logs for isolated E2E tests."""
    if not _test_mode_enabled():
        return jsonify({'error': 'test mode is disabled'}), 403
    attack_manager._attacks.clear()
    if getattr(reader, 'is_replay', False):
        reader.set_scenario('normal')
    _reset_detection_state()
    with engine._lock:
        engine.countermeasure_log.clear()
        if getattr(reader, 'is_replay', False):
            reader.step_once()
            engine.latest_telemetry = reader.get_telemetry()
    return jsonify({'status': 'reset'}), 200


@app.route('/api/test/unconnected-console-attack', methods=['POST'])
def test_unconnected_console_attack():
    """Register an unconnected console injector to verify clean-flight isolation."""
    if not _test_mode_enabled():
        return jsonify({'error': 'test mode is disabled'}), 403
    body = request.get_json(silent=True) or {}
    attack_name = str(body.get('attack', 'gps_spoofing'))

    class _UnconnectedAttack:
        state = 'CONNECTING'
        last_error = None
        connected = False
        send_errors = 0

        def is_running(self):
            return True

    attack_manager._attacks[attack_name] = _UnconnectedAttack()
    return jsonify({'status': 'registered_unconnected', 'attack': attack_name}), 200


# ---------------------------------------------------------------------
if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='MIRSAD UAV cyber-defence dashboard')
    parser.add_argument('--port', type=int, default=FLASK_PORT,
                        help=f'HTTP port to bind (default {FLASK_PORT})')
    parser.add_argument('--replay', action='store_true',
                        help='stream recorded telemetry and MAVLink captures without ArduPilot SITL')
    parser.add_argument('--replay-speed', type=float, default=1.0,
                        help='playback speed multiplier in replay mode (default 1.0)')
    parser.add_argument('--replay-scenario', default='normal', choices=REPLAY_SCENARIOS,
                        help='initial replay scenario (default normal)')
    parser.add_argument('--replay-csv', default=None, help='optional telemetry CSV for replay baseline')
    parser.add_argument('--replay-tlog', default=None, help='optional .tlog/.npy for replay normal traffic')
    args = parser.parse_args()

    if args.replay:
        configure_replay(
            speed=args.replay_speed,
            scenario=args.replay_scenario,
            csv_path=args.replay_csv,
            tlog_path=args.replay_tlog,
        )
        print(f"[app] REPLAY MODE active (scenario={args.replay_scenario}, speed={args.replay_speed}x)")

    reader.start()
    engine.start()
    app.run(host=FLASK_HOST, port=args.port, debug=FLASK_DEBUG, threaded=True)
