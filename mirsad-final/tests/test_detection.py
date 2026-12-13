"""Unit tests for the parts that don't need SITL.

Run from the project root:
    python -m unittest discover -s tests
"""

import math
import os
import pickle
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_module                                      # noqa: E402
from ai_engine import AIEngine, PROTOCOL_CLASS_NAMES          # noqa: E402
from app import DecisionEngine                                # noqa: E402
from countermeasures import MirsadCountermeasures             # noqa: E402
from derived_features import (                                # noqa: E402
    EXCLUDED_FEATURES,
    LAYER1_FEATURES,
    add_derived_columns,
    add_derived_features,
)
from ingest_all import handle_npy                             # noqa: E402
from mavlink_reader import MavlinkReader                      # noqa: E402
from replay_reader import ReplayReader                        # noqa: E402
from rule_engine import RuleEngine, dt_ok                     # noqa: E402


BASE_TELEMETRY = {
    'mode': 'AUTO',
    'armed': True,
    'relative_alt': 50.0,
    'altitude': 120.0,
    'radio_rssi': 200,
    'radio_noise': 30,
    'param_wpnav_speed': 500.0,
    'param_fence_enable': 1.0,
    'param_fs_thr_enable': 1.0,
}


class RuleEngineTests(unittest.TestCase):
    def test_normal_flight_is_quiet(self):
        result = RuleEngine().evaluate(dict(BASE_TELEMETRY))
        self.assertFalse(result['rule_detected'])

    def test_parameter_tampering(self):
        rules = RuleEngine()
        result = rules.evaluate({**BASE_TELEMETRY, 'param_wpnav_speed': 2000.0})
        self.assertTrue(result['rule_detected'])
        self.assertEqual(result['rule_attack_type'], 'parameter_tampering')

    def test_geofence_disabled_counts_as_tampering(self):
        rules = RuleEngine()
        result = rules.evaluate({**BASE_TELEMETRY, 'param_fence_enable': 0.0})
        self.assertEqual(result['rule_attack_type'], 'parameter_tampering')

    def test_jamming_needs_a_streak(self):
        rules = RuleEngine()
        bad = {**BASE_TELEMETRY, 'radio_rssi': 10, 'radio_noise': 200}
        self.assertFalse(rules.evaluate(bad)['rule_detected'])
        self.assertFalse(rules.evaluate(bad)['rule_detected'])
        self.assertTrue(rules.evaluate(bad)['rule_detected'])

    def test_command_injection_while_airborne(self):
        rules = RuleEngine()
        rules.evaluate(dict(BASE_TELEMETRY))
        result = rules.evaluate({**BASE_TELEMETRY, 'mode': 'LAND'})
        self.assertEqual(result['rule_attack_type'], 'command_injection')

    def test_land_on_the_ground_is_not_command_injection(self):
        """Regression: relative altitude 0 used to fall back to absolute
        altitude, so a LAND on the ground looked like an injected command."""
        rules = RuleEngine()
        rules.evaluate({**BASE_TELEMETRY, 'relative_alt': 0.0})
        result = rules.evaluate({**BASE_TELEMETRY, 'mode': 'LAND', 'relative_alt': 0.0})
        self.assertFalse(result['rule_detected'])


class GNSSConsistencyRuleTests(unittest.TestCase):
    def test_normal_flight_motion_is_quiet(self):
        rules = RuleEngine()
        # ~10 m/s north across 1-second steps
        for i in range(5):
            res = rules.evaluate({
                **BASE_TELEMETRY,
                'latitude_deg': 30.0444 + i * 0.00009,
                'longitude_deg': 31.2357,
                'groundspeed': 10.0,
                'ekf_pos_horiz_variance': 0.1,
                'timestamp': 100.0 + i,
            })
            self.assertFalse(res['rule_detected'])

    def test_impossible_position_jump_triggers_spoofing(self):
        rules = RuleEngine()
        rules.evaluate({
            **BASE_TELEMETRY,
            'latitude_deg': 30.0444,
            'longitude_deg': 31.2357,
            'groundspeed': 8.0,
            'timestamp': 100.0,
        })
        # Jump ~1113 m in 1.0 s while groundspeed is 8 m/s
        res = rules.evaluate({
            **BASE_TELEMETRY,
            'latitude_deg': 30.0544,
            'longitude_deg': 31.2357,
            'groundspeed': 8.0,
            'timestamp': 101.0,
        })
        self.assertTrue(res['rule_detected'])
        self.assertEqual(res['rule_attack_type'], 'gps_spoofing')
        self.assertAlmostEqual(res['rule_confidence'], 0.8)

    def test_small_gps_jitter_below_30m_is_ignored(self):
        rules = RuleEngine()
        rules.evaluate({
            **BASE_TELEMETRY,
            'latitude_deg': 30.0444,
            'longitude_deg': 31.2357,
            'groundspeed': 0.0,
            'timestamp': 100.0,
        })
        # ~11 m step in 0.1 s (high implied speed, but < 30 m minimum)
        res = rules.evaluate({
            **BASE_TELEMETRY,
            'latitude_deg': 30.0445,
            'longitude_deg': 31.2357,
            'groundspeed': 0.0,
            'timestamp': 100.1,
        })
        self.assertFalse(res['rule_detected'])

    def test_duplicate_timestamp_does_not_overwrite_fix(self):
        self.assertTrue(dt_ok(None, 10.0))
        self.assertFalse(dt_ok((30.0, 31.0, 10.0), 10.0))
        self.assertTrue(dt_ok((30.0, 31.0, 10.0), 10.5))

    def test_ekf_variance_streak_and_combined_confidence(self):
        rules = RuleEngine()
        for i in range(2):
            res = rules.evaluate({**BASE_TELEMETRY, 'ekf_pos_horiz_variance': 0.95, 'timestamp': 10.0 + i})
            self.assertFalse(res['rule_detected'])
        # Drop below threshold resets streak
        self.assertFalse(rules.evaluate({**BASE_TELEMETRY, 'ekf_pos_horiz_variance': 0.2, 'timestamp': 12.0})['rule_detected'])
        # 3 consecutive reads above 0.8 fire
        for i in range(2):
            self.assertFalse(rules.evaluate({**BASE_TELEMETRY, 'ekf_pos_horiz_variance': 1.1, 'timestamp': 13.0 + i})['rule_detected'])
        res3 = rules.evaluate({**BASE_TELEMETRY, 'ekf_pos_horiz_variance': 1.1, 'timestamp': 15.0})
        self.assertTrue(res3['rule_detected'])
        self.assertEqual(res3['rule_attack_type'], 'gps_spoofing')
        self.assertAlmostEqual(res3['rule_confidence'], 0.8)

        # Now combine jump + EKF streak -> confidence 0.9
        rules.evaluate({**BASE_TELEMETRY, 'latitude_deg': 30.0, 'longitude_deg': 31.0, 'groundspeed': 5.0,
                        'ekf_pos_horiz_variance': 1.2, 'timestamp': 20.0})
        both = rules.evaluate({**BASE_TELEMETRY, 'latitude_deg': 30.01, 'longitude_deg': 31.0, 'groundspeed': 5.0,
                               'ekf_pos_horiz_variance': 1.2, 'timestamp': 21.0})
        self.assertTrue(both['rule_detected'])
        self.assertAlmostEqual(both['rule_confidence'], 0.9)


class CommandInjectionFalseAlarmTests(unittest.TestCase):
    def test_operator_commanded_rtl_is_suppressed(self):
        rules = RuleEngine()
        rules.evaluate({**BASE_TELEMETRY, 'timestamp': 100.0})
        res = rules.evaluate({
            **BASE_TELEMETRY,
            'mode': 'RTL',
            'timestamp': 102.0,
            'operator_commanded_mode': 'RTL',
            'operator_command_ts': 101.0,
            'last_cmd_src_sysid': 255,
            'last_cmd_ts': 101.0,
        })
        self.assertFalse(res['rule_detected'])

    def test_autopilot_failsafe_and_low_battery_are_suppressed(self):
        rules = RuleEngine()
        rules.evaluate({**BASE_TELEMETRY, 'timestamp': 100.0})
        res = rules.evaluate({
            **BASE_TELEMETRY,
            'mode': 'RTL',
            'timestamp': 101.0,
            'failsafe_active': True,
            'last_failsafe_ts': 100.5,
        })
        self.assertFalse(res['rule_detected'])

        rules2 = RuleEngine()
        rules2.evaluate({**BASE_TELEMETRY, 'timestamp': 100.0})
        res2 = rules2.evaluate({
            **BASE_TELEMETRY,
            'mode': 'LAND',
            'timestamp': 101.0,
            'battery_remaining': 10.0,
        })
        self.assertFalse(res2['rule_detected'])

    def test_untrusted_sysid_fires_even_if_failsafe_active(self):
        rules = RuleEngine()
        rules.evaluate({**BASE_TELEMETRY, 'timestamp': 100.0})
        res = rules.evaluate({
            **BASE_TELEMETRY,
            'mode': 'LAND',
            'timestamp': 101.0,
            'failsafe_active': True,
            'last_cmd_src_sysid': 99,
            'last_cmd_ts': 100.8,
        })
        self.assertTrue(res['rule_detected'])
        self.assertEqual(res['rule_attack_type'], 'command_injection')
        self.assertIn('99', res['rule_reason'])
        self.assertAlmostEqual(res['rule_confidence'], 0.9)

    def test_mavlink_reader_tracks_statustext_and_trusted_commands(self):
        reader = MavlinkReader()
        statustext = SimpleNamespace(text='Battery Failsafe: RTL')
        reader._handle_message('STATUSTEXT', statustext)
        snap = reader.get_telemetry()
        self.assertTrue(snap['failsafe_active'])

        cmd_trusted = SimpleNamespace(command=20, param2=0, get_srcSystem=lambda: 255)
        reader._handle_message('COMMAND_LONG', cmd_trusted)
        snap = reader.get_telemetry()
        self.assertEqual(snap['operator_commanded_mode'], 'RTL')
        self.assertEqual(snap['last_cmd_src_sysid'], 255)


class DerivedFeaturesTests(unittest.TestCase):
    def test_excluded_features_not_in_layer1(self):
        for col in EXCLUDED_FEATURES:
            self.assertNotIn(col, LAYER1_FEATURES)

    def test_add_derived_features_math_and_dataframe_parity(self):
        row = {
            'velocity': 12.0,
            'velocity_east': 3.0,
            'velocity_north': 4.0,
            'velocity_up': -1.5,
            'linear_acceleration_x': 1.0,
            'linear_acceleration_y': 2.0,
            'linear_acceleration_z': 2.0,
            'angular_velocity_x': 0.3,
            'angular_velocity_y': 0.4,
            'angular_velocity_z': 0.0,
            'latitude_deg': 47.4,
        }
        derived = add_derived_features(row)
        self.assertAlmostEqual(derived['horizontal_speed'], 5.0)
        self.assertAlmostEqual(derived['linear_acceleration_norm'], 3.0)
        self.assertAlmostEqual(derived['angular_velocity_norm'], 0.5)
        self.assertAlmostEqual(derived['velocity'], 12.0)
        self.assertAlmostEqual(derived['velocity_up'], -1.5)

        df = add_derived_columns(pd.DataFrame([row]))
        for f in LAYER1_FEATURES:
            self.assertAlmostEqual(float(df[f].iloc[0]), derived[f], places=6)

        bad = add_derived_features({'velocity': None, 'linear_acceleration_x': float('nan'),
                                    'angular_velocity_z': 'bad'})
        for f in LAYER1_FEATURES:
            self.assertTrue(math.isfinite(bad[f]))
            self.assertEqual(bad[f], 0.0)


class StubCountermeasures:
    def __init__(self):
        self.calls = []

    def options_public(self, attack_type):
        return [{'id': 'default', 'label': 'Default', 'default': True},
                {'id': 'other', 'label': 'Other', 'default': False}]

    def respond_to(self, attack_type, option_id=None):
        self.calls.append((attack_type, option_id))
        return {'action': f'{attack_type}:{option_id}', 'detail': 'stub', 'success': True}


class DecisionEngineTests(unittest.TestCase):
    def setUp(self):
        from app import reader, ai_engine, attack_manager
        self.engine = DecisionEngine(reader, ai_engine, attack_manager)
        self.engine.countermeasures = StubCountermeasures()
        self.prediction = {
            'attack_detected': True,
            'attack_type': 'parameter_tampering',
            'attack_type_label': 'PARAMETER TAMPERING',
            'confidence': 0.95,
            'source': 'rule',
            'reason': 'test',
        }

    def test_window_opens_once(self):
        self.engine._tick_decision(self.prediction)
        self.assertIsNotNone(self.engine.pending_decision)
        deadline = self.engine.pending_decision['deadline']
        self.assertGreater(deadline, time.time())

    def test_timeout_returns_the_default_action(self):
        self.engine._tick_decision(self.prediction)
        self.engine.pending_decision['deadline'] = time.time() - 1
        action = self.engine._tick_decision(self.prediction)
        self.assertEqual(action, {'attack_type': 'parameter_tampering',
                                  'option_id': None, 'auto': True})
        self.assertIsNone(self.engine.pending_decision)

    def test_cooldown_blocks_a_second_window(self):
        self.engine._tick_decision(self.prediction)
        self.engine.pending_decision['deadline'] = time.time() - 1
        self.engine._tick_decision(self.prediction)
        self.engine._tick_decision(self.prediction)
        self.assertIsNone(self.engine.pending_decision)

    def test_manual_choice(self):
        self.engine._tick_decision(self.prediction)
        result, code = self.engine.resolve_manual('other')
        self.assertEqual(code, 200)
        self.assertEqual(result['action'], 'parameter_tampering:other')
        self.assertFalse(result['auto'])

    def test_unknown_option_is_rejected(self):
        self.engine._tick_decision(self.prediction)
        result, code = self.engine.resolve_manual('not-an-option')
        self.assertEqual(code, 400)

    def test_nothing_pending_is_rejected(self):
        result, code = self.engine.resolve_manual('default')
        self.assertEqual(code, 400)

    def test_attack_console_bridge_is_honestly_labelled(self):
        mgr = SimpleNamespace(connected_names=lambda: ['signal_jamming'])
        de = DecisionEngine(SimpleNamespace(), app_module.ai_engine, mgr)
        res = de._apply_attack_console_signal({'attack_detected': False})
        self.assertTrue(res['attack_detected'])
        self.assertTrue(res['bridge_only'])
        self.assertIsNone(res['confidence'])
        self.assertEqual(res['source'], 'attack_console')


class ProtocolGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = AIEngine()

    def test_flood_has_to_be_confirmed(self):
        if self.engine.protocol_model is None:
            self.skipTest('no protocol model in this checkout')
        self.engine._protocol_candidate = None
        self.engine._protocol_streak = 0
        flood = [0] * 50
        self.assertFalse(self.engine._predict_protocol(flood)['attack_detected'])
        self.assertFalse(self.engine._predict_protocol(flood)['attack_detected'])
        res = self.engine._predict_protocol(flood)
        self.assertTrue(res['attack_detected'])
        self.assertEqual(res['attack_type'], 'mavlink_flooding')

    def test_normal_traffic_is_not_a_flood(self):
        if self.engine.protocol_model is None:
            self.skipTest('no protocol model in this checkout')
        normal = [0, 1, 24, 30, 33, 74, 109, 26, 32, 36] * 5
        result = self.engine._predict_protocol(normal)
        self.assertFalse(result['attack_detected'])
        self.assertIn(result['status'], ('not_flood_like', 'low_confidence'))

    def test_unfamiliar_ids_are_ignored(self):
        if self.engine.protocol_model is None:
            self.skipTest('no protocol model in this checkout')
        unknown = [109, 109, 65, 65, 29, 29, 200, 200, 201, 201] * 5
        result = self.engine._predict_protocol(unknown)
        self.assertFalse(result['attack_detected'])
        self.assertEqual(result['status'], 'unfamiliar_traffic')

    def test_short_window_waits(self):
        if self.engine.protocol_model is None:
            self.skipTest('no protocol model in this checkout')
        result = self.engine._predict_protocol([0, 1, 2])
        self.assertEqual(result['status'], 'warming_up')

    def test_legacy_protocol_class_2_maps_to_mavlink_flooding(self):
        self.assertEqual(PROTOCOL_CLASS_NAMES[2], 'mavlink_flooding')

        class LegacyMockModel:
            def predict(self, x):
                return np.array([2])

            def predict_proba(self, x):
                return np.array([[0.05, 0.95]])

        eng = AIEngine(model_path='__nonexistent__.pkl', protocol_model_path='__nonexistent__.pkl')
        eng.protocol_model = LegacyMockModel()
        flood = [0] * 50
        for _ in range(3):
            res = eng._predict_protocol(flood)
        self.assertTrue(res['attack_detected'])
        self.assertEqual(res['attack_type'], 'mavlink_flooding')


class _FakeMavConn:
    def __init__(self):
        self.target_system = 1
        self.target_component = 1
        self.params = []
        self.cmds = []
        self.modes = []
        self.signing_calls = []
        self.local_signing = []
        self.mav = SimpleNamespace(
            param_set_send=lambda ts, tc, name, val, ptype: self.params.append((name.decode(), val)),
            command_long_send=lambda ts, tc, cmd, *args: self.cmds.append(int(cmd)),
            setup_signing_send=lambda ts, tc, key_list, ts_10us: self.signing_calls.append((bytes(key_list), ts_10us)),
        )

    def set_mode(self, mode):
        self.modes.append(mode)

    def setup_signing(self, key, sign_outgoing=True):
        self.local_signing.append((key, sign_outgoing))


class CountermeasuresTests(unittest.TestCase):
    def test_mavlink_flooding_options_and_execution(self):
        conn = _FakeMavConn()
        sent_modes = []
        cm = MirsadCountermeasures(conn, on_command_sent=sent_modes.append)
        opts = cm.options_public('mavlink_flooding')
        self.assertEqual([o['id'] for o in opts], ['jamming_loiter_lock', 'jamming_rtl', 'monitor_only'])
        res = cm.respond_to('mavlink_flooding')
        self.assertTrue(res['success'])
        self.assertEqual(conn.modes, ['LOITER'])
        self.assertEqual(sent_modes, ['LOITER'])

    def test_honest_gcs_lock_and_real_mavlink2_signing(self):
        conn = _FakeMavConn()
        cm = MirsadCountermeasures(conn)
        opts = cm.options_public('command_injection')
        lock_opt = next(o for o in opts if o['id'] == 'cmd_lock_to_gcs')
        self.assertEqual(lock_opt['label'], 'Accept commands only from the GCS system ID')
        self.assertIn('cmd_enable_signing', [o['id'] for o in opts])

        lock_res = cm.respond_to('command_injection', 'cmd_lock_to_gcs')
        self.assertTrue(lock_res['success'])
        self.assertIn(('MAV_OPTIONS', 1.0), conn.params)

        fixed_key = bytes(range(32))
        sign_res = cm.cmd_enable_signing(secret_key=fixed_key)
        self.assertTrue(sign_res['success'])
        self.assertEqual(len(conn.signing_calls), 1)
        self.assertEqual(conn.signing_calls[0][0], fixed_key)
        self.assertEqual(conn.local_signing, [(fixed_key, True)])
        self.assertNotIn(fixed_key.hex(), sign_res['detail'])


class SecurityTests(unittest.TestCase):
    def test_handle_npy_rejects_pickled_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            npy_path = os.path.join(tmp, 'evil.npy')
            with open(npy_path, 'wb') as fh:
                np.save(fh, np.array([{'payload': 'pickled'}], dtype=object), allow_pickle=True)
            manifest = []
            handle_npy(npy_path, 'mavlink_flooding', dry_run=False, manifest=manifest)
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0][2], 'ERROR')


class ReplayModeTests(unittest.TestCase):
    def tearDown(self):
        if getattr(app_module.reader, 'is_replay', False):
            app_module.reader.stop()

    def test_replay_triggers_real_detections_across_scenarios(self):
        replay = ReplayReader(speed=10.0, initial_scenario='normal')
        engine = AIEngine()

        # Normal scenario stays quiet over multiple ticks
        for _ in range(4):
            replay.step_once()
            pred = engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        self.assertFalse(pred['attack_detected'])

        # GPS spoofing triggers genuine Layer 3 GNSS rule
        replay.set_scenario('gps_spoofing')
        for _ in range(4):
            replay.step_once()
            pred = engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        self.assertTrue(pred['attack_detected'])
        self.assertEqual(pred['attack_type'], 'gps_spoofing')
        self.assertEqual(pred['source'], 'rule')

        # MAVLink flooding triggers genuine Layer 4 protocol model
        replay.set_scenario('mavlink_flooding')
        for _ in range(5):
            replay.step_once()
            pred = engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        self.assertTrue(pred['attack_detected'])
        self.assertEqual(pred['attack_type'], 'mavlink_flooding')
        self.assertEqual(pred['source'], 'protocol_ml')

        # Parameter tampering triggers genuine Layer 3 rule and resolves when reverted
        replay.set_scenario('parameter_tampering')
        replay.step_once()
        pred = engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        self.assertTrue(pred['attack_detected'])
        self.assertEqual(pred['attack_type'], 'parameter_tampering')
        cm = MirsadCountermeasures(replay.connection, on_command_sent=replay.record_operator_command)
        self.assertTrue(cm.respond_to('parameter_tampering', 'param_watchdog_revert')['success'])

        # Command injection triggers Layer 3 rule
        replay.set_scenario('command_injection')
        replay.step_once()
        engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        replay.step_once()
        pred = engine.predict(replay.get_telemetry(), replay.get_msg_id_window())
        self.assertTrue(pred['attack_detected'])
        self.assertEqual(pred['attack_type'], 'command_injection')
        self.assertEqual(pred['source'], 'rule')

    def test_flask_replay_routes(self):
        orig_reader = app_module.reader
        try:
            app_module.configure_replay(speed=5.0, scenario='normal')
            client = app_module.app.test_client()
            self.assertEqual(client.get('/').status_code, 200)
            self.assertEqual(client.get('/attack-console').status_code, 200)
            st = client.get('/api/status').get_json()
            self.assertTrue(st['replay_mode'])
            self.assertEqual(st['replay_scenario'], 'normal')

            r = client.post('/api/replay/scenario/gps_spoofing')
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.get_json()['scenario'], 'gps_spoofing')

            r2 = client.post('/api/attack/mavlink_flooding/start')
            self.assertEqual(r2.status_code, 200)

            r3 = client.post('/api/operator/mode-intent', json={'mode': 'RTL'})
            self.assertEqual(r3.status_code, 200)
            self.assertEqual(client.post('/api/operator/mode-intent', json={'mode': 'INVALID'}).status_code, 400)
        finally:
            if getattr(app_module.reader, 'is_replay', False):
                app_module.reader.stop()
            app_module.reader = orig_reader
            app_module.engine.reader = orig_reader


if __name__ == '__main__':
    unittest.main()
