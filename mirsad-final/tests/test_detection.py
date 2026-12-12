"""Unit tests for the parts that don't need SITL.

Run from the project root:
    python -m unittest discover -s tests
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rule_engine import RuleEngine          # noqa: E402
from ai_engine import AIEngine              # noqa: E402
from app import DecisionEngine              # noqa: E402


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
        self.assertTrue(self.engine._predict_protocol(flood)['attack_detected'])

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


if __name__ == '__main__':
    unittest.main()
