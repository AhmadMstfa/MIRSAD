"""Layer 3: rule checks on raw telemetry.

The ML layers only see the IMU/GPS feature set. This module looks at fields
they never get: radio link quality, flight mode, and the safety parameters
that matter in flight. It needs no training data, which is why it is the only
layer covering parameter tampering today.

Rule of thumb used here: nothing fires on a single reading unless that reading
is unambiguous on its own (a dangerous parameter change is). Everything else
needs a short streak, so noise doesn't turn into an alarm.
"""

import time

try:
    from config import (
        RULE_JAMMING_RSSI_THRESHOLD, RULE_JAMMING_NOISE_THRESHOLD,
        RULE_JAMMING_CONSECUTIVE_HITS, RULE_PARAM_WPNAV_SPEED_MAX,
        RULE_PARAM_FENCE_ENABLE_SAFE, RULE_PARAM_FS_THR_ENABLE_SAFE,
        RULE_CMD_INJECTION_SAFE_MODES, RULE_CMD_INJECTION_MIN_ALT,
    )
except ImportError:
    RULE_JAMMING_RSSI_THRESHOLD = 40
    RULE_JAMMING_NOISE_THRESHOLD = 120
    RULE_JAMMING_CONSECUTIVE_HITS = 3
    RULE_PARAM_WPNAV_SPEED_MAX = 1000.0
    RULE_PARAM_FENCE_ENABLE_SAFE = 1.0
    RULE_PARAM_FS_THR_ENABLE_SAFE = 1.0
    RULE_CMD_INJECTION_SAFE_MODES = ('GUIDED', 'AUTO', 'LOITER', 'STABILIZE', 'ALT_HOLD', 'POSHOLD')
    RULE_CMD_INJECTION_MIN_ALT = 3.0


class RuleEngine:
    def __init__(self):
        self._jamming_streak = 0
        self._last_mode = None
        self._cmd_injection_flagged_at = 0.0
        self._cmd_injection_cooldown = 8.0  # seconds before the same event can flag again

    def evaluate(self, telemetry: dict) -> dict:
        """Run every rule and return the strongest hit, if any."""
        hits = []

        for check in (self._check_jamming,
                      self._check_parameter_tampering,
                      self._check_command_injection):
            hit = check(telemetry)
            if hit:
                hits.append(hit)

        if not hits:
            return {'rule_detected': False, 'rule_attack_type': None,
                    'rule_reason': None, 'rule_confidence': 0.0}

        best = max(hits, key=lambda h: h['confidence'])
        return {
            'rule_detected': True,
            'rule_attack_type': best['attack_type'],
            'rule_reason': best['reason'],
            'rule_confidence': best['confidence'],
        }

    # ------------------------------------------------------------------
    def _check_jamming(self, t):
        rssi = t.get('radio_rssi', 0)
        noise = t.get('radio_noise', 0)
        weak_signal = 0 < rssi < RULE_JAMMING_RSSI_THRESHOLD
        high_noise = noise > RULE_JAMMING_NOISE_THRESHOLD

        if weak_signal and high_noise:
            self._jamming_streak += 1
        else:
            self._jamming_streak = 0

        if self._jamming_streak >= RULE_JAMMING_CONSECUTIVE_HITS:
            return {
                'attack_type': 'signal_jamming',
                'confidence': 0.9,
                'reason': f'RSSI {rssi:.0f} below {RULE_JAMMING_RSSI_THRESHOLD} and noise {noise:.0f} '
                          f'above {RULE_JAMMING_NOISE_THRESHOLD} for {self._jamming_streak} consecutive reads',
            }
        return None

    def _check_parameter_tampering(self, t):
        wpnav = t.get('param_wpnav_speed')
        fence = t.get('param_fence_enable')
        fs_thr = t.get('param_fs_thr_enable')

        reasons = []
        if wpnav is not None and wpnav > RULE_PARAM_WPNAV_SPEED_MAX:
            reasons.append(f'WPNAV_SPEED {wpnav:.0f} above safe limit {RULE_PARAM_WPNAV_SPEED_MAX:.0f}')
        if fence is not None and fence < RULE_PARAM_FENCE_ENABLE_SAFE:
            reasons.append('FENCE_ENABLE 0, geofence disabled')
        if fs_thr is not None and fs_thr < RULE_PARAM_FS_THR_ENABLE_SAFE:
            reasons.append('FS_THR_ENABLE 0, signal-loss failsafe disabled')

        if reasons:
            return {
                'attack_type': 'parameter_tampering',
                'confidence': 0.95,
                'reason': '; '.join(reasons),
            }
        return None

    def _check_command_injection(self, t):
        mode = t.get('mode', 'UNKNOWN')
        armed = t.get('armed', False)

        # Relative altitude only. Falling back to the absolute altitude here
        # meant a LAND on the ground (relative 0, absolute ~120 m) looked like
        # an injected command in flight.
        alt = t.get('relative_alt')
        alt = float(alt) if alt is not None else 0.0

        result = None
        if (self._last_mode in RULE_CMD_INJECTION_SAFE_MODES
                and mode in ('LAND', 'RTL')
                and armed and alt > RULE_CMD_INJECTION_MIN_ALT):
            now = time.time()
            if now - self._cmd_injection_flagged_at > self._cmd_injection_cooldown:
                self._cmd_injection_flagged_at = now
                result = {
                    'attack_type': 'command_injection',
                    'confidence': 0.85,
                    'reason': f'Mode change {self._last_mode} to {mode} while airborne '
                              f'at {alt:.1f} m',
                }

        self._last_mode = mode
        return result
