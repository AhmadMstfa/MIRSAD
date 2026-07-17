"""Second layer of the Mirsad detection stack (defense in depth):

    Layer 1 - Random Forest (ai_engine.py): learns from recorded IMU/GPS
              datasets. Very accurate but limited to the attack types it has
              actually been trained on (currently GPS spoofing + jamming).
    Layer 2 - Rule engine (here): direct threshold/signature checks on raw
              telemetry fields (RSSI, flight mode transitions, sensitive
              parameters) that are not part of the model's feature set.
              This layer covers the two scenarios without training data yet
              (command injection, parameter tampering) and also catches
              signal jamming from a different signal entirely (radio status,
              not IMU).
    Layer 3 - Anomaly model (ai_engine.py): IsolationForest trained only on
              normal flight, catching anything statistically unusual even
              outside the known scenarios.

Golden rule: no check here returns "detected" from a single reading unless
it is unambiguous (e.g. a dangerous parameter change) - this keeps false
positives low.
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
        self._cmd_injection_cooldown = 8.0  # seconds before allowing a new flag for the same event

    def evaluate(self, telemetry: dict) -> dict:
        """Return the strongest hit if more than one rule fires at once."""
        hits = []

        jamming_hit = self._check_jamming(telemetry)
        if jamming_hit:
            hits.append(jamming_hit)

        param_hit = self._check_parameter_tampering(telemetry)
        if param_hit:
            hits.append(param_hit)

        cmd_hit = self._check_command_injection(telemetry)
        if cmd_hit:
            hits.append(cmd_hit)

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
                'reason': f'RSSI={rssi:.0f} (<{RULE_JAMMING_RSSI_THRESHOLD}) '
                          f'مع Noise={noise:.0f} (>{RULE_JAMMING_NOISE_THRESHOLD}) '
                          f'لـ {self._jamming_streak} قراءات متتالية',
            }
        return None

    def _check_parameter_tampering(self, t):
        wpnav = t.get('param_wpnav_speed')
        fence = t.get('param_fence_enable')
        fs_thr = t.get('param_fs_thr_enable')

        reasons = []
        if wpnav is not None and wpnav > RULE_PARAM_WPNAV_SPEED_MAX:
            reasons.append(f'WPNAV_SPEED={wpnav:.0f} (أعلى من الحد الآمن {RULE_PARAM_WPNAV_SPEED_MAX:.0f})')
        if fence is not None and fence < RULE_PARAM_FENCE_ENABLE_SAFE:
            reasons.append('FENCE_ENABLE = 0 (تم تعطيل حدود الطيران الآمنة)')
        if fs_thr is not None and fs_thr < RULE_PARAM_FS_THR_ENABLE_SAFE:
            reasons.append('FS_THR_ENABLE = 0 (تم تعطيل Fail-safe فقد الإشارة)')

        if reasons:
            return {
                'attack_type': 'parameter_tampering',
                'confidence': 0.95,
                'reason': ' | '.join(reasons),
            }
        return None

    def _check_command_injection(self, t):
        mode = t.get('mode', 'UNKNOWN')
        alt = t.get('relative_alt') or t.get('altitude') or 0.0
        armed = t.get('armed', False)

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
                    'reason': f'تحويل مفاجئ من {self._last_mode} إلى {mode} '
                              f'أثناء الطيران (ارتفاع {alt:.1f}م) — أمر غير متوقع للهبوط/العودة',
                }

        self._last_mode = mode
        return result
