"""Layer 3: rule checks on raw telemetry.

The ML layers only see the IMU/GPS feature set. This module looks at fields
they never get: radio link quality, flight mode, the safety parameters that
matter in flight, and whether the GNSS fix is physically consistent. It needs no training data, which is why it is the only
layer covering parameter tampering today.

Rule of thumb used here: nothing fires on a single reading unless that reading
is unambiguous on its own (a dangerous parameter change is). Everything else
needs a short streak, so noise doesn't turn into an alarm.
"""

import math
import time

try:
    from config import (
        RULE_JAMMING_RSSI_THRESHOLD, RULE_JAMMING_NOISE_THRESHOLD,
        RULE_JAMMING_CONSECUTIVE_HITS, RULE_PARAM_WPNAV_SPEED_MAX,
        RULE_PARAM_FENCE_ENABLE_SAFE, RULE_PARAM_FS_THR_ENABLE_SAFE,
        RULE_CMD_INJECTION_SAFE_MODES, RULE_CMD_INJECTION_MIN_ALT,
        TRUSTED_GCS_SYSIDS, RULE_CMD_OPERATOR_WINDOW_SECONDS,
        RULE_CMD_FAILSAFE_WINDOW_SECONDS, RULE_FAILSAFE_BATTERY_PCT,
        RULE_GPS_MAX_JUMP_SPEED, RULE_GPS_MIN_JUMP_METRES, RULE_GPS_SPEED_MARGIN,
        RULE_GPS_EKF_VARIANCE_THRESHOLD, RULE_GPS_EKF_CONSECUTIVE_HITS,
    )
except ImportError:
    TRUSTED_GCS_SYSIDS = (255,)
    RULE_CMD_OPERATOR_WINDOW_SECONDS = 10.0
    RULE_CMD_FAILSAFE_WINDOW_SECONDS = 10.0
    RULE_FAILSAFE_BATTERY_PCT = 15.0
    RULE_GPS_MAX_JUMP_SPEED = 60.0
    RULE_GPS_MIN_JUMP_METRES = 30.0
    RULE_GPS_SPEED_MARGIN = 15.0
    RULE_GPS_EKF_VARIANCE_THRESHOLD = 0.8
    RULE_GPS_EKF_CONSECUTIVE_HITS = 3
    RULE_JAMMING_RSSI_THRESHOLD = 40
    RULE_JAMMING_NOISE_THRESHOLD = 120
    RULE_JAMMING_CONSECUTIVE_HITS = 3
    RULE_PARAM_WPNAV_SPEED_MAX = 1000.0
    RULE_PARAM_FENCE_ENABLE_SAFE = 1.0
    RULE_PARAM_FS_THR_ENABLE_SAFE = 1.0
    RULE_CMD_INJECTION_SAFE_MODES = ('GUIDED', 'AUTO', 'LOITER', 'STABILIZE', 'ALT_HOLD', 'POSHOLD')
    RULE_CMD_INJECTION_MIN_ALT = 3.0


def dt_ok(last_fix, ts):
    """Only move the reference fix forward in time (telemetry can repeat)."""
    return last_fix is None or ts > last_fix[2]


class RuleEngine:
    def __init__(self):
        self._jamming_streak = 0
        self._last_mode = None
        self._cmd_injection_flagged_at = None
        self._cmd_injection_cooldown = 8.0  # seconds before the same event can flag again
        self._last_fix = None               # (lat, lon, timestamp) of the previous position
        self._ekf_streak = 0

    def evaluate(self, telemetry: dict) -> dict:
        """Run every rule and return the strongest hit, if any."""
        hits = []

        for check in (self._check_jamming,
                      self._check_gnss_consistency,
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

    @staticmethod
    def _distance_m(lat1, lon1, lat2, lon2):
        """Great-circle distance in metres (haversine)."""
        r = 6_371_000.0
        p1, p2 = math.radians(lat1), math.radians(lat2)
        dp, dl = p2 - p1, math.radians(lon2 - lon1)
        a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
        return 2 * r * math.asin(min(1.0, math.sqrt(a)))

    def _check_gnss_consistency(self, t):
        """GPS spoofing evidence that doesn't depend on where the vehicle is.

        Two signals: the reported position moves faster than the vehicle could
        fly (a spoofer pulling the fix away), or the EKF's position variance
        stays above ArduPilot's own failsafe threshold.
        """
        reasons = []

        lat, lon = t.get('latitude_deg'), t.get('longitude_deg')
        ts = t.get('timestamp')
        if lat and lon and ts:
            lat, lon, ts = float(lat), float(lon), float(ts)
            if self._last_fix is not None:
                plat, plon, pts = self._last_fix
                dt = ts - pts
                if dt > 0:
                    dist = self._distance_m(plat, plon, lat, lon)
                    implied = dist / dt
                    groundspeed = float(t.get('groundspeed', 0.0) or 0.0)
                    if (dist >= RULE_GPS_MIN_JUMP_METRES
                            and implied > RULE_GPS_MAX_JUMP_SPEED
                            and implied > groundspeed + RULE_GPS_SPEED_MARGIN):
                        reasons.append(f'position jumped {dist:.0f} m in {dt:.1f} s '
                                       f'({implied:.0f} m/s) while groundspeed is {groundspeed:.1f} m/s')
            if dt_ok(self._last_fix, ts):
                self._last_fix = (lat, lon, ts)

        variance = float(t.get('ekf_pos_horiz_variance', 0.0) or 0.0)
        if variance > RULE_GPS_EKF_VARIANCE_THRESHOLD:
            self._ekf_streak += 1
        else:
            self._ekf_streak = 0
        if self._ekf_streak >= RULE_GPS_EKF_CONSECUTIVE_HITS:
            reasons.append(f'EKF horizontal position variance {variance:.2f} above '
                           f'{RULE_GPS_EKF_VARIANCE_THRESHOLD} for {self._ekf_streak} reads')

        if reasons:
            return {
                'attack_type': 'gps_spoofing',
                'confidence': 0.9 if len(reasons) == 2 else 0.8,
                'reason': 'GNSS inconsistent: ' + '; '.join(reasons),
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

        ts = float(t.get('timestamp') or 0.0) or time.time()
        result = None
        if (self._last_mode in RULE_CMD_INJECTION_SAFE_MODES
                and mode in ('LAND', 'RTL')
                and armed and alt > RULE_CMD_INJECTION_MIN_ALT):
            cmd_src = t.get('last_cmd_src_sysid')
            cmd_ts = float(t.get('last_cmd_ts') or 0.0)
            recent_cmd = cmd_src is not None and (
                cmd_ts == 0.0 or 0.0 <= (ts - cmd_ts) <= RULE_CMD_OPERATOR_WINDOW_SECONDS
            )
            untrusted_src = recent_cmd and int(cmd_src) not in TRUSTED_GCS_SYSIDS

            op_mode = t.get('operator_commanded_mode')
            op_ts = float(t.get('operator_command_ts') or 0.0)
            operator_ok = (op_mode == mode) and (
                op_ts == 0.0 or 0.0 <= (ts - op_ts) <= RULE_CMD_OPERATOR_WINDOW_SECONDS
            )

            fs_active = bool(t.get('failsafe_active', False))
            fs_ts = float(t.get('last_failsafe_ts') or 0.0)
            fs_recent = fs_ts > 0.0 and 0.0 <= (ts - fs_ts) <= RULE_CMD_FAILSAFE_WINDOW_SECONDS
            batt = t.get('battery_remaining')
            low_batt = batt is not None and 0.0 < float(batt) <= RULE_FAILSAFE_BATTERY_PCT
            failsafe_ok = fs_active or fs_recent or low_batt

            if untrusted_src or not (operator_ok or failsafe_ok):
                if (self._cmd_injection_flagged_at is None
                        or ts < self._cmd_injection_flagged_at
                        or (ts - self._cmd_injection_flagged_at) > self._cmd_injection_cooldown):
                    self._cmd_injection_flagged_at = ts
                    if untrusted_src:
                        reason = (f'Mode change {self._last_mode} to {mode} while airborne '
                                  f'at {alt:.1f} m from untrusted sysid {int(cmd_src)}')
                        conf = 0.9
                    else:
                        reason = (f'Uncommanded mode change {self._last_mode} to {mode} while airborne '
                                  f'at {alt:.1f} m (no matching operator command or failsafe)')
                        conf = 0.85
                    result = {
                        'attack_type': 'command_injection',
                        'confidence': conf,
                        'reason': reason,
                    }

        self._last_mode = mode
        return result
