"""Response layer for Mirsad.

Each attack type exposes a list of response options rather than a single
fixed action: the system proposes, the operator decides, and if they don't
respond in time the default option fires automatically. app.py's
DecisionEngine drives that cycle.

Each response function returns a dict with:
    - action: name of the action taken
    - detail: short description for the dashboard
    - success: whether the command was actually sent to the vehicle
"""

import time
from pymavlink import mavutil


class MirsadCountermeasures:
    def __init__(self, connection):
        """
        connection: live MAVLink connection (mavlink_reader's connection, or a
        separate one with command privileges).
        """
        self.connection = connection
        self.log = []

    def _record(self, action, detail, success):
        entry = {
            'action': action,
            'detail': detail,
            'success': success,
            'timestamp': time.time()
        }
        self.log.append(entry)
        return entry

    def _param_set(self, name, value):
        self.connection.mav.param_set_send(
            self.connection.target_system, self.connection.target_component,
            name.encode('utf-8'), float(value), mavutil.mavlink.MAV_PARAM_TYPE_REAL32
        )

    # ==================================================================
    # GPS Spoofing
    # ==================================================================
    def gps_full_response(self):
        """Isolate the compromised GPS source, switch to inertial navigation (INS), and RTL."""
        try:
            self._param_set('GPS_TYPE', 0.0)          # disable external GPS source
            self._param_set('EK3_SRC1_POSXY', 0.0)     # switch to INS/baro
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record(
                "عزل GPS + ملاحة بالقصور الذاتي + RTL",
                "تم عزل GPS المخترق، التحويل للملاحة بالقصور الذاتي (INS)، وإصدار أمر العودة لنقطة الانطلاق",
                True
            )
        except Exception as e:
            return self._record("فشل عزل GPS", str(e), False)

    def gps_rtl_only(self):
        """Immediate RTL without touching the navigation source (faster, no INS risk)."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("RTL فوري", "تم إصدار أمر العودة لنقطة الانطلاق مباشرة بدون تعديل مصدر الملاحة", True)
        except Exception as e:
            return self._record("فشل RTL", str(e), False)

    # ==================================================================
    # Signal Jamming
    # ==================================================================
    def jamming_loiter_lock(self):
        """Hold position in LOITER until signal quality recovers."""
        try:
            self.connection.set_mode('LOITER')
            return self._record(
                "قفل الوضع: LOITER",
                "تم قفل الطائرة في وضع التحويم الثابت لحين استعادة جودة الإشارة",
                True
            )
        except Exception as e:
            return self._record("فشل قفل LOITER", str(e), False)

    def jamming_rtl(self):
        """Return to launch immediately instead of holding, before the signal is lost entirely."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("RTL احترازي", "تم إصدار أمر العودة الفورية قبل فقدان الإشارة بالكامل", True)
        except Exception as e:
            return self._record("فشل RTL الاحترازي", str(e), False)

    # ==================================================================
    # Command Injection
    # ==================================================================
    def cmd_signing_enforce(self):
        """Reject any command that is not digitally signed (MAVLink 2 signing)."""
        try:
            self._param_set('MAV_OPTIONS', 1.0)
            return self._record(
                "تفعيل MAVLink Signing",
                "تم رفض حزمة الأوامر غير الموقّعة وتفعيل التحقق الإجباري من التوقيع الرقمي",
                True
            )
        except Exception as e:
            return self._record("فشل تفعيل التوقيع", str(e), False)

    def cmd_hold_position(self):
        """Freeze the vehicle in place (LOITER) until the command source is verified."""
        try:
            self.connection.set_mode('LOITER')
            return self._record(
                "تجميد فوري (LOITER)",
                "تم إيقاف تنفيذ أي أوامر ملاحية والتحويم في المكان الحالي لحين التحقق اليدوي",
                True
            )
        except Exception as e:
            return self._record("فشل التجميد", str(e), False)

    # ==================================================================
    # Parameter Tampering
    # ==================================================================
    def param_watchdog_revert(self):
        """Revert every sensitive parameter to its safe default immediately."""
        SAFE_VALUES = {'WPNAV_SPEED': 500.0, 'FENCE_ENABLE': 1.0, 'FS_THR_ENABLE': 1.0}
        try:
            for name, value in SAFE_VALUES.items():
                self._param_set(name, value)
                time.sleep(0.1)
            return self._record(
                "استرجاع البارامترات الآمنة (Watchdog)",
                "تم رصد تلاعب في البارامترات الحساسة وإعادتها تلقائياً لقيمها الآمنة",
                True
            )
        except Exception as e:
            return self._record("فشل استرجاع البارامترات", str(e), False)

    def param_emergency_land(self):
        """If a revert alone is not enough, land immediately at the current position."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_LAND, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("هبوط آمن فوري", "تم إصدار أمر هبوط فوري في المكان الحالي كإجراء احترازي أقصى", True)
        except Exception as e:
            return self._record("فشل الهبوط الآمن", str(e), False)

    # ==================================================================
    # Shared across all attack types
    # ==================================================================
    def monitor_only(self):
        """No MAVLink command sent - logs and monitors only ("ignore for now" option)."""
        return self._record("مراقبة فقط (بدون تدخل)", "تم رصد الحدث وتسجيله بدون اتخاذ أي إجراء تلقائي على الطائرة", True)

    # ------------------------------------------------------------------
    def respond_to(self, attack_type, option_id=None):
        """Single entry point: takes an attack type (and optional option id) and runs the matching response."""
        options = self.get_options(attack_type)
        if not options:
            return self._record("نوع هجوم غير معروف", f"لا يوجد رد فعل معرّف لـ {attack_type}", False)

        if option_id is None:
            chosen = next((o for o in options if o['default']), options[0])
        else:
            chosen = next((o for o in options if o['id'] == option_id), None)
            if chosen is None:
                return self._record("خيار غير موجود", f"لا يوجد خيار باسم {option_id} لهجوم {attack_type}", False)

        return chosen['fn']()

    def get_options(self, attack_type):
        """Available response options per attack type, used by app.py to build the decision UI."""
        registry = {
            'gps_spoofing': [
                {'id': 'gps_full_response', 'label': 'عزل GPS + ملاحة قصور ذاتي + RTL', 'default': True, 'fn': self.gps_full_response},
                {'id': 'gps_rtl_only', 'label': 'RTL فوري فقط', 'default': False, 'fn': self.gps_rtl_only},
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': False, 'fn': self.monitor_only},
            ],
            'signal_jamming': [
                {'id': 'jamming_loiter_lock', 'label': 'قفل LOITER لحين استعادة الإشارة', 'default': True, 'fn': self.jamming_loiter_lock},
                {'id': 'jamming_rtl', 'label': 'RTL احترازي فوري', 'default': False, 'fn': self.jamming_rtl},
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': False, 'fn': self.monitor_only},
            ],
            'command_injection': [
                {'id': 'cmd_signing_enforce', 'label': 'تفعيل MAVLink Signing ورفض الأمر', 'default': True, 'fn': self.cmd_signing_enforce},
                {'id': 'cmd_hold_position', 'label': 'تجميد فوري (LOITER)', 'default': False, 'fn': self.cmd_hold_position},
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': False, 'fn': self.monitor_only},
            ],
            'parameter_tampering': [
                {'id': 'param_watchdog_revert', 'label': 'استرجاع القيم الآمنة (Watchdog)', 'default': True, 'fn': self.param_watchdog_revert},
                {'id': 'param_emergency_land', 'label': 'هبوط آمن فوري', 'default': False, 'fn': self.param_emergency_land},
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': False, 'fn': self.monitor_only},
            ],
            'unclassified': [
                {'id': 'cmd_hold_position', 'label': 'تجميد فوري (LOITER) احترازياً', 'default': True, 'fn': self.cmd_hold_position},
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': False, 'fn': self.monitor_only},
            ],
            'unclassified_anomaly': [
                {'id': 'monitor_only', 'label': 'مراقبة فقط (بدون تدخل)', 'default': True, 'fn': self.monitor_only},
                {'id': 'cmd_hold_position', 'label': 'تجميد فوري (LOITER) احترازياً', 'default': False, 'fn': self.cmd_hold_position},
            ],
        }
        # Options are returned without the fn key (not JSON-serializable);
        # respond_to() looks it up separately.
        return registry.get(attack_type)

    def options_public(self, attack_type):
        """Same as get_options but without the fn key, safe to serialize as JSON."""
        options = self.get_options(attack_type)
        if not options:
            return []
        return [{'id': o['id'], 'label': o['label'], 'default': o['default']} for o in options]
