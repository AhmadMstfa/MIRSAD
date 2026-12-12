"""Response layer.

Each attack type offers two or three responses instead of one fixed action:
the system proposes, the operator decides, and the default fires on its own
when the countdown runs out. app.py drives that cycle.

Every response returns the same shape:
    action  - short name, shown in the log
    detail  - one line for the dashboard
    success - whether the command actually went out on the link
"""

import time

from pymavlink import mavutil


class MirsadCountermeasures:
    def __init__(self, connection):
        """connection: live MAVLink link with command privileges."""
        self.connection = connection
        self.log = []

    def _record(self, action, detail, success):
        entry = {
            'action': action,
            'detail': detail,
            'success': success,
            'timestamp': time.time(),
        }
        self.log.append(entry)
        return entry

    def _param_set(self, name, value):
        self.connection.mav.param_set_send(
            self.connection.target_system, self.connection.target_component,
            name.encode('utf-8'), float(value), mavutil.mavlink.MAV_PARAM_TYPE_REAL32
        )

    # ------------------------------------------------------------------
    # GPS spoofing
    # ------------------------------------------------------------------
    def gps_full_response(self):
        """Drop the GPS source, fall back to inertial navigation, then RTL."""
        try:
            self._param_set('GPS_TYPE', 0.0)
            self._param_set('EK3_SRC1_POSXY', 0.0)
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record(
                "GPS ISOLATION + DEAD RECKONING + RTL",
                "GPS source disabled, navigation switched to inertial, return to launch commanded",
                True
            )
        except Exception as e:
            return self._record("GPS ISOLATION FAILED", str(e), False)

    def gps_rtl_only(self):
        """Straight RTL, without touching the navigation source."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("IMMEDIATE RTL",
                                "Return to launch commanded, navigation source left unchanged",
                                True)
        except Exception as e:
            return self._record("RTL FAILED", str(e), False)

    # ------------------------------------------------------------------
    # Signal jamming
    # ------------------------------------------------------------------
    def jamming_loiter_lock(self):
        """Hold position until the link recovers."""
        try:
            self.connection.set_mode('LOITER')
            return self._record(
                "HOLD: LOITER",
                "Vehicle held in LOITER until link quality recovers",
                True
            )
        except Exception as e:
            return self._record("LOITER HOLD FAILED", str(e), False)

    def jamming_rtl(self):
        """Come home now, before the link is gone completely."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("PRECAUTIONARY RTL",
                                "Return to launch commanded before the link drops",
                                True)
        except Exception as e:
            return self._record("PRECAUTIONARY RTL FAILED", str(e), False)

    # ------------------------------------------------------------------
    # Command injection
    # ------------------------------------------------------------------
    def cmd_lock_to_gcs(self):
        """Accept commands only from the ground station's system ID.

        ArduPilot's MAV_OPTIONS bit 0 makes a channel accept only MAVLink
        messages from SYSID_GCS (ArduPilot "MAVLink configuration" docs). It
        stops a second station that uses a different system ID. It is NOT
        MAVLink2 signing: an attacker who copies the GCS system ID (255 by
        default, which pymavlink also uses) still gets through, and only
        signing stops that. Signing is set up with a shared key
        (SETUP_SIGNING), which is on the roadmap.
        """
        try:
            self._param_set('MAV_OPTIONS', 1.0)
            return self._record(
                "LOCK COMMANDS TO GCS ID",
                "MAV_OPTIONS=1 sent: the vehicle accepts commands only from SYSID_GCS. "
                "Stops a station with another system ID; a spoofed ID needs MAVLink2 signing",
                True
            )
        except Exception as e:
            return self._record("GCS LOCK FAILED", str(e), False)

    def cmd_hold_position(self):
        """Freeze in place until the command source is verified."""
        try:
            self.connection.set_mode('LOITER')
            return self._record(
                "HOLD POSITION (LOITER)",
                "Navigation commands suspended, vehicle loiters pending manual verification",
                True
            )
        except Exception as e:
            return self._record("HOLD POSITION FAILED", str(e), False)

    # ------------------------------------------------------------------
    # Parameter tampering
    # ------------------------------------------------------------------
    def param_watchdog_revert(self):
        """Put the sensitive parameters back to safe values.

        The original values aren't stored anywhere, so this restores known-safe
        defaults rather than the pre-attack numbers.
        """
        SAFE_VALUES = {'WPNAV_SPEED': 500.0, 'FENCE_ENABLE': 1.0, 'FS_THR_ENABLE': 1.0}
        try:
            for name, value in SAFE_VALUES.items():
                self._param_set(name, value)
                time.sleep(0.1)
            return self._record(
                "RESTORE SAFE PARAMETERS",
                "WPNAV_SPEED, FENCE_ENABLE and FS_THR_ENABLE reset to safe defaults",
                True
            )
        except Exception as e:
            return self._record("PARAMETER RESTORE FAILED", str(e), False)

    def param_emergency_land(self):
        """Land on the spot when reverting isn't enough."""
        try:
            self.connection.mav.command_long_send(
                self.connection.target_system, self.connection.target_component,
                mavutil.mavlink.MAV_CMD_NAV_LAND, 0, 0, 0, 0, 0, 0, 0, 0
            )
            return self._record("EMERGENCY LAND", "Land at the current position", True)
        except Exception as e:
            return self._record("EMERGENCY LAND FAILED", str(e), False)

    # ------------------------------------------------------------------
    def monitor_only(self):
        """Log it and do nothing to the vehicle."""
        return self._record("MONITOR ONLY", "Event logged, no command sent to the vehicle", True)

    def respond_to(self, attack_type, option_id=None):
        """Run the chosen response for this attack type."""
        options = self.get_options(attack_type)
        if not options:
            return self._record("UNKNOWN ATTACK TYPE", f"No response defined for {attack_type}", False)

        if option_id is None:
            chosen = next((o for o in options if o['default']), options[0])
        else:
            chosen = next((o for o in options if o['id'] == option_id), None)
            if chosen is None:
                return self._record("INVALID OPTION", f"No option {option_id} for {attack_type}", False)

        return chosen['fn']()

    def get_options(self, attack_type):
        """Response options per attack type, with their callables."""
        registry = {
            'gps_spoofing': [
                {'id': 'gps_full_response', 'label': 'Isolate GPS, dead reckoning, RTL', 'default': True, 'fn': self.gps_full_response},
                {'id': 'gps_rtl_only', 'label': 'Immediate RTL only', 'default': False, 'fn': self.gps_rtl_only},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            'signal_jamming': [
                {'id': 'jamming_loiter_lock', 'label': 'Hold in LOITER until link recovers', 'default': True, 'fn': self.jamming_loiter_lock},
                {'id': 'jamming_rtl', 'label': 'Precautionary RTL', 'default': False, 'fn': self.jamming_rtl},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            'command_injection': [
                {'id': 'cmd_lock_to_gcs', 'label': 'Accept commands only from the GCS system ID', 'default': True, 'fn': self.cmd_lock_to_gcs},
                {'id': 'cmd_hold_position', 'label': 'Hold position (LOITER)', 'default': False, 'fn': self.cmd_hold_position},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            # A flood eats the link's bandwidth and the autopilot's CPU. Holding
            # position keeps the vehicle predictable while the link is degraded.
            'mavlink_flooding': [
                {'id': 'jamming_loiter_lock', 'label': 'Hold in LOITER until the flood stops', 'default': True, 'fn': self.jamming_loiter_lock},
                {'id': 'jamming_rtl', 'label': 'Precautionary RTL', 'default': False, 'fn': self.jamming_rtl},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            'parameter_tampering': [
                {'id': 'param_watchdog_revert', 'label': 'Restore safe parameters', 'default': True, 'fn': self.param_watchdog_revert},
                {'id': 'param_emergency_land', 'label': 'Emergency land', 'default': False, 'fn': self.param_emergency_land},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            'unclassified': [
                {'id': 'cmd_hold_position', 'label': 'Hold position (LOITER)', 'default': True, 'fn': self.cmd_hold_position},
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': False, 'fn': self.monitor_only},
            ],
            'unclassified_anomaly': [
                {'id': 'monitor_only', 'label': 'Monitor only', 'default': True, 'fn': self.monitor_only},
                {'id': 'cmd_hold_position', 'label': 'Hold position (LOITER)', 'default': False, 'fn': self.cmd_hold_position},
            ],
        }
        return registry.get(attack_type)

    def options_public(self, attack_type):
        """Same options without the callables, so they can go out as JSON."""
        options = self.get_options(attack_type)
        if not options:
            return []
        return [{'id': o['id'], 'label': o['label'], 'default': o['default']} for o in options]
