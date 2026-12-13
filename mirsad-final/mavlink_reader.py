"""Live telemetry from ArduPilot SITL.

Everything that needs telemetry (the Flask app, the detectors, the recording
scripts) reads it from here, so there is one place that knows how to talk to
the vehicle.

Two things to keep in mind when editing:
  - GLOBAL_POSITION_INT can lag until the GPS has a fix, so SIMSTATE is used
    as a coordinate fallback in SITL.
  - The trained model looks features up by exact column name. Rename one of
    the orientation_* or magnetic_field_* keys and live inference quietly
    feeds zeros into the model.

Usage:
    reader = MavlinkReader('tcp:127.0.0.1:5762')
    reader.start()
    snapshot = reader.get_telemetry()   # thread-safe copy
    reader.stop()
"""

import threading
import time
import math
from collections import deque
from pymavlink import mavutil

try:
    from config import (
        TELEMETRY_CONNECTION, MAVLINK_RECONNECT_DELAY_SECONDS,
        TRUSTED_GCS_SYSIDS, RULE_CMD_INJECTION_SAFE_MODES,
    )
except ImportError:
    TELEMETRY_CONNECTION = 'tcp:127.0.0.1:5762'
    MAVLINK_RECONNECT_DELAY_SECONDS = 3
    TRUSTED_GCS_SYSIDS = (255,)
    RULE_CMD_INJECTION_SAFE_MODES = ('GUIDED', 'AUTO', 'LOITER', 'STABILIZE', 'ALT_HOLD', 'POSHOLD')

_ARDUPILOT_COPTER_MODES = {
    0: 'STABILIZE', 2: 'ALT_HOLD', 3: 'AUTO', 4: 'GUIDED',
    5: 'LOITER', 6: 'RTL', 9: 'LAND', 16: 'POSHOLD',
}


def euler_to_quaternion(roll, pitch, yaw):
    """Convert Euler angles (radians) to a quaternion.

    Used instead of relying on ATTITUDE_QUATERNION, which ArduPilot SITL
    often omits from MAV_DATA_STREAM_ALL; ATTITUDE is reliably continuous."""
    cy = math.cos(yaw * 0.5)
    sy = math.sin(yaw * 0.5)
    cp = math.cos(pitch * 0.5)
    sp = math.sin(pitch * 0.5)
    cr = math.cos(roll * 0.5)
    sr = math.sin(roll * 0.5)

    w = cr * cp * cy + sr * sp * sy
    x = sr * cp * cy - cr * sp * sy
    y = cr * sp * cy + sr * cp * sy
    z = cr * cp * sy - sr * sp * cy
    return x, y, z, w


class MavlinkReader:
    def __init__(self, connection_string=TELEMETRY_CONNECTION, on_update=None,
                 reconnect_delay=MAVLINK_RECONNECT_DELAY_SECONDS):
        """
        connection_string: MAVLink address for SITL.
        on_update: optional callback invoked on every telemetry update (used for SSE streaming).
        reconnect_delay: seconds to wait before retrying a dropped connection.
        """
        self.connection_string = connection_string
        self.on_update = on_update
        self.reconnect_delay = reconnect_delay

        self.connection = None
        self.connected = False
        self._stop_flag = threading.Event()
        self._lock = threading.Lock()
        self._thread = None

        # Layer 4 input: the last N message IDs in arrival order, same window
        # the model was trained on.
        from protocol_features import WINDOW_SIZE as _PROTO_WINDOW
        self._msg_id_window = deque(maxlen=_PROTO_WINDOW)

        # Every field the dashboard or the model reads, with a sane default so
        # a half-connected vehicle doesn't throw KeyErrors.
        self.telemetry = {
            'latitude_deg': 0.0,
            'longitude_deg': 0.0,
            'altitude': 0.0,
            'relative_alt': 0.0,
            'groundspeed': 0.0,
            'airspeed': 0.0,
            'heading': 0.0,
            'roll': 0.0,
            'pitch': 0.0,
            'yaw': 0.0,
            'battery_voltage': 0.0,
            'battery_remaining': 100.0,
            'gps_fix_type': 0,
            'satellites_visible': 0,
            'hdop': 0.0,
            'ekf_pos_horiz_variance': 0.0,
            'ekf_vel_variance': 0.0,
            'radio_rssi': 0.0,
            'radio_noise': 0.0,
            'radio_txbuf': 0.0,
            'mode': 'UNKNOWN',
            'armed': False,
            'timestamp': 0.0,

            # IMU/orientation/magnetic fields (match training data columns)
            'velocity': 0.0,
            'velocity_east': 0.0,
            'velocity_north': 0.0,
            'velocity_up': 0.0,
            'orientation_x': 0.0,
            'orientation_y': 0.0,
            'orientation_z': 0.0,
            'orientation_w': 1.0,
            'angular_velocity_x': 0.0,
            'angular_velocity_y': 0.0,
            'angular_velocity_z': 0.0,
            'linear_acceleration_x': 0.0,
            'linear_acceleration_y': 0.0,
            'linear_acceleration_z': -9.8,
            'magnetic_field_x': 0.0,
            'magnetic_field_y': 0.0,
            'magnetic_field_z': 0.0,
            'pressure_altitude': 0.0,

            # Parameters the rule engine watches for tampering. None means
            # the vehicle hasn't reported them yet.
            'param_wpnav_speed': None,
            'param_fence_enable': None,
            'param_fs_thr_enable': None,

            # Command-source & failsafe context so normal operator RTL/LAND
            # and autopilot failsafes do not trigger command-injection alarms.
            'operator_commanded_mode': None,
            'operator_command_ts': 0.0,
            'failsafe_active': False,
            'last_failsafe_ts': 0.0,
            'last_failsafe_reason': None,
            'last_cmd_src_sysid': None,
            'last_cmd_mode': None,
            'last_cmd_ts': 0.0,
        }

        # PARAM_VALUE arrives as the ack for any PARAM_SET on the link,
        # including an attacker's, which is what makes this usable.
        self._watched_params = {
            'WPNAV_SPEED': 'param_wpnav_speed',
            'FENCE_ENABLE': 'param_fence_enable',
            'FS_THR_ENABLE': 'param_fs_thr_enable',
        }

    # ------------------------------------------------------------------
    def start(self):
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._run_forever, daemon=True)
        self._thread.start()
        return self._thread

    def stop(self):
        self._stop_flag.set()

    def get_telemetry(self):
        with self._lock:
            return dict(self.telemetry)

    def get_msg_id_window(self):
        """Most recent N message IDs, in arrival order, used by ai_engine.py for Layer 4."""
        with self._lock:
            return list(self._msg_id_window)

    def record_operator_command(self, mode: str, ts: float | None = None):
        """Whitelist an authorised operator or MIRSAD-initiated mode change."""
        if not mode:
            return
        with self._lock:
            self.telemetry['operator_commanded_mode'] = str(mode).upper()
            self.telemetry['operator_command_ts'] = float(ts if ts is not None else time.time())

    # ------------------------------------------------------------------
    def _run_forever(self):
        """Reconnect loop. A dropped link retries; the thread never dies mid-demo."""
        while not self._stop_flag.is_set():
            try:
                self._connect_and_listen()
            except Exception as e:
                print(f"[mavlink_reader] error: {e}")

            self.connected = False
            if self._stop_flag.is_set():
                break

            print(f"[mavlink_reader] retrying connection in {self.reconnect_delay}s...")
            time.sleep(self.reconnect_delay)

    def _connect_and_listen(self):
        print(f"[mavlink_reader] connecting to {self.connection_string} ...")
        self.connection = mavutil.mavlink_connection(self.connection_string)
        self.connection.wait_heartbeat(timeout=15)
        self.connected = True
        print("[mavlink_reader] heartbeat received, connection established.")

        self.connection.mav.request_data_stream_send(
            self.connection.target_system,
            self.connection.target_component,
            mavutil.mavlink.MAV_DATA_STREAM_ALL, 10, 1
        )

        last_heartbeat = time.time()

        while not self._stop_flag.is_set():
            msg = self.connection.recv_match(blocking=True, timeout=1)

            # Five seconds of silence means the link is gone; go reconnect.
            if msg is None:
                if time.time() - last_heartbeat > 5:
                    raise ConnectionError("no data received from SITL in 5 seconds")
                continue

            msg_type = msg.get_type()
            if msg_type == 'BAD_DATA':
                continue
            if msg_type == 'HEARTBEAT':
                last_heartbeat = time.time()

            # Layer 4: keep the IDs in arrival order, same as training.
            try:
                with self._lock:
                    self._msg_id_window.append(msg.get_msgId())
            except Exception:
                pass

            self._handle_message(msg_type, msg)

            if self.on_update:
                self.on_update(self.get_telemetry())

    def _handle_message(self, msg_type, msg):
        with self._lock:
            t = self.telemetry
            t['timestamp'] = time.time()

            if msg_type == 'GLOBAL_POSITION_INT':
                t['latitude_deg'] = msg.lat / 1e7
                t['longitude_deg'] = msg.lon / 1e7
                t['altitude'] = msg.alt / 1000.0
                t['relative_alt'] = msg.relative_alt / 1000.0
                t['heading'] = msg.hdg / 100.0 if msg.hdg != 65535 else t['heading']

            elif msg_type == 'SIMSTATE':
                # Coordinates before the GPS has a fix.
                if t['latitude_deg'] == 0.0 and t['longitude_deg'] == 0.0:
                    t['latitude_deg'] = msg.lat / 1e7
                    t['longitude_deg'] = msg.lng / 1e7
                t['roll'] = msg.roll
                t['pitch'] = msg.pitch
                t['yaw'] = msg.yaw
                t['angular_velocity_x'] = msg.xgyro
                t['angular_velocity_y'] = msg.ygyro
                t['angular_velocity_z'] = msg.zgyro
                t['linear_acceleration_x'] = msg.xacc
                t['linear_acceleration_y'] = msg.yacc
                t['linear_acceleration_z'] = msg.zacc

            elif msg_type == 'ATTITUDE':
                t['roll'] = msg.roll
                t['pitch'] = msg.pitch
                t['yaw'] = msg.yaw
                t['angular_velocity_x'] = msg.rollspeed
                t['angular_velocity_y'] = msg.pitchspeed
                t['angular_velocity_z'] = msg.yawspeed
                # Build the quaternion here; SITL rarely sends
                # ATTITUDE_QUATERNION.
                qx, qy, qz, qw = euler_to_quaternion(msg.roll, msg.pitch, msg.yaw)
                t['orientation_x'] = qx
                t['orientation_y'] = qy
                t['orientation_z'] = qz
                t['orientation_w'] = qw

            elif msg_type == 'ATTITUDE_QUATERNION':
                t['orientation_w'] = msg.q1
                t['orientation_x'] = msg.q2
                t['orientation_y'] = msg.q3
                t['orientation_z'] = msg.q4
                t['angular_velocity_x'] = msg.rollspeed
                t['angular_velocity_y'] = msg.pitchspeed
                t['angular_velocity_z'] = msg.yawspeed

            elif msg_type in ('SCALED_IMU', 'SCALED_IMU2', 'RAW_IMU'):
                # SCALED_IMU is in milli-g; RAW_IMU is raw units but fine as a
                # relative signal.
                t['linear_acceleration_x'] = msg.xacc / 1000.0 * 9.8
                t['linear_acceleration_y'] = msg.yacc / 1000.0 * 9.8
                t['linear_acceleration_z'] = msg.zacc / 1000.0 * 9.8
                t['angular_velocity_x'] = msg.xgyro / 1000.0
                t['angular_velocity_y'] = msg.ygyro / 1000.0
                t['angular_velocity_z'] = msg.zgyro / 1000.0
                t['magnetic_field_x'] = msg.xmag / 1000.0
                t['magnetic_field_y'] = msg.ymag / 1000.0
                t['magnetic_field_z'] = msg.zmag / 1000.0

            elif msg_type == 'HIGHRES_IMU':
                t['linear_acceleration_x'] = msg.xacc
                t['linear_acceleration_y'] = msg.yacc
                t['linear_acceleration_z'] = msg.zacc
                t['angular_velocity_x'] = msg.xgyro
                t['angular_velocity_y'] = msg.ygyro
                t['angular_velocity_z'] = msg.zgyro
                t['magnetic_field_x'] = msg.xmag
                t['magnetic_field_y'] = msg.ymag
                t['magnetic_field_z'] = msg.zmag
                t['pressure_altitude'] = msg.pressure_alt

            elif msg_type == 'VFR_HUD':
                t['groundspeed'] = msg.groundspeed
                t['airspeed'] = msg.airspeed
                t['velocity'] = msg.groundspeed
                if not t['altitude']:
                    t['altitude'] = msg.alt

            elif msg_type == 'LOCAL_POSITION_NED':
                t['velocity_north'] = msg.vx
                t['velocity_east'] = msg.vy
                t['velocity_up'] = -msg.vz

            elif msg_type == 'SYS_STATUS':
                t['battery_voltage'] = msg.voltage_battery / 1000.0
                t['battery_remaining'] = msg.battery_remaining

            elif msg_type == 'GPS_RAW_INT':
                t['gps_fix_type'] = msg.fix_type
                t['satellites_visible'] = msg.satellites_visible
                t['hdop'] = msg.eph / 100.0

            elif msg_type == 'EKF_STATUS_REPORT':
                t['ekf_pos_horiz_variance'] = msg.pos_horiz_variance
                t['ekf_vel_variance'] = msg.velocity_variance

            elif msg_type == 'RADIO_STATUS':
                t['radio_rssi'] = msg.rssi
                t['radio_noise'] = msg.noise
                t['radio_txbuf'] = msg.txbuf

            elif msg_type == 'PARAM_VALUE':
                # This is how tampering shows up: the ack carries the new value.
                try:
                    pname = msg.param_id.strip('\x00') if isinstance(msg.param_id, str) else \
                        msg.param_id.decode('utf-8', 'ignore').strip('\x00')
                except Exception:
                    pname = None
                field = self._watched_params.get(pname)
                if field:
                    t[field] = float(msg.param_value)

            elif msg_type == 'STATUSTEXT':
                raw_text = getattr(msg, 'text', '')
                text = raw_text.decode('utf-8', 'ignore') if isinstance(raw_text, bytes) else str(raw_text)
                text = text.strip('\x00').strip()
                low = text.lower()
                if 'failsafe' in low or ('battery' in low and any(w in low for w in ('low', 'rtl', 'land'))):
                    t['failsafe_active'] = True
                    t['last_failsafe_ts'] = t['timestamp']
                    t['last_failsafe_reason'] = text

            elif msg_type == 'COMMAND_LONG':
                cmd = int(getattr(msg, 'command', 0) or 0)
                src = msg.get_srcSystem() if hasattr(msg, 'get_srcSystem') else None
                target_mode = None
                if cmd == mavutil.mavlink.MAV_CMD_NAV_LAND:
                    target_mode = 'LAND'
                elif cmd == mavutil.mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH:
                    target_mode = 'RTL'
                elif cmd == mavutil.mavlink.MAV_CMD_DO_SET_MODE:
                    target_mode = _ARDUPILOT_COPTER_MODES.get(int(getattr(msg, 'param2', -1)))
                if target_mode:
                    t['last_cmd_src_sysid'] = src
                    t['last_cmd_mode'] = target_mode
                    t['last_cmd_ts'] = t['timestamp']
                    if src in TRUSTED_GCS_SYSIDS and target_mode in ('LAND', 'RTL'):
                        t['operator_commanded_mode'] = target_mode
                        t['operator_command_ts'] = t['timestamp']

            elif msg_type == 'SET_MODE':
                src = msg.get_srcSystem() if hasattr(msg, 'get_srcSystem') else None
                target_mode = _ARDUPILOT_COPTER_MODES.get(int(getattr(msg, 'custom_mode', -1)))
                if target_mode:
                    t['last_cmd_src_sysid'] = src
                    t['last_cmd_mode'] = target_mode
                    t['last_cmd_ts'] = t['timestamp']
                    if src in TRUSTED_GCS_SYSIDS and target_mode in ('LAND', 'RTL'):
                        t['operator_commanded_mode'] = target_mode
                        t['operator_command_ts'] = t['timestamp']

            elif msg_type == 'HEARTBEAT':
                # Only trust the vehicle's own heartbeat. Other systems on the
                # link (GCS, MAVProxy modules) send their own with different
                # mode bits and used to scramble the dashboard.
                if self.connection is not None and \
                        msg.get_srcSystem() != self.connection.target_system:
                    return
                t['armed'] = bool(msg.base_mode & mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
                try:
                    t['mode'] = mavutil.mode_string_v10(msg)
                except Exception:
                    pass
                if t['mode'] in RULE_CMD_INJECTION_SAFE_MODES:
                    t['failsafe_active'] = False


if __name__ == "__main__":
    # Standalone smoke test: prints telemetry once per second.
    reader = MavlinkReader()
    reader.start()
    try:
        while True:
            time.sleep(1)
            print(reader.get_telemetry())
    except KeyboardInterrupt:
        reader.stop()
