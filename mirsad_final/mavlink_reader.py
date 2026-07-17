"""Unified live telemetry reader for ArduPilot SITL over MAVLink.

Every part of the project (Flask app, AI detection, recording scripts) reads
telemetry from this single source instead of duplicating connection logic.

Notes:
  - GLOBAL_POSITION_INT can lag until GPS gets a fix, so SIMSTATE is used as
    an immediate coordinate fallback in simulation.
  - The trained model expects the full IMU/orientation/magnetic field set by
    exact column name; any mismatch here silently zeroes those features
    during live inference.
  - On connection loss the reader retries automatically instead of dying,
    which matters mid-demo.

Usage:
    reader = MavlinkReader('tcp:127.0.0.1:5762')
    reader.start()
    snapshot = reader.get_telemetry()   # thread-safe dict
    reader.stop()
"""

import threading
import time
import math
from collections import deque
from pymavlink import mavutil

try:
    from config import TELEMETRY_CONNECTION, MAVLINK_RECONNECT_DELAY_SECONDS
except ImportError:
    TELEMETRY_CONNECTION = 'tcp:127.0.0.1:5762'
    MAVLINK_RECONNECT_DELAY_SECONDS = 3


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

        # Layer 4 (protocol sequence model): rolling window of real message
        # IDs received, mirroring protocol_features.py so live traffic is
        # evaluated the same way the model was trained.
        from protocol_features import WINDOW_SIZE as _PROTO_WINDOW
        self._msg_id_window = deque(maxlen=_PROTO_WINDOW)

        # Default values for every field the dashboard and AI model expect.
        # The orientation_*/magnetic_field_* fields must keep these exact
        # names to match the training data columns.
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

            # Sensitive parameters watched live for the rule engine
            # (parameter tampering). Not part of the model's feature set;
            # rule_engine.py reads these directly since the ML model has
            # no training data for this scenario yet.
            'param_wpnav_speed': None,
            'param_fence_enable': None,
            'param_fs_thr_enable': None,
        }

        # Parameters tracked from PARAM_VALUE messages, which arrive
        # automatically as an ACK for any PARAM_SET, ours or an attacker's.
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

    # ------------------------------------------------------------------
    def _run_forever(self):
        """Outer loop that keeps the connection alive: if SITL drops or the
        link is lost, retry instead of letting the thread die."""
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

            # No data for 5 seconds straight: treat the connection as dead
            # and return to the outer loop to retry, instead of blocking forever.
            if msg is None:
                if time.time() - last_heartbeat > 5:
                    raise ConnectionError("no data received from SITL in 5 seconds")
                continue

            msg_type = msg.get_type()
            if msg_type == 'BAD_DATA':
                continue
            if msg_type == 'HEARTBEAT':
                last_heartbeat = time.time()

            # Layer 4: track every real ID received, in order, so it is
            # directly comparable to the training data sequences.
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
                # Immediate coordinate fallback until GPS gets a real fix
                # (GLOBAL_POSITION_INT can take longer to report valid values).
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
                # Compute the quaternion ourselves from roll/pitch/yaw rather
                # than waiting on ATTITUDE_QUATERNION, which SITL rarely sends.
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
                # mg -> m/s^2 for SCALED_IMU (milli-g units); RAW_IMU is raw
                # units but adequate as a relative signal for the model.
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
                # Arrives as an ACK for any PARAM_SET, ours or an attacker's;
                # this is how sensitive parameters are tracked live.
                try:
                    pname = msg.param_id.strip('\x00') if isinstance(msg.param_id, str) else \
                        msg.param_id.decode('utf-8', 'ignore').strip('\x00')
                except Exception:
                    pname = None
                field = self._watched_params.get(pname)
                if field:
                    t[field] = float(msg.param_value)

            elif msg_type == 'HEARTBEAT':
                # Only read mode from the vehicle itself (target_system), not
                # from other systems on the MAVLink network (GCS, MAVProxy
                # modules, etc.) that can send heartbeats with different
                # base_mode/custom_mode values and corrupt the dashboard.
                if self.connection is not None and \
                        msg.get_srcSystem() != self.connection.target_system:
                    return
                t['armed'] = bool(msg.base_mode & mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
                try:
                    t['mode'] = mavutil.mode_string_v10(msg)
                except Exception:
                    pass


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
