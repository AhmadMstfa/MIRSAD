"""Zero-SITL replay reader for demos, offline testing, and verification.

Streams real recorded flight telemetry (ACE benign/spoofing CSVs) and real
GUIDE/HCRL MAVLink message-ID captures (.npy / .tlog) into the detection stack
without requiring ArduPilot SITL or MAVProxy.
"""

from collections import deque
import math
import os
import threading
import time

import numpy as np
import pandas as pd

try:
    from config import DATA_ROOT, PROCESSED_ROOT
except ImportError:
    DATA_ROOT = "Mirsad_Data"
    PROCESSED_ROOT = "Mirsad_Data/processed"

from protocol_features import WINDOW_SIZE as _PROTO_WINDOW

REPLAY_SCENARIOS = (
    "normal",
    "gps_spoofing",
    "signal_jamming",
    "mavlink_flooding",
    "command_injection",
    "parameter_tampering",
)


class _SimulatedMav:
    def __init__(self, reader):
        self._reader = reader

    def param_set_send(self, target_system, target_component, param_id, param_value, param_type):
        name = param_id.decode("utf-8", "ignore").strip("\x00") if isinstance(param_id, bytes) else str(param_id)
        self._reader._on_sim_param_set(name, float(param_value))

    def command_long_send(self, target_system, target_component, command, confirmation, *params):
        # 20 = MAV_CMD_NAV_RETURN_TO_LAUNCH, 21 = MAV_CMD_NAV_LAND
        if int(command) == 20:
            self._reader._on_sim_mode_change("RTL")
        elif int(command) == 21:
            self._reader._on_sim_mode_change("LAND")

    def setup_signing_send(self, target_system, target_component, secret_key, initial_timestamp):
        self._reader._on_sim_signing(initial_timestamp)


class SimulatedReplayConnection:
    """Minimal MAVLink connection stub so countermeasures run end-to-end in replay mode."""

    def __init__(self, reader):
        self.target_system = 1
        self.target_component = 1
        self.mav = _SimulatedMav(reader)
        self._reader = reader

    def set_mode(self, mode):
        self._reader._on_sim_mode_change(str(mode).upper())

    def setup_signing(self, secret_key, sign_outgoing=True):
        self._reader._on_sim_signing(None)


class ReplayReader:
    """Drop-in replacement for MavlinkReader driven by recorded logs and captures."""

    is_replay = True

    def __init__(self, speed=1.0, initial_scenario="normal", csv_path=None, tlog_path=None):
        self.speed = max(0.1, float(speed))
        self.scenario = initial_scenario if initial_scenario in REPLAY_SCENARIOS else "normal"
        self.connected = True
        self.connection = SimulatedReplayConnection(self)

        self._lock = threading.Lock()
        self._stop_flag = threading.Event()
        self._thread = None
        self._msg_id_window = deque(maxlen=_PROTO_WINDOW)
        self._step_idx = 0
        self._scenario_tick = 0

        self._sim_mode = "AUTO"
        self._sim_params = {
            "WPNAV_SPEED": 450.0,
            "FENCE_ENABLE": 1.0,
            "FS_THR_ENABLE": 1.0,
        }
        self._signing_enabled = False

        self._baseline_rows = self._load_telemetry_rows(
            csv_path or os.path.join(PROCESSED_ROOT, "normal_baseline",
                                     "log_ingested_ace-benign-log_0_2033-8-19-16-27-30.csv")
        )
        self._spoof_rows = self._load_spoof_rows(
            os.path.join(PROCESSED_ROOT, "gps_spoofing",
                         "log_ingested_ace-spoofing-hackrf-log_5_2033-8-19-17-14-18.csv")
        )

        self._normal_ids = self._load_protocol_ids(
            tlog_path or os.path.join(DATA_ROOT, "incoming_datasets", "normal_baseline",
                                      "hitl_100000_normal_sequences.npy"),
            fallback=[0, 1, 24, 30, 31, 32, 33, 36, 42, 74, 105, 140, 141],
        )
        self._jam_flood_ids = self._load_protocol_ids(
            os.path.join(DATA_ROOT, "incoming_datasets", "mavlink_flooding",
                         "hitl_100000_ping_sequences.npy"),
            fallback=[4] * 50,
        )
        self._ping_flood_ids = self._load_protocol_ids(
            os.path.join(DATA_ROOT, "incoming_datasets", "mavlink_flooding",
                         "hitl_100000_ping_sequences.npy"),
            fallback=[4] * 50,
        )

        self.telemetry = self._default_telemetry()
        self.step_once()

    @staticmethod
    def _default_telemetry():
        return {
            "latitude_deg": 30.0444,
            "longitude_deg": 31.2357,
            "altitude": 120.0,
            "relative_alt": 45.0,
            "groundspeed": 8.5,
            "airspeed": 9.0,
            "heading": 90.0,
            "roll": 0.01,
            "pitch": 0.02,
            "yaw": 1.57,
            "battery_voltage": 15.8,
            "battery_remaining": 82.0,
            "gps_fix_type": 3,
            "satellites_visible": 11,
            "hdop": 0.9,
            "ekf_pos_horiz_variance": 0.08,
            "ekf_vel_variance": 0.05,
            "radio_rssi": 205.0,
            "radio_noise": 28.0,
            "radio_txbuf": 95.0,
            "mode": "AUTO",
            "armed": True,
            "timestamp": time.time(),
            "velocity": 8.5,
            "velocity_east": 6.0,
            "velocity_north": 6.0,
            "velocity_up": 0.1,
            "orientation_x": 0.0,
            "orientation_y": 0.0,
            "orientation_z": 0.0,
            "orientation_w": 1.0,
            "angular_velocity_x": 0.01,
            "angular_velocity_y": 0.01,
            "angular_velocity_z": 0.02,
            "linear_acceleration_x": 0.1,
            "linear_acceleration_y": 0.05,
            "linear_acceleration_z": -9.8,
            "magnetic_field_x": 0.2,
            "magnetic_field_y": 0.0,
            "magnetic_field_z": 0.4,
            "pressure_altitude": 120.0,
            "param_wpnav_speed": 450.0,
            "param_fence_enable": 1.0,
            "param_fs_thr_enable": 1.0,
            "operator_commanded_mode": None,
            "operator_command_ts": 0.0,
            "failsafe_active": False,
            "last_failsafe_ts": 0.0,
            "last_failsafe_reason": None,
            "last_cmd_src_sysid": None,
            "last_cmd_mode": None,
            "last_cmd_ts": 0.0,
        }

    @staticmethod
    def _load_telemetry_rows(path):
        if path and os.path.exists(path):
            try:
                df = pd.read_csv(path, nrows=2500)
                return df.to_dict("records")
            except Exception as e:
                print(f"[replay_reader] failed reading {path}: {e}")
        return []

    @staticmethod
    def _load_spoof_rows(path):
        if path and os.path.exists(path):
            try:
                df = pd.read_csv(path, nrows=2500)
                if "attack_enabled" in df:
                    atk = df[df["attack_enabled"].astype(float) > 0]
                    if not atk.empty:
                        return atk.to_dict("records")
                return df.to_dict("records")
            except Exception as e:
                print(f"[replay_reader] failed reading {path}: {e}")
        return []

    @staticmethod
    def _load_protocol_ids(path, fallback):
        if path and os.path.exists(path):
            try:
                ext = os.path.splitext(path)[1].lower()
                if ext == ".npy":
                    arr = np.load(path, allow_pickle=False)
                    return [int(x) for x in np.asarray(arr).ravel()[:20000]]
                from mavlink_bytestream import extract_msg_ids_from_file
                ids = extract_msg_ids_from_file(path)
                if ids:
                    return ids[:20000]
            except Exception as e:
                print(f"[replay_reader] failed reading {path}: {e}")
        return list(fallback)

    def _on_sim_param_set(self, name, value):
        with self._lock:
            self._sim_params[name] = value
            if name == "WPNAV_SPEED":
                self.telemetry["param_wpnav_speed"] = value
            elif name == "FENCE_ENABLE":
                self.telemetry["param_fence_enable"] = value
            elif name == "FS_THR_ENABLE":
                self.telemetry["param_fs_thr_enable"] = value
            # Restoring safe parameters resolves parameter tampering replay.
            if (self.scenario == "parameter_tampering"
                    and self._sim_params.get("WPNAV_SPEED", 0) <= 1000.0
                    and self._sim_params.get("FENCE_ENABLE", 0) >= 1.0
                    and self._sim_params.get("FS_THR_ENABLE", 0) >= 1.0):
                self.scenario = "normal"
                self._scenario_tick = 0

    def _on_sim_mode_change(self, mode):
        with self._lock:
            self._sim_mode = mode
            self.telemetry["mode"] = mode

    def _on_sim_signing(self, initial_timestamp):
        with self._lock:
            self._signing_enabled = True

    def record_operator_command(self, mode: str, ts: float | None = None):
        if not mode:
            return
        with self._lock:
            self.telemetry["operator_commanded_mode"] = str(mode).upper()
            self.telemetry["operator_command_ts"] = float(ts if ts is not None else time.time())

    def set_scenario(self, scenario: str):
        if scenario not in REPLAY_SCENARIOS:
            return {"error": f"unknown replay scenario: {scenario}"}, 404
        with self._lock:
            self.scenario = scenario
            self._scenario_tick = 0
            self._msg_id_window.clear()
            if scenario == "normal":
                self._sim_mode = "AUTO"
                self._sim_params["WPNAV_SPEED"] = 450.0
                self._sim_params["FENCE_ENABLE"] = 1.0
                self._sim_params["FS_THR_ENABLE"] = 1.0
                self.telemetry["last_cmd_src_sysid"] = None
                self.telemetry["last_cmd_mode"] = None
                self.telemetry["last_cmd_ts"] = 0.0
                self.telemetry["ekf_pos_horiz_variance"] = 0.08
                self.telemetry["radio_rssi"] = 205.0
                self.telemetry["radio_noise"] = 28.0
            elif scenario == "parameter_tampering":
                self._sim_params["WPNAV_SPEED"] = 2000.0
                self._sim_params["FENCE_ENABLE"] = 0.0
                self._sim_params["FS_THR_ENABLE"] = 0.0
            elif scenario == "command_injection":
                self._sim_mode = "AUTO"
        return {"status": "started" if scenario != "normal" else "stopped", "scenario": scenario}, 200

    def start(self):
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self._thread

    def stop(self):
        self._stop_flag.set()

    def get_telemetry(self):
        with self._lock:
            return dict(self.telemetry)

    def get_msg_id_window(self):
        with self._lock:
            return list(self._msg_id_window)

    def step_once(self):
        """Advance replay by one 5 Hz telemetry frame (thread-safe, usable in tests)."""
        with self._lock:
            now = time.time()
            t = self.telemetry
            if self._baseline_rows:
                row = self._baseline_rows[self._step_idx % len(self._baseline_rows)]
                for k in (
                    "pressure_altitude", "latitude_deg", "longitude_deg", "altitude",
                    "velocity", "velocity_east", "velocity_north", "velocity_up",
                    "orientation_x", "orientation_y", "orientation_z", "orientation_w",
                    "angular_velocity_x", "angular_velocity_y", "angular_velocity_z",
                    "linear_acceleration_x", "linear_acceleration_y", "linear_acceleration_z",
                    "magnetic_field_x", "magnetic_field_y", "magnetic_field_z",
                ):
                    if k in row and row[k] is not None and math.isfinite(float(row[k])):
                        t[k] = float(row[k])
                t["groundspeed"] = float(math.hypot(t["velocity_east"], t["velocity_north"]))
                t["relative_alt"] = 45.0
                t["heading"] = (math.degrees(math.atan2(t["velocity_east"], t["velocity_north"])) + 360.0) % 360.0
            else:
                angle = self._step_idx * 0.05
                t["latitude_deg"] = 30.0444 + 0.0005 * math.sin(angle)
                t["longitude_deg"] = 31.2357 + 0.0005 * math.cos(angle)
                t["relative_alt"] = 45.0

            t["timestamp"] = now
            t["armed"] = True
            t["mode"] = self._sim_mode
            t["gps_fix_type"] = 3
            t["satellites_visible"] = 11
            t["hdop"] = 0.9
            t["ekf_pos_horiz_variance"] = 0.08
            t["radio_rssi"] = 205.0
            t["radio_noise"] = 28.0
            t["param_wpnav_speed"] = self._sim_params.get("WPNAV_SPEED", 450.0)
            t["param_fence_enable"] = self._sim_params.get("FENCE_ENABLE", 1.0)
            t["param_fs_thr_enable"] = self._sim_params.get("FS_THR_ENABLE", 1.0)

            seq = self._normal_ids
            chunk_size = 15

            if self.scenario == "gps_spoofing":
                # Inject a real recorded spoofing coordinate jump + EKF divergence.
                if self._spoof_rows and self._scenario_tick % 2 == 1:
                    sr = self._spoof_rows[self._scenario_tick % len(self._spoof_rows)]
                    t["latitude_deg"] = float(sr.get("latitude_deg", t["latitude_deg"]))
                    t["longitude_deg"] = float(sr.get("longitude_deg", t["longitude_deg"]))
                else:
                    t["latitude_deg"] += 0.004 * ((self._scenario_tick % 3) + 1)
                t["ekf_pos_horiz_variance"] = 1.25
            elif self.scenario == "signal_jamming":
                t["radio_rssi"] = 12.0
                t["radio_noise"] = 195.0
                seq = self._jam_flood_ids
                chunk_size = 25
            elif self.scenario == "mavlink_flooding":
                seq = self._ping_flood_ids
                chunk_size = 25
            elif self.scenario == "command_injection":
                if self._scenario_tick >= 1:
                    self._sim_mode = "LAND"
                    t["mode"] = "LAND"
                    t["last_cmd_src_sysid"] = 99
                    t["last_cmd_mode"] = "LAND"
                    t["last_cmd_ts"] = now
            elif self.scenario == "parameter_tampering":
                t["param_wpnav_speed"] = self._sim_params.get("WPNAV_SPEED", 2000.0)
                t["param_fence_enable"] = self._sim_params.get("FENCE_ENABLE", 0.0)
                t["param_fs_thr_enable"] = self._sim_params.get("FS_THR_ENABLE", 0.0)

            start = (self._step_idx * chunk_size) % max(1, len(seq))
            for k in range(chunk_size):
                self._msg_id_window.append(int(seq[(start + k) % len(seq)]))

            self._step_idx += 1
            self._scenario_tick += 1

    def _run(self):
        interval = 0.2 / self.speed
        while not self._stop_flag.is_set():
            self.step_once()
            time.sleep(interval)
