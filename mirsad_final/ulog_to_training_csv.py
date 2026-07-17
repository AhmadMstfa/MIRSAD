"""Converts .ulg files (PX4 ULog, the format used by the "HITL UAV DoS &
GPS Spoofing Attacks" dataset) into the CSV schema Mirsad trains on (exact
FEATURE_ORDER columns), with an optional time window marking the attack.

Usage:
    python ulog_to_training_csv.py <file.ulg> --attack-type jamming \
        --attack-start 172 --out Mirsad_Data/signal_jamming/log_real_jamming.csv

    python ulog_to_training_csv.py <file.ulg> --attack-type none \
        --out Mirsad_Data/normal_baseline/log_real_benign.csv
"""

import argparse
import numpy as np
import pandas as pd
from pyulog import ULog

FEATURE_ORDER = [
    'pressure_altitude', 'latitude_deg', 'longitude_deg', 'altitude',
    'velocity', 'velocity_east', 'velocity_north', 'velocity_up',
    'orientation_x', 'orientation_y', 'orientation_z', 'orientation_w',
    'angular_velocity_x', 'angular_velocity_y', 'angular_velocity_z',
    'linear_acceleration_x', 'linear_acceleration_y', 'linear_acceleration_z',
    'magnetic_field_x', 'magnetic_field_y', 'magnetic_field_z',
]


def topic_df(ulog, name, cols, rename=None):
    d = ulog.get_dataset(name).data
    out = pd.DataFrame({c: d[c] for c in cols})
    if rename:
        out = out.rename(columns=rename)
    out['t'] = d['timestamp']
    return out.sort_values('t')


def convert(ulog_path, attack_start=None, attack_end=None, rate_hz=5.0):
    u = ULog(ulog_path)

    gpos = topic_df(u, 'vehicle_global_position', ['timestamp', 'lat', 'lon', 'alt'],
                     {'lat': 'latitude_deg', 'lon': 'longitude_deg', 'alt': 'altitude'})
    lpos = topic_df(u, 'vehicle_local_position', ['timestamp', 'vx', 'vy', 'vz'])
    att = topic_df(u, 'vehicle_attitude', ['timestamp', 'q[0]', 'q[1]', 'q[2]', 'q[3]'],
                    {'q[0]': 'orientation_w', 'q[1]': 'orientation_x',
                     'q[2]': 'orientation_y', 'q[3]': 'orientation_z'})
    angvel = topic_df(u, 'vehicle_angular_velocity', ['timestamp', 'xyz[0]', 'xyz[1]', 'xyz[2]'],
                       {'xyz[0]': 'angular_velocity_x', 'xyz[1]': 'angular_velocity_y',
                        'xyz[2]': 'angular_velocity_z'})
    imu = topic_df(u, 'vehicle_imu',
                    ['timestamp', 'delta_velocity[0]', 'delta_velocity[1]', 'delta_velocity[2]', 'delta_velocity_dt'])
    mag = topic_df(u, 'vehicle_magnetometer',
                    ['timestamp', 'magnetometer_ga[0]', 'magnetometer_ga[1]', 'magnetometer_ga[2]'],
                    {'magnetometer_ga[0]': 'magnetic_field_x', 'magnetometer_ga[1]': 'magnetic_field_y',
                     'magnetometer_ga[2]': 'magnetic_field_z'})
    baro = topic_df(u, 'vehicle_air_data', ['timestamp', 'baro_alt_meter'],
                     {'baro_alt_meter': 'pressure_altitude'})

    # true linear acceleration = delta_velocity / delta_velocity_dt (dt in microseconds)
    imu['linear_acceleration_x'] = imu['delta_velocity[0]'] / (imu['delta_velocity_dt'] / 1e6)
    imu['linear_acceleration_y'] = imu['delta_velocity[1]'] / (imu['delta_velocity_dt'] / 1e6)
    imu['linear_acceleration_z'] = imu['delta_velocity[2]'] / (imu['delta_velocity_dt'] / 1e6)

    # uniform time grid at rate_hz, spanning the shared timestamp range
    t0 = max(df['t'].min() for df in [gpos, lpos, att, angvel, imu, mag, baro])
    t1 = min(df['t'].max() for df in [gpos, lpos, att, angvel, imu, mag, baro])
    grid = np.arange(t0, t1, int(1e6 / rate_hz)).astype(np.int64)
    base = pd.DataFrame({'t': grid}).sort_values('t')

    def merge_nearest(base_df, other_df, cols):
        other_df = other_df.copy()
        other_df['t'] = other_df['t'].astype(np.int64)
        return pd.merge_asof(base_df, other_df[['t'] + cols], on='t', direction='nearest')

    out = base.copy()
    out = merge_nearest(out, gpos, ['latitude_deg', 'longitude_deg', 'altitude'])
    out = merge_nearest(out, lpos, ['vx', 'vy', 'vz'])
    out = merge_nearest(out, att, ['orientation_w', 'orientation_x', 'orientation_y', 'orientation_z'])
    out = merge_nearest(out, angvel, ['angular_velocity_x', 'angular_velocity_y', 'angular_velocity_z'])
    out = merge_nearest(out, imu, ['linear_acceleration_x', 'linear_acceleration_y', 'linear_acceleration_z'])
    out = merge_nearest(out, mag, ['magnetic_field_x', 'magnetic_field_y', 'magnetic_field_z'])
    out = merge_nearest(out, baro, ['pressure_altitude'])

    # PX4 local position (NED): vx=North, vy=East, vz=Down
    out['velocity_north'] = out['vx']
    out['velocity_east'] = out['vy']
    out['velocity_up'] = -out['vz']
    out['velocity'] = np.sqrt(out['vx']**2 + out['vy']**2 + out['vz']**2)

    out['time_usec'] = out['t']
    t_rel = (out['t'] - out['t'].iloc[0]) / 1e6  # seconds relative to log start

    if attack_start is None:
        out['attack_enabled'] = 0
    else:
        end = attack_end if attack_end is not None else t_rel.iloc[-1]
        out['attack_enabled'] = ((t_rel >= attack_start) & (t_rel <= end)).astype(int)

    return out[['time_usec'] + FEATURE_ORDER + ['attack_enabled']]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('ulog_path')
    parser.add_argument('--attack-start', type=float, default=None,
                         help='attack start time in seconds relative to log start (omit if no attack)')
    parser.add_argument('--attack-end', type=float, default=None)
    parser.add_argument('--rate-hz', type=float, default=5.0)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()

    df = convert(args.ulog_path, args.attack_start, args.attack_end, args.rate_hz)
    df.to_csv(args.out, index=False)
    print(f"saved: {args.out}  ({len(df)} rows)")
    print(f"   attack_enabled distribution:\n{df['attack_enabled'].value_counts()}")


if __name__ == "__main__":
    main()
