"""Records live telemetry from SITL and saves it as normal ("no attack")
training data, so the model learns what a real baseline looks like in this
environment rather than relying solely on an external dataset recorded
under different conditions.

Usage:
    python record_baseline.py                 # records 3 minutes (default)
    python record_baseline.py --minutes 5
    python record_baseline.py --minutes 2 --note takeoff_hover

Recording several short sessions under different conditions (idle on the
ground, hovering in GUIDED, light maneuvering) gives the model more genuine
variety than one long uniform run.
"""

import argparse
import csv
import os
import time

from mavlink_reader import MavlinkReader
from config import PROCESSED_ROOT

FEATURE_ORDER = [
    'pressure_altitude', 'latitude_deg', 'longitude_deg', 'altitude',
    'velocity', 'velocity_east', 'velocity_north', 'velocity_up',
    'orientation_x', 'orientation_y', 'orientation_z', 'orientation_w',
    'angular_velocity_x', 'angular_velocity_y', 'angular_velocity_z',
    'linear_acceleration_x', 'linear_acceleration_y', 'linear_acceleration_z',
    'magnetic_field_x', 'magnetic_field_y', 'magnetic_field_z',
]

OUTPUT_DIR = os.path.join(PROCESSED_ROOT, 'normal_baseline')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--minutes', type=float, default=3.0)
    parser.add_argument('--rate-hz', type=float, default=5.0)
    parser.add_argument('--note', type=str, default='session')
    args = parser.parse_args()

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    out_path = os.path.join(OUTPUT_DIR, f"log_baseline_{args.note}_{int(time.time())}.csv")

    reader = MavlinkReader()
    reader.start()

    print("waiting for SITL connection...")
    while not reader.connected:
        time.sleep(0.5)

    print(f"connected. recording {args.minutes} minutes of 'normal' data to: {out_path}")
    print("   (let it run and fly normally, or leave it idle - both are useful)")

    total_samples = int(args.minutes * 60 * args.rate_hz)
    interval = 1.0 / args.rate_hz

    with open(out_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['time_usec'] + FEATURE_ORDER + ['attack_enabled'])

        for i in range(total_samples):
            t = reader.get_telemetry()
            row = [int(time.time() * 1e6)] + [t.get(k, 0.0) for k in FEATURE_ORDER] + [0]
            writer.writerow(row)

            if i % (int(args.rate_hz) * 10) == 0:
                print(f"   ... {i / args.rate_hz:.0f}s / {args.minutes * 60:.0f}s")

            time.sleep(interval)

    reader.stop()
    print(f"\nsaved: {out_path}")
    print("   re-run train_mirsad_ai.py so the model learns this baseline.")


if __name__ == "__main__":
    main()
