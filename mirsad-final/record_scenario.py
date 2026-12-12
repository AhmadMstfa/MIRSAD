"""Records real training data for any of the four attack scenarios directly
from SITL - a fast alternative when no matching external dataset is
available.

Start the attack first (from the Red Team console or attacks.py), then run
this script while it's active, or vice versa:

    python record_scenario.py --attack-type gps_spoofing --minutes 5
    python record_scenario.py --attack-type signal_jamming --minutes 5
    python record_scenario.py --attack-type command_injection --minutes 5
    python record_scenario.py --attack-type parameter_tampering --minutes 5

Each run is saved automatically under Mirsad_Data/<scenario>/ with
attack_enabled=1 for every row, since the scenario is assumed active for
the whole recording.

This script only records telemetry; it does not start the attack itself.
Make sure the attack is actually running (via /attack-console or attacks.py)
before or during recording, or the telemetry won't reflect it.
"""

import argparse
import csv
import os
import time

from mavlink_reader import MavlinkReader
from config import PROCESSED_ROOT as DATA_ROOT

FEATURE_ORDER = [
    'pressure_altitude', 'latitude_deg', 'longitude_deg', 'altitude',
    'velocity', 'velocity_east', 'velocity_north', 'velocity_up',
    'orientation_x', 'orientation_y', 'orientation_z', 'orientation_w',
    'angular_velocity_x', 'angular_velocity_y', 'angular_velocity_z',
    'linear_acceleration_x', 'linear_acceleration_y', 'linear_acceleration_z',
    'magnetic_field_x', 'magnetic_field_y', 'magnetic_field_z',
]

VALID_SCENARIOS = ['gps_spoofing', 'signal_jamming', 'command_injection', 'parameter_tampering']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--attack-type', required=True, choices=VALID_SCENARIOS)
    parser.add_argument('--minutes', type=float, default=5.0)
    parser.add_argument('--rate-hz', type=float, default=5.0)
    args = parser.parse_args()

    out_dir = os.path.join(DATA_ROOT, args.attack_type)
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"log_recorded_{int(time.time())}.csv")

    reader = MavlinkReader()
    reader.start()

    print("waiting for SITL connection...")
    while not reader.connected:
        time.sleep(0.5)

    print(f"connected. recording {args.minutes} minutes for '{args.attack_type}' to: {out_path}")
    print("   make sure the attack is actually running (via /attack-console) for this to be useful.")

    total_samples = int(args.minutes * 60 * args.rate_hz)
    interval = 1.0 / args.rate_hz

    with open(out_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['time_usec'] + FEATURE_ORDER + ['attack_enabled'])

        for i in range(total_samples):
            t = reader.get_telemetry()
            row = [int(time.time() * 1e6)] + [t.get(k, 0.0) for k in FEATURE_ORDER] + [1]
            writer.writerow(row)

            if i % (int(args.rate_hz) * 10) == 0:
                print(f"   ... {i / args.rate_hz:.0f}s / {args.minutes * 60:.0f}s")

            time.sleep(interval)

    reader.stop()
    print(f"\nsaved: {out_path}")
    print("   re-run train_mirsad_ai.py to fold this scenario into the multi-class model.")


if __name__ == "__main__":
    main()
