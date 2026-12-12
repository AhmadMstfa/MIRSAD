"""Layer 1 features that don't give away where a log was recorded.

The first telemetry model was trained on every column in the processed CSVs,
including latitude, longitude, altitude, orientation and the magnetic field.
The GPS-spoofing data was flown near Zurich and the normal and jamming data
in Japan, so the model learned the place, not the attack: latitude above 40
alone picks out the spoofing class with about 97% precision. The datasets
also disagree on sign conventions (vertical acceleration is +9.8 in one and
-9.7 in the other), which is another shortcut.

So Layer 1 only gets features that mean the same thing on any vehicle,
anywhere: magnitudes and speeds. The same function runs in training
(train_mirsad_ai.py, evaluate_models.py) and live (ai_engine.py), so a row is
described the same way in both places.
"""

import math

# The only columns Layer 1 may train on.
LAYER1_FEATURES = [
    'velocity',                  # speed over ground
    'horizontal_speed',          # from the north/east components
    'velocity_up',
    'linear_acceleration_norm',  # |a|, independent of axis sign convention
    'angular_velocity_norm',     # |w|
]

# Kept out on purpose, with the reason, so nobody adds them back by accident.
EXCLUDED_FEATURES = {
    'latitude_deg': 'location',
    'longitude_deg': 'location',
    'altitude': 'location (terrain height)',
    'pressure_altitude': 'location (terrain height)',
    'orientation_x': 'heading of that dataset\'s flights',
    'orientation_y': 'heading of that dataset\'s flights',
    'orientation_z': 'heading of that dataset\'s flights',
    'orientation_w': 'heading of that dataset\'s flights',
    'magnetic_field_x': 'location and sensor units',
    'magnetic_field_y': 'location and sensor units',
    'magnetic_field_z': 'location and sensor units',
    'linear_acceleration_x': 'axis sign convention differs between datasets',
    'linear_acceleration_y': 'axis sign convention differs between datasets',
    'linear_acceleration_z': 'axis sign convention differs between datasets',
    'velocity_east': 'direction of that dataset\'s flights',
    'velocity_north': 'direction of that dataset\'s flights',
}


def _f(row, key):
    try:
        value = float(row.get(key, 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return value if math.isfinite(value) else 0.0


def add_derived_features(row: dict) -> dict:
    """Return a copy of a telemetry dict with the derived Layer 1 columns added."""
    out = dict(row)
    ax, ay, az = (_f(row, f'linear_acceleration_{a}') for a in 'xyz')
    wx, wy, wz = (_f(row, f'angular_velocity_{a}') for a in 'xyz')
    ve, vn = _f(row, 'velocity_east'), _f(row, 'velocity_north')
    out['linear_acceleration_norm'] = math.sqrt(ax * ax + ay * ay + az * az)
    out['angular_velocity_norm'] = math.sqrt(wx * wx + wy * wy + wz * wz)
    out['horizontal_speed'] = math.sqrt(ve * ve + vn * vn)
    out['velocity'] = _f(row, 'velocity')
    out['velocity_up'] = _f(row, 'velocity_up')
    return out


def add_derived_columns(df):
    """Same as add_derived_features, for a pandas DataFrame (training)."""
    import numpy as np
    import pandas as pd

    def col(name):
        if name in df:
            return pd.to_numeric(df[name], errors='coerce').replace([np.inf, -np.inf], np.nan).fillna(0.0)
        return pd.Series(0.0, index=df.index)

    out = df.copy()
    out['linear_acceleration_norm'] = np.sqrt(sum(col(f'linear_acceleration_{a}') ** 2 for a in 'xyz'))
    out['angular_velocity_norm'] = np.sqrt(sum(col(f'angular_velocity_{a}') ** 2 for a in 'xyz'))
    out['horizontal_speed'] = np.sqrt(col('velocity_east') ** 2 + col('velocity_north') ** 2)
    out['velocity'] = col('velocity')
    out['velocity_up'] = col('velocity_up')
    return out
