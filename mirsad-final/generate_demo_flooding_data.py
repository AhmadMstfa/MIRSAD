"""Write the synthetic MAVLink flooding sequence used for scenario 4.

There is no public capture for MAVLink flooding, so this is generated: normal
background traffic with heartbeat bursts mixed in. It is demo data and the
README says so. Replace it with a real capture when one is available.
"""
from pathlib import Path
import numpy as np

rng = np.random.default_rng(42)
out = Path("Mirsad_Data/incoming_datasets/mavlink_flooding")
out.mkdir(parents=True, exist_ok=True)
# MAVLink HEARTBEAT is ID 0.  Short background traffic plus repeated bursts
# represents a traffic-rate/flooding signature for the controlled demo.
background = rng.choice([0, 1, 24, 30, 33, 74, 76], size=8_000)
bursts = np.concatenate([np.full(500, 0, dtype=np.int16), rng.choice([0, 1, 24], size=40)] * 12)
np.save(out / "DEMO_SYNTHETIC_MAVLINK_FLOODING.npy", np.concatenate([background, bursts]).astype(np.int16))
print(f"Created {out / 'DEMO_SYNTHETIC_MAVLINK_FLOODING.npy'}")
print("Demo-only data: replace it with a real labelled capture after the competition.")
