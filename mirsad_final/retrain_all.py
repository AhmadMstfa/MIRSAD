"""Fast, resumable training entry point for Mirsad.

Run ``python retrain_all.py``.  It deliberately samples large raw datasets;
using every row of multi-GB flight logs makes a demo model slower, not better.
"""
import argparse
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def run(args):
    print("\n" + "=" * 78)
    print(">", " ".join(args))
    print("=" * 78)
    return subprocess.run([sys.executable, *args], check=False).returncode == 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="rebuild processed files even when unchanged")
    parser.add_argument("--quick", action="store_true", help="use smaller samples for a fast rehearsal")
    args = parser.parse_args()

    ingest_args = ["ingest_all.py"]
    if args.force:
        ingest_args.append("--force")
    if args.quick:
        ingest_args.append("--quick")

    ok_ingest = run(ingest_args)
    ok_telemetry = run(["train_mirsad_ai.py", *( ["--quick"] if args.quick else [])])
    ok_protocol = run(["train_protocol_model.py", *( ["--quick"] if args.quick else [])])

    if all((ok_ingest, ok_telemetry, ok_protocol)):
        print("\nTraining complete. Start the dashboard with: python app.py")
    else:
        print("\nOne stage failed; see the stage output above. Existing models were not deleted.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
