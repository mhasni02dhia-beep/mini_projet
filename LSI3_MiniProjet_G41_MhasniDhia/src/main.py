
import argparse
import subprocess
import sys
from pathlib import Path

from profiler import capture_normal
from firewall_manager import generate_rules
from drift_detector import detect_drift


BASE_DIR = Path(__file__).resolve().parent.parent
TARGET_APP = BASE_DIR / "target_app.py"

GROUP = "G41"
INTERFACE = r"\Device\NPF_Loopback"


def run_target(mode, group, duration):
    """Lance le client de test fourni par l'enseignant."""

    command = [
        sys.executable,
        str(TARGET_APP),
        "--group", group,
        "--mode", mode
    ]

    process = subprocess.Popen(
        command,
        cwd=str(BASE_DIR)
    )

    return process


def run_profile(group, duration):
    print("\n========== PHASE 1 : PROFILAGE ==========")

    process = run_target("normal", group, duration)

    try:
        capture_normal(group, duration, INTERFACE)
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)


def run_firewall():
    print("\n========== PHASE 2 : PARE-FEU ==========")
    generate_rules()


def run_drift(group, duration, block):
    print("\n========== PHASE 3 : DETECTION ==========")

    process = run_target("drift", group, duration)

    try:
        detect_drift(group, duration, INTERFACE, block)
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)


def run_all(group, duration, block):
    run_profile(group, duration)
    run_firewall()
    run_drift(group, duration, block)

    print("\n========== PROJET TERMINE ==========")


def main():
    parser = argparse.ArgumentParser(
        description="LSI3 - App Traffic Profiler"
    )

    parser.add_argument(
        "action",
        choices=["profile", "firewall", "drift", "all"]
    )

    parser.add_argument("--group", default=GROUP)
    parser.add_argument("--duration", type=int, default=20)
    parser.add_argument("--block", action="store_true")

    args = parser.parse_args()

    group = args.group.upper()

    if not group.startswith("G") or not group[1:].isdigit():
        parser.error("Groupe invalide. Exemple : G41")

    if args.duration <= 0:
        parser.error("La duree doit etre positive.")

    if not TARGET_APP.exists():
        parser.error("target_app.py introuvable.")

    try:
        if args.action == "profile":
            run_profile(group, args.duration)

        elif args.action == "firewall":
            run_firewall()

        elif args.action == "drift":
            run_drift(group, args.duration, args.block)

        elif args.action == "all":
            run_all(group, args.duration, args.block)

    except Exception as error:
        print(f"\nERREUR : {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
