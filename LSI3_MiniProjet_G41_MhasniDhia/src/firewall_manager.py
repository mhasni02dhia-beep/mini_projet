
import json
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
PROOFS_DIR = BASE_DIR / "proofs"

BASELINE_FILE = PROOFS_DIR / "baseline.json"
APPLY_FILE = PROOFS_DIR / "apply_rules.ps1"
ROLLBACK_FILE = PROOFS_DIR / "rollback_rules.ps1"


def load_baseline():
    if not BASELINE_FILE.exists():
        raise FileNotFoundError("baseline.json introuvable.")

    with open(BASELINE_FILE, encoding="utf-8") as file:
        return json.load(file)


def generate_rules():
    baseline = load_baseline()

    group = baseline["group"]
    legitimate_port = int(baseline["legitimate_port"])
    flows = baseline["authorized_flows"]

    if not re.fullmatch(r"G\d{1,2}", group):
        raise ValueError("Identifiant de groupe invalide.")

    if not 1 <= legitimate_port <= 65535:
        raise ValueError("Port invalide.")

    prefix = f"FSS_LSI3_{group}_"
    rules = set()

    for flow in flows:
        if flow.get("protocol", "").upper() != "TCP":
            continue

        port = int(flow["destination_port"])

        if port != legitimate_port:
            continue

        process = flow.get("process", "Inconnu")

        if process.lower() in ("inconnu", "unknown"):
            raise ValueError(
                "Processus inconnu : corriger la correlation "
                "dans profiler.py avant de generer les regles."
            )

        safe_process = re.sub(
            r"[^A-Za-z0-9_-]", "_", process
        )

        name = f"{prefix}{safe_process}_Allow_{port}"
        rules.add((name, port))

    if not rules:
        raise ValueError("Aucun flux TCP autorise.")

    apply_lines = [
        "# Regles generees par firewall_manager.py",
        "Import-Module NetSecurity",
        ""
    ]

    rollback_lines = [
        "# Suppression des regles du projet",
        "Import-Module NetSecurity",
        ""
    ]

    for name, port in sorted(rules):
        apply_lines.append(
            f"New-NetFirewallRule "
            f"-DisplayName '{name}' "
            f"-Direction Outbound "
            f"-Action Allow "
            f"-Protocol TCP "
            f"-RemoteAddress '127.0.0.1' "
            f"-RemotePort {port} "
            f"-Profile Any"
        )

        rollback_lines.append(
            f"Remove-NetFirewallRule "
            f"-DisplayName '{name}' "
            f"-ErrorAction SilentlyContinue"
        )

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)

    APPLY_FILE.write_text(
        "\n".join(apply_lines) + "\n",
        encoding="utf-8"
    )

    ROLLBACK_FILE.write_text(
        "\n".join(rollback_lines) + "\n",
        encoding="utf-8"
    )

    print("Generation terminee.")
    print("Groupe :", group)
    print("Port autorise :", legitimate_port)
    print("Nombre de regles :", len(rules))
    print("Application :", APPLY_FILE)
    print("Rollback :", ROLLBACK_FILE)


if __name__ == "__main__":
    try:
        generate_rules()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        print("ERREUR :", error)
