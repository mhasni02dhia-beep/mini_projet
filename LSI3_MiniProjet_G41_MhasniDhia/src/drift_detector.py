
import argparse
import json
from datetime import datetime
from pathlib import Path

import psutil
from scapy.all import conf, sniff, wrpcap, IP, TCP


BASE_DIR = Path(__file__).resolve().parent.parent
PROOFS_DIR = BASE_DIR / "proofs"

BASELINE_FILE = PROOFS_DIR / "baseline.json"
CAPTURE_FILE = PROOFS_DIR / "capture_drift.pcapng"
ALERT_FILE = PROOFS_DIR / "alerts.log"

conf.use_pcap = True


def load_baseline():
    with open(BASELINE_FILE, encoding="utf-8") as file:
        return json.load(file)


def get_process(pid):
    if not pid:
        return "Inconnu"

    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Inconnu"


def block_anomaly(group, port):
    """Genere un script PowerShell de blocage cible."""

    name = f"FSS_LSI3_{group}_Block_{port}"

    script = (
        "Import-Module NetSecurity\n"
        f"New-NetFirewallRule "
        f"-DisplayName '{name}' "
        "-Direction Outbound "
        "-Action Block "
        "-Protocol TCP "
        "-RemoteAddress '127.0.0.1' "
        f"-RemotePort {port} "
        "-Profile Any\n"
    )

    path = PROOFS_DIR / "block_anomaly.ps1"
    path.write_text(script, encoding="utf-8")

    print("Script de blocage genere :", path)
    print("Application manuelle necessaire.")


def detect_drift(group, duration, interface, block):
    baseline = load_baseline()

    if baseline["group"] != group:
        raise ValueError("Le groupe ne correspond pas a la baseline.")

    legitimate_port = int(baseline["legitimate_port"])
    anomaly_port = 8100 + int(group[1:])

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)

    packets = []
    alerts = []
    known_flows = set()

    for flow in baseline["authorized_flows"]:
        known_flows.add((
            flow["protocol"],
            flow["destination_ip"],
            int(flow["destination_port"])
        ))

    print("Surveillance du trafic...")
    print("Groupe :", group)
    print("Port normal :", legitimate_port)
    print("Port anormal :", anomaly_port)
    print("Duree :", duration)

    def analyze_packet(packet):
        if IP not in packet or TCP not in packet:
            return

        ip = packet[IP]
        tcp = packet[TCP]

        if ip.src != "127.0.0.1" or ip.dst != "127.0.0.1":
            return

        destination_port = int(tcp.dport)

        if destination_port == legitimate_port:
            return

        if destination_port != anomaly_port:
            return

        packets.append(packet)

        alert = {
            "timestamp": datetime.now().astimezone().isoformat(),
            "group": group,
            "type": "ANOMALY",
            "protocol": "TCP",
            "source_ip": ip.src,
            "destination_ip": ip.dst,
            "source_port": int(tcp.sport),
            "destination_port": destination_port,
            "process": get_process(None),
            "message": "Connexion vers le port anormal detectee."
        }

        alerts.append(alert)

        print("ALERTE :", alert)

    sniff(
        iface=interface,
        filter="tcp",
        prn=analyze_packet,
        timeout=duration,
        store=False
    )

    if packets:
        wrpcap(str(CAPTURE_FILE), packets)

    with open(ALERT_FILE, "a", encoding="utf-8") as file:
        for alert in alerts:
            file.write(json.dumps(alert, ensure_ascii=False) + "\n")

    print("\nSurveillance terminee.")
    print("Anomalies detectees :", len(alerts))
    print("Journal :", ALERT_FILE)
    print("Capture :", CAPTURE_FILE)

    if block and alerts:
        block_anomaly(group, anomaly_port)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", required=True)
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument(
        "--iface",
        default=r"\Device\NPF_Loopback"
    )
    parser.add_argument("--block", action="store_true")

    args = parser.parse_args()

    if args.duration <= 0:
        parser.error("La duree doit etre positive.")

    group = args.group.upper()

    if not group.startswith("G") or not group[1:].isdigit():
        parser.error("Groupe invalide.")

    detect_drift(
        group,
        args.duration,
        args.iface,
        args.block
    )


if __name__ == "__main__":
    main()
