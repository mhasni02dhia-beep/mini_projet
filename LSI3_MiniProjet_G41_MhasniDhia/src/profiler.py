
import argparse
import json
from datetime import datetime
from pathlib import Path

import psutil
from scapy.all import conf, sniff, wrpcap, IP, TCP


BASE_DIR = Path(__file__).resolve().parent.parent
PROOFS_DIR = BASE_DIR / "proofs"
BASELINE_FILE = PROOFS_DIR / "baseline.json"
CAPTURE_FILE = PROOFS_DIR / "capture_normal.pcapng"

conf.use_pcap = True


def get_process_name(src_port, dst_port):
    """Associe un flux TCP a un processus Windows."""

    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.pid is None or not conn.laddr:
                continue

            if conn.laddr.port == src_port:
                try:
                    return psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            if conn.laddr.port == dst_port and conn.status == "LISTEN":
                try:
                    return psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

    except psutil.AccessDenied:
        print("Attention : lancer PowerShell en administrateur.")

    return "Inconnu"


def capture_normal(group, duration, interface):
    number = int(group[1:])
    legitimate_port = 8000 + number

    PROOFS_DIR.mkdir(parents=True, exist_ok=True)

    packets = []
    flows = {}

    print(f"Groupe : {group}")
    print(f"Port legitime : {legitimate_port}")
    print(f"Interface : {interface}")
    print(f"Capture : {duration} secondes")
    print("Lance maintenant target_app.py en mode normal.")

    def analyze_packet(packet):
        if IP not in packet or TCP not in packet:
            return

        ip = packet[IP]
        tcp = packet[TCP]

        if ip.dst != "127.0.0.1":
            return

        if int(tcp.dport) != legitimate_port:
            return

        packets.append(packet)

        process = get_process_name(
            int(tcp.sport),
            int(tcp.dport)
        )

        flow = {
            "protocol": "TCP",
            "source_ip": ip.src,
            "destination_ip": ip.dst,
            "source_port": int(tcp.sport),
            "destination_port": int(tcp.dport),
            "process": process
        }

        key = (
            ip.src, ip.dst,
            int(tcp.sport), int(tcp.dport)
        )

        flows[key] = flow

    try:
        sniff(
            iface=interface,
            filter="tcp",
            prn=analyze_packet,
            timeout=duration,
            store=False
        )

    except Exception as error:
        raise RuntimeError(f"Erreur Npcap : {error}")

    if packets:
        wrpcap(str(CAPTURE_FILE), packets)

    baseline = {
        "group": group,
        "timestamp": datetime.now().astimezone().isoformat(),
        "legitimate_port": legitimate_port,
        "anomaly_port": 8100 + number,
        "interface": interface,
        "authorized_flows": list(flows.values())
    }

    with open(BASELINE_FILE, "w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4, ensure_ascii=False)

    print("\nCapture terminee.")
    print("Nombre de paquets :", len(packets))
    print("Nombre de flux :", len(flows))
    print("Baseline :", BASELINE_FILE)
    print("Capture :", CAPTURE_FILE)

    if not flows:
        print("ATTENTION : aucun flux normal capture.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", required=True)
    parser.add_argument("--duration", type=int, default=20)
    parser.add_argument(
        "--iface",
        default=r"\Device\NPF_Loopback"
    )

    args = parser.parse_args()

    if args.duration <= 0:
        parser.error("La duree doit etre positive.")

    group = args.group.upper()

    if not group.startswith("G") or not group[1:].isdigit():
        parser.error("Groupe invalide. Exemple : G41")

    capture_normal(group, args.duration, args.iface)


if __name__ == "__main__":
    main()
