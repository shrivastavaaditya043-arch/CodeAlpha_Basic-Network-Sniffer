"""Basic network sniffer built with Scapy (CodeAlpha Task 1)."""
import argparse
from collections import Counter
from datetime import datetime

from scapy.all import DNS, IP, TCP, UDP, Ether, IPv6, Raw, sniff

stats = Counter()


def protocol_of(pkt):
    """Return a readable protocol name for a packet."""
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        data = bytes(pkt[TCP].payload)
        if data.startswith((b"GET ", b"POST ", b"PUT ", b"HEAD ", b"HTTP/")):
            return "HTTP"
        # TLS records start with a content type (20-23) and major version 3
        if len(data) > 2 and data[0] in (20, 21, 22, 23) and data[1] == 3:
            return "TLS"
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(IP):
        return f"IP/{pkt[IP].proto}"  # for example, 1 = ICMP, 2 = IGMP
    return "IPv6"


def preview(data, limit=60):
    """Show printable bytes as text and everything else as dots."""
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return text + ("..." if len(data) > limit else "")


def handle(pkt):
    """Print the details of one captured packet."""
    if pkt.haslayer(IP):
        ip = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
    else:
        return  # skip non-IP traffic such as ARP

    proto = protocol_of(pkt)
    stats[proto] += 1
    number = sum(stats.values())
    time = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]

    print(f"#{number:<5} {time}  {proto:<6} {ip.src} -> {ip.dst}  ({len(pkt)} bytes)")
    if pkt.haslayer(Ether):
        print(f"       Ethernet  {pkt[Ether].src} -> {pkt[Ether].dst}")
    if pkt.haslayer(IP):
        print(f"       IPv4      TTL={ip.ttl} length={ip.len}")
    else:
        print(f"       IPv6      hop limit={ip.hlim}")

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        print(f"       TCP       port {t.sport} -> {t.dport} flags={t.flags} seq={t.seq} ack={t.ack}")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        print(f"       UDP       port {u.sport} -> {u.dport} length={u.len}")

    # DNS is decoded by Scapy, so take the raw bytes of the transport payload
    if pkt.haslayer(TCP):
        data = bytes(pkt[TCP].payload)
    elif pkt.haslayer(UDP):
        data = bytes(pkt[UDP].payload)
    else:
        data = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    # Ignore the zero padding added to very short Ethernet frames
    if data.strip(b"\x00"):
        print(f"       Payload   {len(data)} bytes: {preview(data)}")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-c", "--count", type=int, default=0, help="packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", help='BPF filter, for example "tcp port 80"')
    parser.add_argument("-i", "--iface", help="network interface to listen on")
    args = parser.parse_args()

    options = {"prn": handle, "count": args.count, "store": False}
    if args.filter:
        options["filter"] = args.filter
    if args.iface:
        options["iface"] = args.iface

    print("Capturing... press Ctrl+C to stop.\n")
    try:
        sniff(**options)
    except PermissionError:
        print("Permission denied. Run as Administrator (Windows) or with sudo (Linux).")
        return

    print(f"\n--- Summary: {sum(stats.values())} packets ---")
    for proto, total in stats.most_common():
        print(f"{proto:<7} {total}")


if __name__ == "__main__":
    main()
