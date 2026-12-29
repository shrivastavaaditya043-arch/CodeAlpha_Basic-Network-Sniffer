# CodeAlpha Basic Network Sniffer

A Python program that captures live network traffic with Scapy and shows what is inside each packet. Built for CodeAlpha Task 1.

## Features
- Source and destination IP addresses (IPv4 and IPv6)
- Protocol labels: TCP, UDP, DNS, HTTP, TLS and other IP protocols
- Ethernet, IP and TCP/UDP header details
- Readable payload preview
- Optional packet count, capture filter and interface
- Packet count by protocol when capture stops

## Requirements
- Python 3
- Scapy
- Windows: [Npcap](https://npcap.com)
- Administrator or root rights may be needed

## Installation
    pip install -r requirements.txt

## Usage
    python sniffer.py
    python sniffer.py -c 20
    python sniffer.py -f "udp port 53"

Press Ctrl+C to stop. On Linux, run with `sudo`.

## How data flows
The application creates data, TCP or UDP adds port numbers, IP adds source and destination addresses, and Ethernet adds MAC addresses. The receiver removes these layers in reverse order.

HTTP payloads are readable. TLS application data is encrypted, so it looks like random characters.

## Responsible use
Capture traffic only on networks you own or have permission to monitor.
