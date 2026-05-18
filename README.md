# Network Threat Monitor

A lightweight Network Intrusion Detection & Threat Monitoring Tool written in C++. It performs live packet inspection, anomaly detection, threat telemetry, MITRE ATT&CK mapping, and provides a real-time CLI dashboard.

## Architecture

```mermaid
graph TD;
    A[libpcap / POSIX Raw Sockets] --> B[Packet Capture Engine];
    B --> C[Protocol Parsers TCP/UDP/ARP/ICMP];
    C --> D[Threat Detection Engine];
    D --> E[IoC Analysis Layer];
    E --> F[MITRE ATT&CK Mapper];
    F --> G[Structured Alerting];
    G --> H[Real-Time CLI Dashboard];
    G --> I[JSON Log Storage];
```

## Features

- **Live Packet Capture**: Uses libpcap and POSIX sockets for high-performance packet sniffing.
- **Protocol Analysis**: Deep inspection of TCP, UDP, ARP, and ICMP packets.
- **Threat Detection**: Identifies Port Scans, SYN Floods, ICMP Floods, and other suspicious behavior.
- **MITRE ATT&CK Mapping**: Maps detected threats to specific MITRE techniques (e.g., T1046 Network Service Scanning, T1040 Network Sniffing).
- **Real-Time CLI Dashboard**: An ncurses-based terminal UI to monitor active threats and network statistics.
- **Structured JSON Logging**: Alerts are logged in a structured JSON format (`threat_alerts.json`) for easy SIEM integration.

## Building and Running

### Dependencies

- CMake
- libpcap-dev
- libncurses5-dev
- pthread (POSIX threads)

### Build

```bash
mkdir build
cd build
cmake ..
make
```

### Run

You must run the tool as `root` to capture live network traffic.

```bash
sudo ./network-packet-analyzer <interface_name>
# Example:
sudo ./network-packet-analyzer lo
```

## Threat Detection Rules

The engine includes configurable thresholds (currently managed internally in `RulesEngine`) for triggering alerts:
- **Port Scan**: Threshold of unique ports scanned by a single source.
- **SYN Flood**: Threshold of SYN packets sent rapidly to a single destination.
- **ICMP Flood**: High-frequency ICMP packets from a single source.

## Example JSON Alert

```json
{
  "timestamp": "2026-05-18T14:22:11",
  "threat": "PORT_SCAN",
  "technique": "T1046",
  "source_ip": "192.168.1.10",
  "protocol": "TCP",
  "severity": "HIGH"
}
```
