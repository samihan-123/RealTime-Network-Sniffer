# Real-Time Network Sniffer & Mini Intrusion Detection System (Python)

## Overview
This is a **Python-based real-time network sniffer** that captures live network traffic and analyzes it in real-time. The tool displays protocol statistics, tracks top talkers, detects suspicious IP activity, calculates packets per second (PPS), and shows geolocation of packets using a **terminal-based dashboard (TUI)** built with the Rich library.  

This project is ideal for learning **networking, cybersecurity, and real-time data analysis**.

---

## Features
- **Live Packet Capture:** Captures packets from your network in real-time using Scapy.
- **Protocol Analysis:** Tracks the number of TCP, UDP, ARP, ICMP, IPv6, and other packets.
- **Last Packet Info:** Displays source and destination IP addresses with geolocation.
- **Top Talkers:** Shows top 5 IP addresses sending packets.
- **Suspicious Activity Detection:** Flags IPs that send more than a defined number of packets in a short interval.
- **Packets per Second (PPS):** Calculates real-time packet transmission rate.
- **Real-Time TUI:** Terminal dashboard using Rich library for better visualization.
- **Logs Saved:** All captured packet info is saved to `logs.txt` for offline analysis.

---

## Installation

1. **Clone the repository**
```bash
git clone <YOUR_REPO_URL>
cd RealTime-Network-Sniffer

```
2. **Create and activate a virtual environment (optional but recommended)**
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate


3. **Install dependencies**

pip install -r requirements.txt



**Sample Output**


 Real-Time Network Sniffer
Protocol   Count   Percentage
TCP        12      48.00%
UDP        10      40.00%
ARP        3       12.00%
ICMP       0       0.00%
IPv6       0       0.00%
OTHER      0       0.00%

 Last Packet Info
Source IP: 192.168.1.101
Destination IP: 8.8.8.8
Source Location: Local Network
Destination Location: United States - Mountain View
Packets/sec: 5.12

 Top Talkers
192.168.1.101  12
8.8.8.8        10

 Suspicious IPs
192.168.1.101  6





