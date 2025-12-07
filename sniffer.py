from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, ARP, IPv6
from rich.live import Live
from rich.table import Table
from rich.console import Console, Group
import requests
import datetime
import time
from collections import Counter, defaultdict
import sys

sys.stdout.reconfigure(encoding='utf-8')

console = Console()

# ---------------- GLOBAL VARIABLES ----------------
stats = {"TCP":0,"UDP":0,"ARP":0,"ICMP":0,"IPv6":0,"OTHER":0,"TOTAL":0}
top_ips = Counter()
suspicious_ips = set()
ip_timestamps = defaultdict(list)
LOG_FILE = "logs.txt"

# Last packet info
last_src, last_dst, geo_src, geo_dst = "Waiting...", "Waiting...", "-", "-"
start_time = time.time()
pps = 0  # packets per second
SUSPICIOUS_THRESHOLD = 5  # packets
SUSPICIOUS_INTERVAL = 5  # seconds

# ---------------- GEO-IP FUNCTION ----------------
def get_geo(ip):
    try:
        octets = ip.split(".")
        first, second = int(octets[0]), int(octets[1])
        if first==10 or (first==192 and second==168) or (first==172 and 16<=second<=31):
            return "Local Network"
        res = requests.get(f"http://ip-api.com/json/{ip}", timeout=1).json()
        if res["status"]=="success":
            return f"{res['country']} - {res['city']}"
    except:
        pass
    return "Unknown"

# ---------------- BUILD TUI TABLES ----------------
def build_ui():
    # Protocol stats table
    proto_table = Table(title="🌐 Real-Time Network Sniffer", style="bold cyan")
    proto_table.add_column("Protocol", justify="center", style="yellow")
    proto_table.add_column("Count", justify="center", style="white")
    proto_table.add_column("Percentage", justify="center", style="green")

    total = stats["TOTAL"]
    for proto,count in stats.items():
        if proto=="TOTAL": continue
        percent = (count/total*100) if total>0 else 0
        proto_table.add_row(proto,str(count),f"{percent:.2f}%")

    # Last packet table
    packet_table = Table(title="📌 Last Packet Info", style="bold green")
    packet_table.add_column("Field", justify="right", style="cyan")
    packet_table.add_column("Value", style="white")
    packet_table.add_row("Source IP", last_src)
    packet_table.add_row("Destination IP", last_dst)
    packet_table.add_row("Source Location", geo_src)
    packet_table.add_row("Destination Location", geo_dst)
    packet_table.add_row("Packets/sec", str(round(pps,2)))

    # Top talkers table
    top_table = Table(title="🔥 Top Talkers (Top 5 IPs)", style="bold magenta")
    top_table.add_column("IP Address", justify="center", style="yellow")
    top_table.add_column("Packets Sent", justify="center", style="white")
    for ip,count in top_ips.most_common(5):
        style = "red" if ip in suspicious_ips else "white"
        top_table.add_row(f"[{style}]{ip}[/{style}]", f"[{style}]{count}[/{style}]")

    # Suspicious IPs table
    sus_table = Table(title="⚠️ Suspicious IPs", style="bold red")
    sus_table.add_column("IP Address", justify="center", style="red")
    sus_table.add_column("Packets Sent in Interval", justify="center", style="red")
    for ip in suspicious_ips:
        sus_table.add_row(ip,str(len(ip_timestamps[ip])))

    return Group(proto_table, packet_table, top_table, sus_table)

# ---------------- PACKET ANALYSIS ----------------
def analyze(pkt):
    global last_src, last_dst, geo_src, geo_dst, pps

    stats["TOTAL"] += 1

    # Protocol counting
    if pkt.haslayer(TCP): stats["TCP"]+=1
    elif pkt.haslayer(UDP): stats["UDP"]+=1
    elif pkt.haslayer(ARP): stats["ARP"]+=1
    elif pkt.haslayer(ICMP): stats["ICMP"]+=1
    elif pkt.haslayer(IPv6): stats["IPv6"]+=1
    else: stats["OTHER"]+=1

    # IP addresses
    src = pkt[IP].src if pkt.haslayer(IP) else "Local-Net"
    dst = pkt[IP].dst if pkt.haslayer(IP) else "Local-Net"
    last_src, last_dst = src,dst
    geo_src = get_geo(src) if src!="Local-Net" else "Local Network"
    geo_dst = get_geo(dst) if dst!="Local-Net" else "Local Network"

    # Top talkers
    top_ips[src]+=1

    # Suspicious detection
    now = time.time()
    ip_timestamps[src].append(now)
    ip_timestamps[src] = [t for t in ip_timestamps[src] if now-t<=SUSPICIOUS_INTERVAL]
    if len(ip_timestamps[src]) >= SUSPICIOUS_THRESHOLD:
        suspicious_ips.add(src)

    # Packets per second
    elapsed = now - start_time
    pps = stats["TOTAL"]/elapsed if elapsed>0 else 0

    # Save logs
    with open(LOG_FILE,"a",encoding="utf-8") as f:
        warning = " ⚠️ Suspicious" if src in suspicious_ips else ""
        f.write(f"[{datetime.datetime.now()}] {src} → {dst} | SRC: {geo_src} | DST: {geo_dst}{warning}\n")

# ---------------- RUN SNIFFER ----------------
console.print("[bold green]Sniffer Started... Press CTRL + C to stop.[/bold green]\n")

sniffer = AsyncSniffer(prn=analyze, store=False)
sniffer.start()

try:
    with Live(refresh_per_second=2, screen=True) as live:
        while True:
            live.update(build_ui())
            time.sleep(0.5)

except KeyboardInterrupt:
    sniffer.stop()
    console.print("\n[bold red]Sniffer Stopped by User[/bold red]")
    console.print(f"[bold cyan]Logs saved in {LOG_FILE}[/bold cyan]")

except Exception as e:
    sniffer.stop()
    console.print(f"[bold red]Error: {e}[/bold red]")
