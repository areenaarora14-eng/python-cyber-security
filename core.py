import socket
import re
import requests
import tempfile
import os
from collections import defaultdict
from scapy.all import rdpcap, IP
from bs4 import BeautifulSoup  # Added for better HTML handling

# ---------------- LOG ANALYSIS ----------------
def analyze_log(file):
    content = file.read()
    if isinstance(content, bytes):
        content = content.decode('utf-8', errors='ignore')

    lines = content.splitlines()
    ip_pattern = r"(?:\d{1,3}\.){3}\d{1,3}"
    ip_fail_count = defaultdict(int)
    ip_success = set()
    failed_logs = []

    for line in lines:
        ip_match = re.search(ip_pattern, line)
        ip = ip_match.group() if ip_match else None

        if "failed" in line.lower():
            if ip:
                ip_fail_count[ip] += 1
            failed_logs.append(line)
        elif "accepted" in line.lower():
            if ip:
                ip_success.add(ip)

    return {
        "type": "log",
        "total": len(lines),
        "failed_count": len(failed_logs),
        "success_count": len(ip_success),
        "failed_logs": failed_logs[:5],
        "suspicious_ips": list(ip_fail_count.keys()),
        "brute_force_ips": [ip for ip, c in ip_fail_count.items() if c >= 5],
        "unauthorized_ips": [ip for ip in ip_fail_count if ip not in ip_success]
    }

# ---------------- PORT SCAN ----------------
def scan_ports(ip):
    ports = [21, 22, 23, 80, 443, 8080]
    open_ports = []
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        try:
            if s.connect_ex((ip, port)) == 0:
                open_ports.append(port)
        except:
            pass
        s.close()
    return {"type": "scan", "ip": ip, "open_ports": open_ports}

# ---------------- PACKET ANALYSIS ----------------
def analyze_packet_file(file):
    tmp_path = None
    try:
        if isinstance(file, str):
            tmp_path = file
        else:
            file.seek(0)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
                tmp.write(file.read())
                tmp_path = tmp.name
        packets = rdpcap(tmp_path)
    except Exception as e:
        return {"type": "error", "message": f"PCAP read failed: {str(e)}"}

    results = []
    for pkt in packets:
        try:
            if IP in pkt:
                results.append({
                    "type": "Packet",
                    "src": pkt[IP].src,
                    "dst": pkt[IP].dst,
                    "data": "Captured"
                })
        except:
            continue

    if tmp_path and not isinstance(file, str):
        try:
            os.remove(tmp_path)
        except:
            pass

    return {"type": "packet", "total_packets": len(results), "results": results[:50]}

# ---------------- THREAT INTEL (FIXED) ----------------
def threat_intel(url):
    try:
        # Adding a User-Agent to avoid being blocked by some sites
        headers = {'User-Agent': 'Mozilla/5.0'}
        res = requests.get(url, timeout=5, headers=headers)

        if res.status_code == 200:
            # Use BeautifulSoup to clean up HTML tags if the response is a webpage
            soup = BeautifulSoup(res.text, 'html.parser')
            clean_text = soup.get_text(separator='\n')
            
            # Filter out empty lines and grab the first 15 meaningful lines
            lines = [line.strip() for line in clean_text.split('\n') if line.strip()]
            
            # Basic analysis: Check for common suspicious keywords
            keywords = ["malware", "phishing", "attack", "critical", "vulnerability"]
            found_threats = [line for line in lines if any(k in line.lower() for k in keywords)]

            return {
                "type": "threat",
                "url": url,
                "status": "Target Scanned",
                "data": lines[:15],
                "alerts": found_threats
            }
        else:
            return {"type": "error", "message": f"Fetch failed with status: {res.status_code}"}
    except Exception as e:
        return {"type": "error", "message": f"Connection error: {str(e)}"}