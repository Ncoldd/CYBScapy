# Sources:
# Claude AI (Anthropic) - assisted with error handling logic and code structure.
# Seitz, J., & Arnold, T. (2021). Black Hat Python, 2nd Edition. (Chapters 3 - 4)
# Matthes, E. (2023). Python Crash Course, 3rd Edition.
# Scapy Project. (n.d.). Scapy Documentation. https://scapy.readthedocs.io
# Python Software Foundation. (n.d.). Logging - Logging facility for Python. https://docs.python.org/3/library/logging.html
# Related Scapy class modules
# Related Sniffer class modules
###########################################################################

import logging
import sys
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP

# Configure logging to save output to a file
logging.basicConfig(
    filename="sniffer.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

packet_count = 0
protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0}

# Track how many ports each IP has hit
port_tracker = defaultdict(set)

def packet_callback(packet):
    global packet_count
    packet_count += 1

    try:
    # Check if packet has an IP layer
        if IP in packet:
            src = packet[IP].src
            dst = packet[IP].dst

            # Identify protocol and print relevant info
            if TCP in packet:
                msg = f"[TCP] {src} -> {dst} | Port: {packet[TCP].dport}"
                port_tracker[src].add(packet[TCP].dport)
                protocol_counts["TCP"] += 1
                # Flag IPs hitting more than 10 ports as a potential port scan
                if len(port_tracker[src]) > 5:
                    alert = f"[ALERT] Possible port scan detected from {src}!"
                    print(alert)
                    logging.warning(alert)
            elif UDP in packet:
                msg = f"[UDP] {src} -> {dst} | Port: {packet[UDP].dport}"
                protocol_counts["UDP"] += 1
            elif ICMP in packet:
                msg = f"[ICMP] {src} -> {dst}"
                protocol_counts["ICMP"] += 1
            else:
                return

            print(f"{packet_count}. {msg}")
            logging.info(msg) # Write each packet to sniffer.log

    except Exception as e: # e to create and store the error in a variable
        logging.error(f"[ERROR] Failed to process packet: {e}")

while True:
    try:
        packet_limit = int(input("How many packets do you want to capture? "))
        # limit the number of packets to capture under 1000
        if packet_limit > 1000 or packet_limit <= 0:
            print("[ERROR] Invalid input. Max is 1000 packets.")
            continue
        break
    except ValueError:
        print("[ERROR] Please enter a valid number.")

try:
    print("Starting sniffer...")

    # prn to run the packet_callback
    # store=0 so packets aren't stored in memory
    # Gets the max number of  count=packet_limit
    sniff(prn=packet_callback, store=0, count=packet_limit)

    # summary of packets captured
    print("\n--- Capture Summary ---")
    for proto, count in protocol_counts.items():
        print(f"{proto}: {count} packets")
    print(f"Log saved to sniffer.log")

except PermissionError:
    print("[ERROR] Run as root: sudo python3 sniffer.py")
    sys.exit(1) # (1) useful if I call this script by other programs
except KeyboardInterrupt:
    print("\n[INFO] Sniffer stopped by user.")
    sys.exit(0)
except Exception as e:
    print(f"[ERROR] Unexpected error: {e}")
    sys.exit(1)``