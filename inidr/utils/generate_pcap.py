from scapy.all import IP, TCP, wrpcap
import random

packets = []

# Benign traffic
for _ in range(20):
    p = IP(src="192.168.1.10", dst="8.8.8.8") / TCP(sport=random.randint(1024, 65535), dport=443, flags="S")
    packets.append(p)

# Malicious IP traffic from blocklist (192.168.1.100)
for _ in range(5):
    p = IP(src="192.168.1.100", dst="192.168.1.10") / TCP(sport=12345, dport=80, flags="PA")
    packets.append(p)

# SSH Brute force traffic (port 22, >50 packets in same flow)
for _ in range(60):
    p = IP(src="10.10.10.10", dst="192.168.1.10") / TCP(sport=33445, dport=22, flags="S")
    packets.append(p)

# Strange anomaly traffic to trigger high reconstruction error (lots of packets and strange flags)
for _ in range(200):
    p = IP(src="172.16.0.5", dst="192.168.1.10") / TCP(sport=8080, dport=8080, flags="FSRPAU")
    packets.append(p)

wrpcap("/Users/stanleyshen/iNIDR/test_traffic.pcap", packets)
print("Generated test_traffic.pcap")
