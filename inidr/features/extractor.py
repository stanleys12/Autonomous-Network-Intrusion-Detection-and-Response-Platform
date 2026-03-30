"""
Network feature extraction module.
Groups packets into continuous bidirectional or unidirectional flows and computes simple heuristics.
"""
import time
from scapy.layers.inet import TCP, UDP, IP
from scapy.all import Packet
from collections import defaultdict
from inidr.detection.engine import evaluate_flow

# A simple flow tracking dictionary
# Key: (src_ip, dst_ip, src_port, dst_port, proto)
# Value: dict of flow features
active_flows = defaultdict(lambda: {
    "packet_count": 0,
    "byte_count": 0,
    "start_time": time.time(),
    "last_seen": time.time(),
    "tcp_flags": set(),
})

def extract_5_tuple(packet: Packet):
    if not packet.haslayer(IP):
        return None
    
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    proto = packet[IP].proto
    
    src_port = 0
    dst_port = 0
    
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    else:
        return None
        
    return (src_ip, dst_ip, src_port, dst_port, proto)

def process_packet(packet: Packet):
    """
    Callback function used by Scapy sniff().
    Tracks state of the active flows.
    """
    flow_key = extract_5_tuple(packet)
    if not flow_key:
        return
        
    # In a production system, we'd handle flow timeouts and pass completed 
    # flows to the detection engine here.
    flow = active_flows[flow_key]
    flow["packet_count"] += 1
    flow["byte_count"] += len(packet)
    flow["last_seen"] = time.time()
    
    if packet.haslayer(TCP):
        flags = packet[TCP].flags
        flow["tcp_flags"].add(str(flags))
        
    # Evaluate the flow
    evaluate_flow(flow_key, flow)

