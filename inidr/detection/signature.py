"""
Signature-based detection engine.
Checks network flows against known IoCs (Indicators of Compromise) and basic rules.
"""

# Simple blocklist for demonstration
BLOCKED_IPS = {
    "192.168.1.100",
    "10.0.0.50",
    "45.33.32.156" # Example scanner IP
}

# Simple signature matching
SUSPICIOUS_PORTS = {
    22,  # SSH brute force
    23,  # Telnet
    3389 # RDP
}

def check_signatures(flow_key, flow_data):
    """
    Check a flow against basic signature rules.
    Returns (True, reason) if malicious, else (False, None)
    """
    src_ip, dst_ip, src_port, dst_port, proto = flow_key
    
    # Check IP blocklist
    if src_ip in BLOCKED_IPS:
        return True, f"Source IP {src_ip} is in blocklist"
        
    if dst_ip in BLOCKED_IPS:
        return True, f"Destination IP {dst_ip} is in blocklist"
        
    # Check suspicious ports with high packet thresholds
    if dst_port in SUSPICIOUS_PORTS and flow_data["packet_count"] > 50:
        return True, f"High packet count ({flow_data['packet_count']}) on suspicious port {dst_port}"
        
    return False, None
