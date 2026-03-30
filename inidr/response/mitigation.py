"""
Threat mitigation response module.
Simulates blocking and logs what the action would be.
"""
from inidr.utils.logger import log_mitigation

blocked_ips = set()

def trigger_mitigation(src_ip, reason):
    """
    Simulated dynamic firewall block.
    """
    if src_ip in blocked_ips:
        return
        
    blocked_ips.add(src_ip)
    
    # We log what would be executed in a real environment
    simulated_cmd = f"iptables -A INPUT -s {src_ip} -j DROP"
    log_mitigation(src_ip, reason, simulated_cmd)
