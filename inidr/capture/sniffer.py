"""
Sniffer module using Scapy to capture live traffic or read from PCAP.
"""
from scapy.all import sniff
from inidr.features.extractor import process_packet

def start_sniffing(interface=None, pcap_file=None, count=0):
    """
    Start packet capture setup.
    If pcap_file is provided, it reads offline PCAP. 
    Otherwise it listens on the interface.
    """
    if pcap_file:
        print(f"[iNIDR] Reading from offline PCAP: {pcap_file}")
        sniff(offline=pcap_file, prn=process_packet, store=False)
    else:
        print(f"[iNIDR] Starting live capture on {interface if interface else 'default interface'}...")
        sniff(iface=interface, prn=process_packet, store=False, count=count)
        
if __name__ == '__main__':
    # For quick testing
    print("Capturing 10 packets on default interface...")
    start_sniffing(count=10)
