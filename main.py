"""
iNIDR Platform Entry Point
"""
import argparse
import sys
from inidr.capture.sniffer import start_sniffing

def main():
    parser = argparse.ArgumentParser(description="iNIDR Platform")
    parser.add_argument("--interface", help="Network interface to sniff on")
    parser.add_argument("--pcap", help="Offline PCAP file to parse")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    
    args = parser.parse_args()
    
    print("==================================================")
    print("🛡️  Starting Autonomous NIDS & Response (iNIDR) 🛡️")
    print("==================================================")
    
    try:
        start_sniffing(args.interface, args.pcap, args.count)
    except KeyboardInterrupt:
        print("\n[iNIDR] Shutting down...")
        sys.exit(0)

if __name__ == "__main__":
    main()
