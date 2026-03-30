# Autonomous Network Intrusion Detection and Response Platform (iNIDR)

iNIDR is an enterprise-grade, AI-augmented Network Intrusion Detection and Response Platform capable of real-time detection, automated response, and predictive threat analysis across complex network environments. The system not only detects anomalies but learns and adapts over time, generating actionable alerts and dynamic mitigation policies.

## Features Implemented
- **Scapy Packet Capture**: Stateful flow extraction tracking IPs, Ports, Packets, Bytes, Duration, and TCP Flags.
- **Signature Detection Engine**: Blocklist IP matching and rate-limit detection on suspicious ports (e.g., SSH bruteforce).
- **ML Anomaly Detection**: A PyTorch-based Autoencoder model that establishes a baseline and flags zero-day anomalies based on high reconstruction error.
- **Simulated Mitigation Defense**: Automates dynamic (simulated) `iptables` drop rules when verified threats are detected.
- **Observability Dashboard**: Continuous JSON structural logging with a built-in Flask web interface to track active alerts and mitigation history.

## Project Architecture
```
iNIDR/
├── inidr/
│   ├── capture/       # Packet sniffing and offline PCAP parsing execution
│   ├── features/      # Flow evaluation and 5-tuple state extraction
│   ├── detection/     # Threat correlation: Signature blocklists & ML Engine
│   ├── response/      # Automated mitigation logic (e.g. iptables drop bounds)
│   └── utils/         # JSON Observability logging & Flask dashboards
├── main.py            # CLI entrypoint for the NIDS platform
└── requirements.txt
```

## How to Run Locally

1. **Activate the Virtual Environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Generate Synthetic Test Traffic:**
   To test the platform, generate a PCAP file containing diverse attack scenarios (benign, malicious blocklist hits, SSH bruteforce, and irregular flag anomalies):
   ```bash
   python inidr/utils/generate_pcap.py
   ```

3. **Start the Platform against the Test PCAP:**
   ```bash
   python main.py --pcap test_traffic.pcap
   ```
   *(To test live network interfaces, pass `--interface <iface>` instead.)*

4. **Start the Live Dashboard (in a separate terminal):**
   ```bash
   source venv/bin/activate
   python inidr/utils/dashboard.py
   ```
   Open your browser to `http://localhost:5000` to visualize the detection actions dynamically loading from `logs/alerts.json` and `logs/mitigation.json`.
