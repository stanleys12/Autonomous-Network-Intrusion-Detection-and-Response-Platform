"""
Logging and observability module.
Writes structured JSON logs so they can be consumed by ELK or the Flask dashboard.
"""
import json
import os
import time

LOG_DIR = "/Users/stanleyshen/iNIDR/logs"
ALERTS_FILE = os.path.join(LOG_DIR, "alerts.json")
MITIGATION_FILE = os.path.join(LOG_DIR, "mitigation.json")

os.makedirs(LOG_DIR, exist_ok=True)

def append_json_log(filepath, data):
    data["timestamp"] = time.time()
    with open(filepath, "a") as f:
        f.write(json.dumps(data) + "\n")

def log_alert(alert_data):
    print(f"[ALERT] Threat detected: {alert_data['reason']} from {alert_data.get('threat_ip', 'unknown')}")
    append_json_log(ALERTS_FILE, alert_data)

def log_mitigation(src_ip, reason, simulated_cmd):
    print(f"[MITIGATION] Action taken against {src_ip}: {simulated_cmd}")
    mitigation_data = {
        "threat_ip": src_ip,
        "reason": reason,
        "simulated_command": simulated_cmd
    }
    append_json_log(MITIGATION_FILE, mitigation_data)
