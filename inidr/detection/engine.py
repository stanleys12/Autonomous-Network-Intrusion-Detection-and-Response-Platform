"""
Main detection engine orchestrator.
Passes extracted flows to both signature and ML engines.
"""
from inidr.detection.signature import check_signatures
from inidr.detection.ml_engine import check_ml_anomaly
from inidr.response.mitigation import trigger_mitigation
from inidr.utils.logger import log_alert

def evaluate_flow(flow_key, flow_data):
    """
    Evaluates a flow using all available detection layers.
    Flows that are flagged are sent to mitigation.
    """
    src_ip = flow_key[0]
    
    # 1. Signature Check
    is_malicious, reason = check_signatures(flow_key, flow_data)
    
    if is_malicious:
        # Alert & Mitigate
        alert_data = {
            "type": "signature",
            "reason": reason,
            "flow_key": str(flow_key),
            "threat_ip": src_ip
        }
        log_alert(alert_data)
        trigger_mitigation(src_ip, reason)
        return True

    # 2. ML Anomaly Check
    is_anomaly, score = check_ml_anomaly(flow_data)
    if is_anomaly:
        alert_data = {
            "type": "ml_anomaly",
            "reason": f"High reconstruction error (score: {score:.4f})",
            "flow_key": str(flow_key),
            "threat_ip": src_ip
        }
        log_alert(alert_data)
        trigger_mitigation(src_ip, alert_data["reason"])
        return True
    
    return False
