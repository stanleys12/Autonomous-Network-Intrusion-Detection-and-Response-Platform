"""
iNIDR Dashboard
A lightweight Flask server to visualize alerts and mitigation responses.
"""
from flask import Flask, jsonify, render_template_string
import json
import os

app = Flask(__name__)

LOG_DIR = "/Users/stanleyshen/iNIDR/logs"
ALERTS_FILE = os.path.join(LOG_DIR, "alerts.json")
MITIGATION_FILE = os.path.join(LOG_DIR, "mitigation.json")

def read_json_lines(filepath):
    if not os.path.exists(filepath):
        return []
    try:
        with open(filepath, 'r') as f:
            return [json.loads(line) for line in f if line.strip()]
    except Exception:
        return []

TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>iNIDR Dashboard</title>
    <meta http-equiv="refresh" content="5">
    <style>
        body { font-family: 'Inter', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }
        h1 { color: #38bdf8; text-align: center; }
        .container { display: flex; gap: 20px; }
        .box { background: #1e293b; padding: 20px; border-radius: 10px; flex: 1; box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1); }
        .alert { border-left: 4px solid #ef4444; margin-bottom: 10px; background: #33151b; padding: 10px; border-radius: 4px;}
        .mitigate { border-left: 4px solid #22c55e; margin-bottom: 10px; background: #142a1e; padding: 10px; border-radius: 4px;}
        .time { font-size: 0.8em; color: #94a3b8; }
    </style>
</head>
<body>
    <h1>🛡️ iNIDR Threat Observability</h1>
    <div class="container">
        <div class="box">
            <h2>🚨 Active Alerts (Live)</h2>
            {% for a in alerts %}
            <div class="alert">
                <strong>{{ a.type | upper }}</strong>: {{ a.reason }}
                <br><span class="time">IP: {{ a.threat_ip }} | Flow: {{ a.flow_key }}</span>
            </div>
            {% endfor %}
            {% if not alerts %}<p>No recent alerts.</p>{% endif %}
        </div>
        <div class="box">
            <h2>🛡️ Mitigations Performed</h2>
            {% for m in mitigations %}
            <div class="mitigate">
                <strong>Blocked: {{ m.threat_ip }}</strong><br>
                Action: <code>{{ m.simulated_command }}</code>
                <br><span class="time">Reason: {{ m.reason }}</span>
            </div>
            {% endfor %}
            {% if not mitigations %}<p>No mitigations automatically triggered.</p>{% endif %}
        </div>
    </div>
</body>
</html>
"""

@app.route("/")
def index():
    alerts = read_json_lines(ALERTS_FILE)[-50:]
    mitigations = read_json_lines(MITIGATION_FILE)[-50:]
    return render_template_string(TEMPLATE, alerts=alerts[::-1], mitigations=mitigations[::-1])

@app.route("/api/stats")
def stats():
    return jsonify({
        "alerts_count": len(read_json_lines(ALERTS_FILE)),
        "mitigations_count": len(read_json_lines(MITIGATION_FILE))
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
