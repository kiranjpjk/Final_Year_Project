import time

alerts = []

def determine_severity(risk_score):

    if risk_score >= 0.8:
        return "CRITICAL"

    if risk_score >= 0.6:
        return "HIGH"

    if risk_score >= 0.4:
        return "MEDIUM"

    return "LOW"


def create_alert(anomalies, risk_score, metrics):

    alert = {
        "id": len(alerts) + 1,
        "timestamp": time.strftime("%H:%M:%S"),
        "severity": determine_severity(risk_score),
        "risk_score": risk_score,
        "anomalies": anomalies,
        "source_ip": metrics.get("source_ip"),
        "destination_ip": metrics.get("destination_ip")
    }

    alerts.append(alert)

    # Use late import to avoid circular dependencies from server.py
    try:
        from server import socketio
        socketio.emit(
            "alert_event",
            alert
        )
    except (ImportError, RuntimeError):
        pass

    print(
        ">>> ALERT TRIGGERED:",
        anomalies,
        "Risk:",
        risk_score
    )

    return alert
