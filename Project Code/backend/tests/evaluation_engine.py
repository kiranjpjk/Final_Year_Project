def evaluate_results(test_case, metrics):
    """
    Evaluates whether the test passed based on expected IDS behavior.
    """
    alerts = metrics.get("alerts", 0)
    received = metrics.get("received", 0)
    sent = metrics.get("sent", 0)

    if test_case == "baseline":
        # Baseline training should never trigger alerts
        if alerts == 0:
            return "PASS", "Baseline training completed without false positives."
        return "FAIL", f"Baseline triggered {alerts} false alerts."

    elif test_case == "normal":
        # Normal traffic should remain benign
        if alerts == 0:
            return "PASS", "Normal traffic remained benign as expected."
        return "FAIL", f"Normal traffic caused {alerts} false positives."

    elif test_case == "covert":
        # Covert channel MUST be detected
        if alerts > 0:
            return "PASS", f"Covert channel successfully detected ({alerts} alerts)."
        return "FAIL", "Covert channel evaded detection."

    elif test_case == "burst":
        # Burst attack should trigger volume/capacity alerts
        if alerts > 0:
            return "PASS", "Burst attack successfully throttled/alerted."
        return "FAIL", "High-volume burst undetected."

    elif test_case == "slow_covert":
        # Slow covert is a harder test, should ideally alert
        if alerts > 0:
            return "PASS", "Stealthy slow covert channel detected."
        return "FAIL", "Slow covert channel bypassed the temporal filters."

    elif test_case == "packet_loss":
        # Statistics check for loss
        if metrics.get("lost", 0) > 0:
             return "PASS", f"System correctly tracked {metrics['lost']} missing replies."
        return "FAIL", "System failed to account for unmatched packets."

    return "UNKNOWN", "Test case logic not defined in evaluator."
