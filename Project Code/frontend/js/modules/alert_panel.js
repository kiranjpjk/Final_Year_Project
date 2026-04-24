export function renderAlert(alert) {
    const panel = document.getElementById("alerts-panel")
    if (!panel) return;
    
    const item = document.createElement("div")
    item.className = "alert-item"
    item.innerHTML = `
        <b>${alert.type}</b><br>
        Severity: ${alert.severity}<br>
        Trigger: ${alert.trigger}<br>
        Decision: ${alert.decision}<br>
        Confidence: ${Math.round(alert.confidence * 100)}%
        <hr>
    `
    panel.prepend(item)
}
