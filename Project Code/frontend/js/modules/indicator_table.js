export function getIndicatorStatus(metricName, value) {
    if (metricName === "entropy") return value > 7.0 ? "Suspicious" : "Normal";
    if (metricName === "ascii_ratio") return value < 0.2 ? "Suspicious" : "Normal";
    if (metricName === "compression_ratio") return value > 0.9 ? "Suspicious" : "Normal";
    if (metricName === "cv") return value < 0.5 ? "Suspicious" : "Normal";
    if (metricName === "periodicity") return value > 0.7 ? "Suspicious" : "Normal";
    if (metricName === "ttl") return value > 2 ? "Suspicious" : "Normal";
    if (metricName === "burst") return value > 10 ? "Suspicious" : "Normal";
    if (metricName === "capacity") return value > 1000 ? "Suspicious" : "Normal";

    return "Normal";
}

export function updateIndicatorTable(metrics) {
    const tbody = document.getElementById("indicator-body");
    if (!tbody) return;

    const definitions = [
        { name: "Entropy", key: "entropy", val: metrics.entropy || 0, unit: " bits", threshold: "> 7.0" },
        { name: "ASCII Ratio", key: "ascii_ratio", val: metrics.ascii_ratio || 0, unit: "", threshold: "< 0.2" },
        { name: "Compression", key: "compression_ratio", val: metrics.compression_ratio || 0, unit: "", threshold: "> 0.9" },
        { name: "Timing CV", key: "cv", val: metrics.cv || 0, unit: "", threshold: "< 0.5" },
        { name: "FFT Periodicity", key: "periodicity", val: metrics.periodicity || 0, unit: "", threshold: "> 0.7" },
        { name: "TTL Variance", key: "ttl", val: metrics.ttl || 0, unit: " hops", threshold: "> 2" },
        { name: "Burst Rate", key: "burst", val: metrics.burst || 0, unit: " pkts", threshold: "> 10" },
        { name: "Capacity", key: "capacity", val: metrics.capacity || 0, unit: " bps", threshold: "> 1000" }
    ];

    let html = "";

    definitions.forEach(def => {
        const status = getIndicatorStatus(def.key, def.val);
        const statusColor = status === "Suspicious" ? "#ff3366" : "#00cc66";

        html += `
            <tr style="border-bottom: 1px solid #1e232e;">
                <td style="font-weight: 600; color: #c9d1d9; padding: 12px;">${def.name}</td>
                <td style="font-family: 'Roboto Mono', monospace; color: #ffffff; padding: 12px;">${def.val}${def.unit}</td>
                <td style="font-family: 'Roboto Mono', monospace; color: #8b949e; padding: 12px;">${def.threshold}</td>
                <td style="color: ${statusColor}; font-weight: bold; padding: 12px;">${status}</td>
            </tr>
        `;
    });

    tbody.innerHTML = html;
}

export function resetIndicatorTable() {
    const tbody = document.getElementById("indicator-body");
    if (tbody) tbody.innerHTML = "";
}
