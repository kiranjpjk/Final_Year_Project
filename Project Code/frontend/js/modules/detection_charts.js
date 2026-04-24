import { safeDivide, sanitizeValue } from './utils.js';

const chartConfigs = {
    entropy: { threshold: 7.5 },
    ascii_ratio: { threshold: 0.4 },
    compression_ratio: { threshold: 0.9 },
    periodicity: { threshold: 0.7 },
    ttl: { threshold: 6 },
    burst: { threshold: 15 },
    flow: { threshold: 30 },
    capacity: { threshold: 600 }
};

function createEntropyHistogram(canvasId) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx =
        canvas.getContext("2d");

    return new Chart(ctx, {

        type: "bar",

        data: {

            labels: [

                "0-1",
                "1-2",
                "2-3",
                "3-4",
                "4-5",
                "5-6",
                "6-7",
                "7-8"

            ],

            datasets: [

                {

                    label:
                        "Entropy Distribution",

                    data:
                        new Array(8).fill(0),

                    backgroundColor: [

                        "#00cc66",
                        "#00cc66",
                        "#00cc66",
                        "#00cc66",
                        "#ffcc00",
                        "#ffcc00",
                        "#ff3366",
                        "#ff3366"

                    ],

                    borderWidth: 1

                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            animation: false,

            plugins: {

                legend: {
                    display: false
                }

            },

            scales: {

                x: {

                    grid: {
                        display: false
                    }

                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        stepSize: 1
                    },

                    grid: {
                        color:
                            "#1f2933"
                    }

                }

            }

        }

    });

}

function createEntropyChart(canvasId) {

    const canvas = document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx = canvas.getContext("2d");

    return new Chart(ctx, {

        type: "line",

        data: {
            labels: [],

            datasets: [

                {
                    label: "Entropy",

                    data: [],

                    borderColor: "#00cc66",

                    backgroundColor: "rgba(0,204,102,0.08)",

                    fill: true,

                    tension: 0.35,

                    borderWidth: 2,

                    pointRadius: 3,

                    pointBackgroundColor: "#00cc66"
                },

                {
                    label: "Threshold",

                    data: [],

                    borderColor: "#ff3366",

                    borderDash: [6, 6],

                    borderWidth: 2,

                    pointRadius: 0
                },

                {
                    label: "Alert",

                    data: [],

                    showLine: false,

                    pointRadius: 6,

                    pointBackgroundColor: "#ff3366"
                }

            ]
        },

        options: {

            animation: false,

            responsive: true,

            maintainAspectRatio: false,

            layout: {
                padding: 8
            },

            plugins: {

                legend: {
                    display: true,
                    position: "top",
                    labels: {
                        color: "#9ca3af"
                    }
                },

                annotation: {

                    annotations: {

                        normalZone: {
                            type: "box",
                            yMin: 0,
                            yMax: 6,
                            backgroundColor: "rgba(0,204,102,0.05)"
                        },
                        normalLabel: {
                            type: "label",
                            xValue: 0,
                            yValue: 3,
                            content: ["Normal"],
                            color: "#00cc66",
                            font: { size: 10 }
                        },
                        warningZone: {
                            type: "box",
                            yMin: 6,
                            yMax: 7.5,
                            backgroundColor: "rgba(255,204,0,0.05)"
                        },
                        warningLabel: {
                            type: "label",
                            xValue: 0,
                            yValue: 6.75,
                            content: ["Warning"],
                            color: "#ffcc00",
                            font: { size: 10 }
                        },
                        criticalZone: {
                            type: "box",
                            yMin: 7.5,
                            yMax: 8,
                            backgroundColor: "rgba(255,51,102,0.08)"
                        },
                        criticalLabel: {
                            type: "label",
                            xValue: 0,
                            yValue: 7.75,
                            content: ["Critical"],
                            color: "#ff3366",
                            font: { size: 10 }
                        }
                    }

                }

            },

            scales: {

                x: {
                    display: true,
                    title: {
                        display: true,
                        text: "Time (seconds)"
                    },
                    ticks: {
                        maxTicksLimit: 6,
                        color: "#9ca3af"
                    },
                    grid: {
                        color: "#1f2933"
                    }
                },

                y: {
                    beginAtZero: true,
                    grace: "15%",
                    position: "right",
                    title: {
                        display: true,
                        text: "Entropy (bits)"
                    },
                    ticks: {
                        precision: 2,
                        color: "#9ca3af"
                    },
                    grid: {
                        color: "#1f2933",
                        borderDash: [2, 4]
                    }
                }

            }

        }

    });

}

function createAsciiRatioChart(canvasId) {

    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;

    const ctx = canvas.getContext("2d");
    return new Chart(ctx, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "ASCII Ratio",
                    data: [],
                    borderColor: "#00cc66",
                    backgroundColor: "rgba(0,204,102,0.08)",
                    fill: true,
                    tension: 0.35,
                    borderWidth: 2,
                    pointRadius: 0
                },
                {
                    label: "Threshold",
                    data: [],
                    borderColor: "#ff3366",
                    borderDash: [6, 6],
                    borderWidth: 2,
                    pointRadius: 0
                },
                {
                    label: "Alert",
                    data: [],
                    showLine: false,
                    pointRadius: 6,
                    pointBackgroundColor: "#ff3366"
                }
            ]
        },
        options: {
            animation: false,
            responsive: true,
            maintainAspectRatio: false,
            layout: { padding: 8 },
            plugins: {
                legend: { display: false },
                annotation: {
                    annotations: {
                        normalZone: {
                            type: "box",
                            yMin: 0.6,
                            yMax: 1,
                            backgroundColor: "rgba(0,204,102,0.05)"
                        },
                        warningZone: {
                            type: "box",
                            yMin: 0.4,
                            yMax: 0.6,
                            backgroundColor: "rgba(255,204,0,0.05)"
                        },
                        criticalZone: {
                            type: "box",
                            yMin: 0,
                            yMax: 0.4,
                            backgroundColor: "rgba(255,51,102,0.08)"
                        }
                    }
                }
            },
            scales: {
                x: {
                    display: true,
                    title: { display: true, text: "Time (seconds)" },
                    ticks: { maxTicksLimit: 6, color: "#9ca3af" },
                    grid: { color: "#1f2933" }
                },
                y: {
                    beginAtZero: true,
                    grace: "15%",
                    position: "right",
                    title: { display: true, text: "Ratio" },
                    ticks: { color: "#9ca3af", precision: 2 },
                    grid: { color: "#1f2933", borderDash: [2, 4] }
                }
            }
        }
    });

}

function createLineChart(canvasId, title, config) {
    const ctx = document.getElementById(canvasId).getContext('2d');
    return new Chart(ctx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label: title,
                    data: [],
                    borderColor: '#3399ff',
                    backgroundColor: 'rgba(51,153,255,0.1)',
                    fill: true,
                    tension: 0.3
                },
                {
                    label: "Threshold",
                    data: [],
                    borderColor: '#ff5555',
                    borderDash: [6, 6],
                    pointRadius: 0
                }
            ]
        },
        options: {
            animation: false,
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    display: false
                },
                y: {
                    beginAtZero: true,
                    grace: '10%',
                    position: 'right',
                    grid: { color: '#30363d' },
                    ticks: { precision: 2 }
                }
            }
        }
    });
}

// ===== ASCII Gauge: center-text plugin =====
const asciiGaugeTextPlugin = {

    id: "asciiGaugeText",

    afterDraw(chart) {

        const {

            ctx,
            chartArea

        } = chart;

        ctx.save();

        const value =
            chart.data.datasets[0]
                .data[0];

        const text =
            (sanitizeValue(value) * 100)
                .toFixed(0) + "%";

        // Logic moved to DOM for better clarity and alignment
        const percentEl = document.getElementById("ascii-percent");
        if (percentEl) percentEl.innerText = text;

        ctx.restore();

    }

};

Chart.register(
    asciiGaugeTextPlugin
);

function createAsciiGauge(canvasId) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx =
        canvas.getContext("2d");

    return new Chart(ctx, {

        type: "doughnut",

        data: {

            datasets: [

                {

                    data: [0.8, 0.2],

                    backgroundColor: [

                        "#00cc66",
                        "#1f2933"

                    ],

                    borderWidth: 0

                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            rotation: -90,

            circumference: 180,

            cutout: "70%",

            plugins: {

                legend: {
                    display: false
                },

                tooltip: {
                    enabled: false
                }

            }

        }

    });

}

let detectionCharts = {};

export function initDetectionCharts() {
    detectionCharts["entropy"] =
        createEntropyChart(
            "chart-entropy"
        );
    detectionCharts["ascii_ratio"] =
        createAsciiGauge(
            "chart-ascii"
        );
    detectionCharts["compression_ratio"] = createCompressionRatioChart("chart-compression");
    detectionCharts["periodicity"] =
        createTimingChart(
            "chart-periodicity"
        );
    detectionCharts["ttl"] =
        createTTLDistributionChart(
            "chart-ttl"
        );
    detectionCharts["burst"] =
        createBurstColumnChart(
            "chart-burst"
        );
    detectionCharts["flow"] = createLineChart("chart-flow", "Flow Duration", chartConfigs.flow);
    detectionCharts["capacity"] =
        createCapacityAreaChart(
            "chart-capacity"
        );
}

export function updateDetectionCharts(metrics) {
    if (metrics.entropy !== undefined)
        updateEntropyDashboard(
            metrics
        );
    if (metrics.ascii_ratio !== undefined)
        updateAsciiGauge(
            metrics.ascii_ratio
        );
    if (metrics.compression_ratio !== undefined) updateCompressionRatioChart(metrics.compression_ratio);
    if (metrics.periodicity !== undefined)
        updateTimingDashboard(
            metrics
        );
    if (metrics.ttl !== undefined)

        updateTTLDistribution(
            metrics.ttl
        );
    if (metrics.burst !== undefined)

        updateBurstColumn(
            metrics.burst
        );
    if (metrics.flow_duration !== undefined) updateChart("flow", metrics.flow_duration, "status-flow");
    if (
        metrics.capacity !==
        undefined
    )

        updateCapacityDashboard(
            metrics
        );

    if (metrics.semantic_status !== undefined) {
        updateSemanticDashboard(metrics);
    }
}

function updateEntropyDashboard(metrics) {
    updateEntropyChart(metrics.entropy);

    // Update textual stats
    const currentEl = document.getElementById("entropy-current-text");
    const baselineEl = document.getElementById("entropy-baseline-text");
    const devEl = document.getElementById("entropy-dev-text");
    const sizeEl = document.getElementById("entropy-size-text");
    const repEl = document.getElementById("entropy-rep-count");

    if (currentEl) currentEl.innerText = metrics.entropy.toFixed(2);
    if (baselineEl) baselineEl.innerText = (metrics.baseline_entropy || 0).toFixed(2);
    if (devEl) devEl.innerText = (metrics.entropy_deviation || 0).toFixed(2);
    if (sizeEl) sizeEl.innerText = (metrics.size || 0) + " bytes";
    if (repEl) repEl.innerText = metrics.repetition_count || 0;

    const percentEl = document.getElementById("entropy-percent");
    if (percentEl) percentEl.innerText = metrics.entropy.toFixed(2) + " bits";
}

function updateChart(chartId, value, statusId) {
    let chart = detectionCharts[chartId];
    let config = chartConfigs[chartId];
    if (!chart || !config) return;

    const time = new Date().toLocaleTimeString();
    chart.data.labels.push(time);
    chart.data.datasets[0].data.push(sanitizeValue(value));

    if (chart.data.datasets.length > 1) {
        chart.data.datasets[1].data.push(config.threshold);
    }

    if (chart.data.labels.length > 20) {
        chart.data.labels.shift();
        chart.data.datasets[0].data.shift();

        if (chart.data.datasets.length > 1) {
            chart.data.datasets[1].data.shift();
        }
    }

    updateStatus(value, config.threshold, statusId, chartId);
    chart.update();

    // Update Footer Text
    if (chartId === "flow") {
        const flowEl = document.getElementById("flow-duration-val");
        if (flowEl) flowEl.innerText = value.toFixed(2) + " sec";
    }
}

function updateStatus(value, threshold, id, chartId) {
    const el = document.getElementById(id);
    if (!el) return;

    // Handle inverse metric (ASCII ratio: lower is worse)
    if (chartId === 'ascii_ratio') {
        if (value <= threshold) {
            el.className = "status-indicator alert";
            el.innerText = "ALERT";
        } else if (value <= threshold * 1.5) {
            el.className = "status-indicator warning";
            el.innerText = "WARN";
        } else {
            el.className = "status-indicator normal";
            el.innerText = "NORMAL";
        }
        return;
    }

    if (value >= threshold) {
        el.className = "status-indicator alert";
        el.innerText = "ALERT";
    } else if (value >= threshold * 0.7) {
        el.className = "status-indicator warning";
        el.innerText = "WARN";
    } else {
        el.className = "status-indicator normal";
        el.innerText = "NORMAL";
    }
}
function updateEntropyChart(value) {

    const chart = detectionCharts["entropy"];

    if (!chart) return;

    const threshold = 7.5;

    const now = new Date();
    const time = now.getMinutes() + ":" + now.getSeconds().toString().padStart(2, '0');

    chart.data.labels.push(time);

    chart.data.datasets[0].data.push(sanitizeValue(value));

    chart.data.datasets[1].data.push(threshold);

    if (value >= threshold) {

        chart.data.datasets[2].data.push({
            x: time,
            y: value
        });

    }
    else {

        chart.data.datasets[2].data.push(null);

    }

    if (chart.data.labels.length > 20) {

        chart.data.labels.shift();

        chart.data.datasets.forEach(ds =>
            ds.data.shift()
        );

    }

    updateEntropyStatus(value);
    chart.update();

}

function updateEntropyStatus(value) {
    const el = document.getElementById("status-entropy");
    if (!el) return;

    if (value >= 7.5) {
        el.innerText = "CRITICAL";
        el.style.color = "#ff3366";
        el.className = "status-indicator alert";
    }
    else if (value >= 6.0) {
        el.innerText = "WARNING";
        el.style.color = "#ffcc00";
        el.className = "status-indicator warning";
    }
    else {
        el.innerText = "NORMAL";
        el.style.color = "#00cc66";
        el.className = "status-indicator normal";
    }
}

function updateAsciiGauge(value) {

    const chart =
        detectionCharts["ascii_ratio"];

    if (!chart) return;

    const percentage =
        Math.max(
            0,
            Math.min(1, sanitizeValue(value))
        );

    chart.data.datasets[0].data = [

        percentage,
        1 - percentage

    ];

    let color;

    if (percentage <= 0.4)

        color = "#ff3366";

    else if (percentage <= 0.6)

        color = "#ffcc00";

    else

        color = "#00cc66";

    chart.data.datasets[0]
        .backgroundColor[0] =
        color;

    chart.update();

    updateAsciiStatus(value);

}

function updateAsciiStatus(value) {

    const el =
        document.getElementById(
            "status-ascii"
        );

    if (!el) return;

    if (value <= 0.4) {

        el.className =
            "status-indicator alert";

        el.innerText =
            "ALERT";

    }

    else if (value <= 0.6) {

        el.className =
            "status-indicator warning";

        el.innerText =
            "WARN";

    }

    else {

        el.className =
            "status-indicator normal";

        el.innerText =
            "NORMAL";

    }

}

function createTimingChart(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;
    const ctx = canvas.getContext("2d");
    return new Chart(ctx, {
        type: "scatter",
        data: {
            datasets: [
                {
                    type: "scatter",
                    label: "Packet Interval",
                    data: [],
                    backgroundColor: "#00cc66",
                    pointRadius: 4
                },
                {
                    type: "line",
                    label: "Mean Interval",
                    data: [],
                    borderColor: "#3399ff",
                    borderWidth: 2,
                    pointRadius: 0,
                    fill: false
                },
                {
                    type: "line",
                    label: "Upper Tolerance",
                    data: [],
                    borderColor: "rgba(255, 204, 0, 0.3)",
                    backgroundColor: "rgba(255, 204, 0, 0.1)",
                    borderWidth: 1,
                    pointRadius: 0,
                    fill: '+1'
                },
                {
                    type: "line",
                    label: "Lower Tolerance",
                    data: [],
                    borderColor: "rgba(255, 204, 0, 0.3)",
                    borderWidth: 1,
                    pointRadius: 0,
                    fill: false
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    type: "linear",
                    title: { display: true, text: "Packet Sequence" },
                    grid: { color: "#1f2933" }
                },
                y: {
                    beginAtZero: true,
                    grace: '10%',
                    title: { display: true, text: "Packet Interval (sec)" },
                    grid: { color: "#1f2933" },
                    ticks: { precision: 2 }
                }
            }
        }
    });
}

let timingSequence = 0;

function updateTimingDashboard(metrics) {
    const chart = detectionCharts["periodicity"];
    if (!chart) return;

    // UI Metadata
    const avgEl = document.getElementById("timing-avg-interval-text");
    const curEl = document.getElementById("timing-cur-interval-text");
    const cvEl = document.getElementById("timing-cv-text");
    const pEl = document.getElementById("timing-periodicity-text");
    const pattEl = document.getElementById("timing-pattern-text");

    if (avgEl) avgEl.innerText = (metrics.mean_interval || 0).toFixed(2) + " sec";
    if (curEl) curEl.innerText = (metrics.current_interval || 0).toFixed(2) + " sec";
    if (cvEl) cvEl.innerText = (metrics.cv || 0).toFixed(2);
    if (pEl) pEl.innerText = (metrics.periodicity || 0).toFixed(2);
    if (pattEl) pattEl.innerText = metrics.pattern || "NORMAL";

    const footerEl = document.getElementById("timing-percent");
    if (footerEl) footerEl.innerText = (metrics.periodicity || 0).toFixed(2) + " score";

    updateTimingStatus(metrics.periodicity);

    const xVal = timingSequence++;
    const maxPoints = 50;

    // Add Packet Interval
    chart.data.datasets[0].data.push({ x: xVal, y: sanitizeValue(metrics.current_interval) });

    // Add Mean Interval
    chart.data.datasets[1].data.push({ x: xVal, y: sanitizeValue(metrics.mean_interval) });

    // Add Tolerance Band (+/- 25%)
    const mean = metrics.mean_interval || 0;
    const tol = 0.25 * mean;
    chart.data.datasets[2].data.push({ x: xVal, y: mean + tol });
    chart.data.datasets[3].data.push({ x: xVal, y: mean - tol });

    chart.data.datasets.forEach(ds => {
        if (ds.data.length > maxPoints) ds.data.shift();
    });

    chart.update();
}

function updateTimingStatus(value) {
    const el = document.getElementById("status-periodicity");
    if (!el) return;

    if (value >= 0.6) {
        el.className = "status-indicator alert";
        el.innerText = "BEACONING";
    }
    else if (value >= 0.3) {
        el.className = "status-indicator warning";
        el.innerText = "SUSPICIOUS";
    }
    else {
        el.className = "status-indicator normal";
        el.innerText = "NORMAL";
    }
}

function createCapacityAreaChart(canvasId) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx =
        canvas.getContext("2d");

    const gradient =
        ctx.createLinearGradient(
            0,
            0,
            0,
            300
        );

    gradient.addColorStop(
        0,
        "rgba(51,153,255,0.4)"
    );

    gradient.addColorStop(
        1,
        "rgba(51,153,255,0.05)"
    );

    return new Chart(ctx, {

        type: "line",

        data: {

            labels: [],

            datasets: [

                {
                    label:
                        "Capacity",

                    data: [],

                    borderColor:
                        "#3399ff",

                    backgroundColor:
                        gradient,

                    fill: true,

                    tension: 0.35,

                    borderWidth: 2,

                    pointRadius: 0
                },

                {
                    label:
                        "Threshold",

                    data: [],

                    borderColor:
                        "#ff3366",

                    borderDash: [6, 6],

                    borderWidth: 2,

                    pointRadius: 0
                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            animation: false,

            plugins: {

                legend: {
                    display: false
                }

            },

            scales: {

                x: {
                    display: true,
                    title: { display: true, text: "Time (seconds)" },
                    ticks: { maxTicksLimit: 6, color: "#9ca3af" },
                    grid: { color: "#1f2933" }
                },

                y: {
                    beginAtZero: true,
                    grace: "20%",
                    position: "right",
                    title: {
                        display: true,
                        text:
                            "Capacity (bps)"
                    },

                    grid: {
                        color:
                            "#1f2933"
                    },
                    ticks: { precision: 2 }

                }

            }

        }

    });

}

function updateCapacityArea(value) {

    const chart =
        detectionCharts["capacity"];

    if (!chart) return;

    const threshold =
        600;

    const time =
        new Date()
            .toLocaleTimeString();

    chart.data.labels.push(time);

    chart.data.datasets[0]
        .data.push(sanitizeValue(value));

    chart.data.datasets[1]
        .data.push(threshold);

    const maxPoints = 20;

    if (
        chart.data.labels.length >
        maxPoints
    ) {

        chart.data.labels.shift();

        chart.data.datasets
            .forEach(ds =>
                ds.data.shift()
            );

    }

    chart.update();

}

function updateCapacityDashboard(metrics) {
    updateCapacityArea(metrics.capacity);

    // UI Metadata
    const curEl = document.getElementById("capacity-cur-text");
    const baseEl = document.getElementById("capacity-base-text");
    const totEl = document.getElementById("capacity-total-text");
    const durEl = document.getElementById("capacity-dur-text");

    if (curEl) curEl.innerText = (metrics.capacity || 0).toFixed(2) + " bits/sec";
    if (baseEl) baseEl.innerText = (metrics.baseline_capacity || 0).toFixed(2) + " bits/sec"; // optional
    if (totEl) totEl.innerText = (metrics.capacity_total_data || 0).toLocaleString() + " bytes";
    if (durEl) durEl.innerText = (metrics.capacity_duration || 0).toFixed(2) + " sec";

    const footEl = document.getElementById("capacity-val");
    if (footEl) footEl.innerText = (metrics.capacity || 0).toFixed(2) + " bps";

    if (metrics.capacity_status) {
        updateCustomCapacityStatus(metrics.capacity_status);
    } else {
        updateCapacityStatus(metrics.capacity);
    }
}

function updateCustomCapacityStatus(statusText) {
    const el = document.getElementById("status-capacity");
    if (!el) return;

    if (statusText === "HIGH") {
        el.className = "status-indicator alert";
        el.innerText = "HIGH";
    } else if (statusText === "SUSPICIOUS") {
        el.className = "status-indicator warning";
        el.innerText = "SUSPICIOUS";
    } else {
        el.className = "status-indicator normal";
        el.innerText = "NORMAL";
    }
}

function updateSemanticDashboard(metrics) {
    const s_status = metrics.semantic_status || "VALID";
    const s_violations = metrics.semantic_violations || [];

    // UI Metadata Elements
    const trigEl = document.getElementById("sem-trigger-text");
    const tempEl = document.getElementById("sem-temporal-text");
    const integEl = document.getElementById("sem-integrity-text");
    const protoEl = document.getElementById("sem-protocol-text");
    const statusEl = document.getElementById("status-semantic");

    // Determine individual check states
    const trigMissing = s_violations.includes("Missing Trigger Packet") || s_violations.includes("Missing Trigger Packet (Outside Observation Window)");
    const tempViol = s_violations.includes("Temporal Violation");
    const integViol = s_violations.includes("Referential Integrity Violation");
    const protoViol = s_status === "MALFORMED" || s_violations.includes("Port Unreachable for non-TCP/UDP") || s_violations.includes("Duplicate Error Packet");

    if (trigEl) trigEl.innerText = trigMissing ? "Missing" : "Found";
    if (tempEl) tempEl.innerText = tempViol ? "Failed" : "Passed";
    if (integEl) integEl.innerText = integViol ? "Failed" : "Passed";
    if (protoEl) protoEl.innerText = protoViol ? "Invalid" : "Valid";

    if (statusEl) {
        if (s_status === "VALID") {
            statusEl.className = "status-indicator normal";
            statusEl.innerText = "VALID";
        } else if (s_status === "INCONSISTENT") {
            statusEl.className = "status-indicator warning";
            statusEl.innerText = "INCONSISTENT";
        } else {
            statusEl.className = "status-indicator alert";
            statusEl.innerText = s_status; // INVALID or MALFORMED
        }
    }

    // Table population
    if (s_status !== "VALID") {
        const tbody = document.getElementById("semantic-body");
        if (tbody) {
            const timeStr = new Date().toLocaleTimeString();
            // Create a pseudo packet ID for display
            const pktIdStr = "PKT-" + Math.floor(Math.random() * 10000);

            s_violations.forEach(v => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td>${pktIdStr}</td>
                    <td>${v}</td>
                    <td>${timeStr}</td>
                    <td><span class="${s_status === 'INCONSISTENT' ? 'text-warning' : 'text-danger'}">${s_status}</span></td>
                `;
                tbody.prepend(tr);
            });

            // Keep recent 50
            while (tbody.children.length > 50) {
                tbody.removeChild(tbody.lastChild);
            }
        }
    }
}


function updateCapacityStatus(value) {

    const el =
        document.getElementById(
            "status-capacity"
        );

    if (!el) return;

    if (value >= 600) {

        el.className =
            "status-indicator alert";

        el.innerText =
            "ALERT";

    }

    else if (value >= 300) {

        el.className =
            "status-indicator warning";

        el.innerText =
            "WARN";

    }

    else {

        el.className =
            "status-indicator normal";

        el.innerText =
            "NORMAL";

    }

}

function createCompressionRatioChart(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return null;
    const ctx = canvas.getContext("2d");
    return new Chart(ctx, {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "Compression Ratio",
                    data: [],
                    borderColor: "#00cc66",
                    backgroundColor: "rgba(0,204,102,0.08)",
                    fill: true,
                    tension: 0.35,
                    borderWidth: 2,
                    pointRadius: 0
                },
                {
                    label: "Threshold",
                    data: [],
                    borderColor: "#ff3366",
                    borderDash: [6, 6],
                    borderWidth: 2,
                    pointRadius: 0
                },
                {
                    label: "Alert",
                    data: [],
                    showLine: false,
                    pointRadius: 6,
                    pointBackgroundColor: "#ff3366"
                }
            ]
        },
        options: {
            animation: false,
            responsive: true,
            maintainAspectRatio: false,
            layout: { padding: 8 },
            plugins: {
                legend: { display: false },
                annotation: {
                    annotations: {
                        normalZone: {
                            type: "box",
                            yMin: 0,
                            yMax: 0.7,
                            backgroundColor: "rgba(0,204,102,0.05)"
                        },
                        warningZone: {
                            type: "box",
                            yMin: 0.7,
                            yMax: 0.9,
                            backgroundColor: "rgba(255,204,0,0.05)"
                        },
                        criticalZone: {
                            type: "box",
                            yMin: 0.9,
                            yMax: 1,
                            backgroundColor: "rgba(255,51,102,0.08)"
                        }
                    }
                }
            },
            scales: {
                x: {
                    display: true,
                    title: { display: true, text: "Time (seconds)" },
                    ticks: { maxTicksLimit: 6, color: "#9ca3af" },
                    grid: { color: "#1f2933" }
                },
                y: {
                    beginAtZero: true,
                    grace: "15%",
                    position: "right",
                    title: { display: true, text: "Ratio" },
                    ticks: { color: "#9ca3af", precision: 2 },
                    grid: { color: "#1f2933", borderDash: [2, 4] }
                }
            }
        }
    });
}

function updateCompressionRatioChart(value) {
    const chart = detectionCharts["compression_ratio"];
    if (!chart) return;

    const threshold = 0.9;
    const time = new Date().toLocaleTimeString();

    chart.data.labels.push(time);
    chart.data.datasets[0].data.push(sanitizeValue(value));
    chart.data.datasets[1].data.push(threshold);

    if (value >= threshold) {
        chart.data.datasets[2].data.push({ x: time, y: value });
    } else {
        chart.data.datasets[2].data.push(null);
    }

    if (chart.data.labels.length > 20) {
        chart.data.labels.shift();
        chart.data.datasets.forEach(ds => ds.data.shift());
    }

    updateCompressionStatus(value);
    chart.update();

    const footEl = document.getElementById("compression-percent");
    if (footEl) footEl.innerText = Math.round(value * 100) + "%";
}

function updateCompressionStatus(value) {
    const el = document.getElementById("status-compression");
    if (!el) return;

    if (value >= 0.9) {
        el.className = "status-indicator alert";
        el.innerText = "ALERT";
    } else if (value >= 0.7) {
        el.className = "status-indicator warning";
        el.innerText = "WARN";
    } else {
        el.className = "status-indicator normal";
        el.innerText = "NORMAL";
    }
}

function createBurstColumnChart(canvasId) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx =
        canvas.getContext("2d");

    return new Chart(ctx, {

        type: "bar",

        data: {

            labels: [],

            datasets: [

                {

                    label:
                        "Burst Rate",

                    data: [],

                    backgroundColor:
                        "#3399ff",

                    borderWidth: 0,

                    barPercentage: 0.8,

                    categoryPercentage: 0.9

                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            animation: false,

            plugins: {

                legend: {
                    display: false
                }

            },

            scales: {

                x: {
                    display: true,
                    title: { display: true, text: "Time Window" },
                    ticks: { maxTicksLimit: 6, color: "#9ca3af" },
                    grid: { color: "#1f2933" }
                },

                y: {
                    beginAtZero: true,
                    grace: "15%",
                    title: {
                        display: true,
                        text:
                            "Packets / Interval"
                    },

                    grid: {
                        color:
                            "#1f2933"
                    },
                    ticks: { precision: 2 }

                }

            }

        }

    });

}

function updateBurstColumn(value) {

    const chart =
        detectionCharts["burst"];

    if (!chart) return;

    const time =
        new Date()
            .toLocaleTimeString();

    chart.data.labels.push(time);

    chart.data.datasets[0]
        .data.push(sanitizeValue(value));

    const maxPoints = 20;

    if (
        chart.data.labels.length >
        maxPoints
    ) {

        chart.data.labels.shift();

        chart.data.datasets[0]
            .data.shift();

    }

    // Dynamic coloring

    let color;

    if (value >= 15)

        color = "#ff3366";

    else if (value >= 5)

        color = "#ffcc00";

    else

        color = "#00cc66";

    chart.data.datasets[0]
        .backgroundColor = color;

    chart.update();

    updateBurstStatus(value);

    const footEl = document.getElementById("burst-percent");
    if (footEl) footEl.innerText = value.toFixed(2) + " pkts/int";
}

function updateBurstStatus(value) {

    const el =
        document.getElementById(
            "status-burst"
        );

    if (!el) return;

    if (value >= 15) {

        el.className =
            "status-indicator alert";

        el.innerText =
            "ALERT";

    }

    else if (value >= 5) {

        el.className =
            "status-indicator warning";

        el.innerText =
            "WARN";

    }

    else {

        el.className =
            "status-indicator normal";

        el.innerText =
            "NORMAL";

    }

}

let ttlBuckets =
    new Array(6).fill(0);

function createTTLDistributionChart(canvasId) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas) return null;

    const ctx =
        canvas.getContext("2d");

    return new Chart(ctx, {

        type: "bar",

        data: {

            labels: [

                "0-50",
                "51-100",
                "101-150",
                "151-200",
                "201-230",
                "231-255"

            ],

            datasets: [

                {

                    label:
                        "TTL Distribution",

                    data:
                        ttlBuckets,

                    backgroundColor: [

                        "#00cc66",
                        "#00cc66",
                        "#ffcc00",
                        "#ffcc00",
                        "#ff3366",
                        "#ff3366"

                    ],

                    borderWidth: 0

                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            animation: false,

            plugins: {

                legend: {
                    display: false
                }

            },

            scales: {

                x: {

                    grid: {
                        display: false
                    }

                },

                y: {

                    beginAtZero: true,

                    title: {

                        display: true,

                        text:
                            "Packet Count"

                    },

                    grid: {
                        color:
                            "#1f2933"
                    }

                }

            }

        }

    });

}

function updateTTLDistribution(value) {

    const chart =
        detectionCharts["ttl"];

    if (!chart) return;

    let index = 0;

    if (value <= 50)

        index = 0;

    else if (value <= 100)

        index = 1;

    else if (value <= 150)

        index = 2;

    else if (value <= 200)

        index = 3;

    else if (value <= 230)

        index = 4;

    else

        index = 5;

    ttlBuckets[index]++;

    const total =
        ttlBuckets.reduce(
            (a, b) => a + b,
            0
        );

    if (total > 50) {

        ttlBuckets =
            ttlBuckets.map(v =>
                Math.max(0, v - 1)
            );

    }

    chart.update();

    updateTTLStatus(value);

    const footEl = document.getElementById("ttl-percent");
    if (footEl) footEl.innerText = value + " count";
}

function updateTTLStatus(value) {

    const el =
        document.getElementById(
            "status-ttl"
        );

    if (!el) return;

    if (value > 150) {

        el.className =
            "status-indicator alert";

        el.innerText =
            "ALERT";

    }

    else if (value > 100) {

        el.className =
            "status-indicator warning";

        el.innerText =
            "WARN";

    }

    else {

        el.className =
            "status-indicator normal";

        el.innerText =
            "NORMAL";

    }

}
