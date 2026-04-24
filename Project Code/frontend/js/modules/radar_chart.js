import { safeDivide } from './utils.js';
let radarChart = null;

export function initRadarChart() {
    const canvas = document.getElementById('chart-radar');
    if (!canvas) return;

    // Destroy existing if re-initializing
    if (radarChart) {
        radarChart.destroy();
    }

    const ctx = canvas.getContext('2d');
    
    radarChart = new Chart(ctx, {
        type: 'radar',
        data: {
            labels: [
                'Entropy',
                'ASCII Ratio',
                'Compression',
                'Timing CV',
                'Periodicity',
                'TTL Var',
                'Burst',
                'Capacity'
            ],
            datasets: [{
                label: 'Flow Indicators',
                data: [0, 0, 0, 0, 0, 0, 0, 0],
                backgroundColor: 'rgba(51, 153, 255, 0.2)',
                borderColor: '#3399ff',
                pointBackgroundColor: '#ff3366',
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                r: {
                    min: 0,
                    max: 1.0,
                    ticks: {
                        stepSize: 0.2,
                        display: false // hide numbers to keep it clean
                    },
                    grid: {
                        color: '#252b36'
                    },
                    pointLabels: {
                        color: '#8b949e',
                        font: {
                            family: "'Roboto Mono', monospace",
                            size: 10
                        }
                    },
                    angleLines: {
                        color: '#252b36'
                    }
                }
            },
            plugins: {
                legend: { display: false }
            }
        }
    });

    return radarChart;
}

export function updateRadarChart(metrics) {
    if (!radarChart) return;

    // 1. Radar Chart Normalization (Important)
    // We must normalize every metric to 0-1 range before plotting.
    // Ensure safety bounds via Math.max and Math.min
    const normalizedData = [
        Math.min(Math.max(safeDivide(metrics.entropy, 8.0), 0), 1.0),                  // Entropy scale 0-8
        Math.min(Math.max(metrics.ascii_ratio, 0), 1.0),                    // ASCII already 0-1
        Math.min(Math.max(metrics.compression_ratio, 0), 1.0),              // Compression already 0-1
        Math.min(Math.max(metrics.cv, 0), 1.0),                               // CV usually 0-1 but can spike
        Math.min(Math.max(safeDivide(metrics.periodicity, 20.0), 0), 1.0),             // Periodicity score (raw peak index normalized to 20 bins)
        Math.min(metrics.ttl * 0.1, 1.0),                                   // TTL var scale, 10+ is max
        Math.min(safeDivide(metrics.burst, 10.0), 1.0),                                // Burst rate, 10 is max
        Math.min(safeDivide(metrics.capacity, 2000.0), 1.0)                            // Capacity normalized against 2000 bps
    ];

    radarChart.data.datasets[0].data = normalizedData;
    radarChart.update();
}

export function resetRadarChart() {
    if (radarChart) {
        radarChart.data.datasets[0].data = [0, 0, 0, 0, 0, 0, 0, 0];
        radarChart.update();
    }
}
