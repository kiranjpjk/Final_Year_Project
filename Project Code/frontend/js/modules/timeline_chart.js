let timelineChart = null;

// 3. Traffic Timeline Data Growth Safeguard
const MAX_POINTS = 100;
const timestamps = [];
const packetCounts = []; // Instead of direct flow, we'll plot flow duration packets or global rates

export function initTimelineChart() {
    const canvas = document.getElementById('chart-timeline');
    if (!canvas) return;

    if (timelineChart) {
        timelineChart.destroy();
    }

    const ctx = canvas.getContext('2d');

    // Initial pre-fill
    const initLabels = Array(MAX_POINTS).fill('');
    const initData = Array(MAX_POINTS).fill(0);

    timelineChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: initLabels,
            datasets: [{
                label: 'ICMP Packet Rate',
                data: initData,
                borderColor: '#9933ff',
                backgroundColor: 'rgba(153, 51, 255, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.35,
                pointRadius: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: {
                    display: true,
                    title: { display: true, text: "Time (seconds)" },
                    ticks: { maxTicksLimit: 6, color: "#9ca3af" }
                },
                y: {
                    beginAtZero: true,
                    grid: { color: '#252b36', borderDash: [4, 4] },
                    ticks: { color: '#8b949e' }
                }
            },
            animation: {
                duration: 0
            }
        }
    });
}

// Global active packets proxy update. A better way in prod is tracking intervals
let currentIntervalCount = 0;

export function registerPacketForTimeline() {
    currentIntervalCount++;
}

// Call this every second via setInterval to update the chart
export function tickTimeline() {
    if (!timelineChart) return;

    const now = new Date();
    const ts = now.getHours() + ':' + now.getMinutes() + ':' + now.getSeconds();

    // Push new data
    timelineChart.data.labels.push(ts);
    timelineChart.data.datasets[0].data.push(currentIntervalCount);

    // Limit window size
    if (timelineChart.data.labels.length > MAX_POINTS) {
        timelineChart.data.labels.shift();
        timelineChart.data.datasets[0].data.shift();
    }

    // Reset current interval count
    currentIntervalCount = 0;

    timelineChart.update();
}

export function resetTimelineChart() {
    if (timelineChart) {
        timelineChart.data.labels = Array(MAX_POINTS).fill('');
        timelineChart.data.datasets[0].data = Array(MAX_POINTS).fill(0);
        timelineChart.update();
    }
}
