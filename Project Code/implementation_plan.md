Great — I reviewed your full HTML/CSS/JS demo file, and it's already clean and modular. We'll now **upgrade it professionally**, not rewrite it. The goal is to make each individual technique graph clearly interpretable for reviewers while keeping your structure intact.

Your current implementation in **** uses a generic `createLineChart()` and `createBarChart()` with random mock data. We'll enhance this with:

* Proper value ranges per technique
* Threshold lines
* Status indicators (NORMAL / WARNING / ALERT)
* Rolling window stability
* Consistent chart behavior

No architecture changes.

---

# What We Will Improve (Based on Your Current Code)

Your current chart factory:

```javascript
function createLineChart(canvasId, title)
```

is good. We'll extend it with:

```text
1) Threshold line
2) Fixed Y-axis ranges
3) Status indicator
4) Rolling window
```

These are the four professional upgrades.

---

# Step 1 — Add Status Indicator to Each Panel

Modify your HTML section slightly.

Change this:

```html
<h3><i class="fa-solid fa-braille"></i> Entropy</h3>
```

To:

```html
<h3>
<i class="fa-solid fa-braille"></i>
Entropy
<span class="status-indicator normal" id="status-entropy">
NORMAL
</span>
</h3>
```

Do this for all 8 panels:

```text
status-entropy
status-ascii
status-compression
status-periodicity
status-ttl
status-burst
status-flow
status-capacity
```

---

# Step 2 — Add CSS for Status Indicators

Add this to your existing CSS block.

```css
.status-indicator {
    float: right;
    font-size: 10px;
    font-weight: 600;
    padding: 2px 6px;
    border-radius: 4px;
}

.normal {
    background: #1f7a3a;
    color: #b6ffce;
}

.warning {
    background: #a86f00;
    color: #ffe9a6;
}

.alert {
    background: #8b0000;
    color: #ffd6d6;
}
```

---

# Step 3 — Replace createLineChart With Professional Version

Replace your current function in **** with this upgraded one.

```javascript
function createLineChart(canvasId, title, config) {

    const ctx =
        document.getElementById(canvasId)
        .getContext('2d');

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
                    borderDash: [6,6],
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
                    min: config.min,
                    max: config.max,
                    position: 'right',
                    grid: {
                        color: '#30363d'
                    }
                }

            }
        }

    });

}
```

---

# Step 4 — Define Professional Ranges for Each Technique

Add this configuration block.

```javascript
const chartConfigs = {

    entropy: {
        min: 0,
        max: 8,
        threshold: 7.5
    },

    ascii: {
        min: 0,
        max: 1,
        threshold: 0.4
    },

    compression: {
        min: 0,
        max: 1,
        threshold: 0.9
    },

    periodicity: {
        min: 0,
        max: 1,
        threshold: 0.7
    },

    ttl: {
        min: 0,
        max: 10,
        threshold: 6
    },

    burst: {
        min: 0,
        max: 25,
        threshold: 15
    },

    flow: {
        min: 0,
        max: 60,
        threshold: 30
    },

    capacity: {
        min: 0,
        max: 800,
        threshold: 600
    }

};
```

These match your risk normalization ranges from the fusion logic.

---

# Step 5 — Initialize Charts Using Config

Replace your current initialization block.

```javascript
window.addEventListener('DOMContentLoaded', () => {

    charts = {

        entropy:
            createLineChart(
                "chart-entropy",
                "Entropy",
                chartConfigs.entropy
            ),

        ascii:
            createLineChart(
                "chart-ascii",
                "ASCII",
                chartConfigs.ascii
            ),

        compression:
            createLineChart(
                "chart-compression",
                "Compression",
                chartConfigs.compression
            ),

        periodicity:
            createLineChart(
                "chart-periodicity",
                "Periodicity",
                chartConfigs.periodicity
            ),

        ttl:
            createLineChart(
                "chart-ttl",
                "TTL",
                chartConfigs.ttl
            ),

        burst:
            createLineChart(
                "chart-burst",
                "Burst",
                chartConfigs.burst
            ),

        flow:
            createLineChart(
                "chart-flow",
                "Flow Duration",
                chartConfigs.flow
            ),

        capacity:
            createLineChart(
                "chart-capacity",
                "Capacity",
                chartConfigs.capacity
            )

    };

});
```

---

# Step 6 — Add Rolling Window + Status Logic

Add this helper function.

```javascript
function updateChart(chart, value, config, statusId) {

    const time =
        new Date().toLocaleTimeString();

    chart.data.labels.push(time);

    chart.data.datasets[0].data.push(value);

    chart.data.datasets[1].data.push(
        config.threshold
    );

    if (chart.data.labels.length > 50) {

        chart.data.labels.shift();

        chart.data.datasets[0].data.shift();

        chart.data.datasets[1].data.shift();

    }

    updateStatus(
        value,
        config.threshold,
        statusId
    );

    chart.update();

}
```

---

# Step 7 — Status Logic

```javascript
function updateStatus(value, threshold, id) {

    const el =
        document.getElementById(id);

    if (value >= threshold)
        el.className =
            "status-indicator alert";

    else if (value >= threshold * 0.7)
        el.className =
            "status-indicator warning";

    else
        el.className =
            "status-indicator normal";

}
```

---

# Result After These Changes

Your dashboard will now show:

```text
Entropy graph
ASCII graph
Compression graph
Periodicity graph
TTL graph
Burst graph
Flow duration graph
Capacity graph
```

Each with:

```text
Proper scale
Threshold line
Status indicator
Stable performance
Professional visualization
```

---

`
