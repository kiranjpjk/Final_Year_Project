/**
 * stability_index.js
 * ──────────────────
 * Renders the System Stability radial gauge and health factors.
 */

export function updateStabilityUI(score, factors) {
    if (score === undefined || !factors) return;

    // 1. Update Score & Gauge
    const scoreEl = document.getElementById('stability-score-val');
    const fillEl = document.getElementById('stability-gauge-fill');
    const pillEl = document.getElementById('stability-status-pill');

    if (scoreEl) scoreEl.innerText = score.toFixed(2);

    if (fillEl) {
        // SVG Circle circumference is ~283 (2 * pi * 45)
        const offset = 283 - (score * 283);
        fillEl.style.strokeDashoffset = offset;
        
        // Color the gauge based on score
        if (score < 0.4) fillEl.style.stroke = '#ff3366';
        else if (score < 0.7) fillEl.style.stroke = '#ff9933';
        else fillEl.style.stroke = '#00cc66';
    }

    // 2. Update Status Pill
    if (pillEl) {
        let status = 'STABLE';
        let className = 'status-pill stable';
        
        if (score < 0.4) {
            status = 'UNSTABLE';
            className = 'status-pill unstable';
        } else if (score < 0.7) {
            status = 'DEGRADED';
            className = 'status-pill degraded';
        }
        
        pillEl.innerText = status;
        pillEl.className = className;
    }

    // 3. Update Factor Bars
    updateFactorBar('stab-accuracy', factors.accuracy);
    updateFactorBar('stab-noise', factors.noise);
    updateFactorBar('stab-resp', factors.responsiveness);
    updateFactorBar('stab-base', factors.baseline);
    updateFactorBar('stab-res', factors.resources);
}

function updateFactorBar(id, val) {
    const bar = document.getElementById(id);
    if (bar) {
        const percent = (val * 100).toFixed(0) + '%';
        bar.style.width = percent;
        
        // Update text label if it exists (id format like 'factor-accuracy-val')
        const namePart = id.split('-')[1]; // e.g., 'accuracy'
        const textEl = document.getElementById(`factor-${namePart}-val`);
        if (textEl) textEl.innerText = percent;

        // Dynamic coloring for factor bars
        if (val < 0.4) bar.style.backgroundColor = '#ff3366';
        else if (val < 0.7) bar.style.backgroundColor = '#ff9933';
        else bar.style.backgroundColor = '#00cc66';
    }
}

export function resetStabilityUI() {
    updateStabilityUI(0.0, {
        accuracy: 0,
        noise: 0,
        responsiveness: 0,
        baseline: 0,
        resources: 0
    });
}
