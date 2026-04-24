export function updateRiskMeter(score) {
    const bar = document.getElementById("risk-bar");
    const text = document.getElementById("risk-percent-text");
    if (!bar || !text) return;

    // Convert decimal score (0-1.0) to percentage
    const percent = Math.round(score * 100);
    
    let color = "#00cc66"; // Green (0-0.3)
    if (score >= 0.6) color = "#ff3366"; // Red (0.6-1.0)
    else if (score >= 0.3) color = "#ff9933"; // Yellow/Orange (0.3-0.6)
    
    bar.style.width = `${percent}%`;
    bar.style.backgroundColor = color;
    text.innerText = `${percent}%`;
}

export function resetRiskMeter() {
    updateRiskMeter(0);
}
