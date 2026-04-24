export function openForensicModal(flow) {
    const flowModal = document.getElementById('flow-modal');
    const modalFlowTitle = document.querySelector('#modal-flow-title span');
    const modalDetails = document.getElementById('modal-flow-details');

    if (!flowModal || !modalFlowTitle || !modalDetails) return;

    // Title
    modalFlowTitle.innerText = flow.flow;

    // Handle string reasons list from backend if it matches alert data
    // Assuming 'flow' comes directly from active_flows. If backend doesn't send reasons
    // on `flow_update`, we'll generate local interpretations based on thresholds
    
    let reasonsHtml = "";
    if (flow.reasons && flow.reasons.length > 0) {
        reasonsHtml = flow.reasons.map(r => `<li>${r}</li>`).join("");
    } else {
        // Fallback local thresholds
        if (flow.entropy > 7.0) reasonsHtml += "<li>High Payload Entropy</li>";
        if (flow.ascii_ratio < 0.3) reasonsHtml += "<li>Low ASCII ratio</li>";
        if (flow.compression_ratio > 0.85) reasonsHtml += "<li>High compression resistance</li>";
        if (flow.cv < 0.5) reasonsHtml += "<li>Periodic timing bursts</li>";
        if (flow.periodicity > 0.5) reasonsHtml += "<li>Strong FFT periodicity</li>";
        if (flow.capacity > 300) reasonsHtml += "<li>High covert capacity</li>";
        if (reasonsHtml === "") reasonsHtml = "<li>None (Benign Behavior)</li>";
    }

    // Modal Details Body
    modalDetails.innerHTML = `
        <div style="display: flex; gap: 40px; margin-bottom: 20px;">
            <div style="flex: 1;">
                <h3 style="color: #3399ff; margin-bottom: 10px; border-bottom: 1px solid #252b36; padding-bottom: 5px;">General Status</h3>
                <p><strong>ICMP Type:</strong> ${flow.flow.split('-')[2]}</p>
                <p><strong>Packets:</strong> ${flow.packets}</p>
                <p><strong>Duration:</strong> ${flow.duration} s</p>
                <p><strong>Final Risk Score:</strong> <span style="color: ${flow.risk > 0.6 ? '#ff3366' : '#00cc66'}">${flow.risk}</span></p>
            </div>
            
            <div style="flex: 1;">
                <h3 style="color: #9933ff; margin-bottom: 10px; border-bottom: 1px solid #252b36; padding-bottom: 5px;">Payload Analysis</h3>
                <p><strong>Entropy:</strong> ${flow.entropy}</p>
                <p><strong>ASCII Ratio:</strong> ${flow.ascii_ratio}</p>
                <p><strong>Compression:</strong> ${flow.compression_ratio}</p>
            </div>
        </div>

        <div style="display: flex; gap: 40px; margin-bottom: 20px;">
            <div style="flex: 1;">
                <h3 style="color: #ff9933; margin-bottom: 10px; border-bottom: 1px solid #252b36; padding-bottom: 5px;">Timing & Capacity</h3>
                <p><strong>Interval CV:</strong> ${flow.cv}</p>
                <p><strong>FFT Periodicity:</strong> ${flow.periodicity}</p>
                <p><strong>Est. Capacity:</strong> ${flow.capacity} bps</p>
            </div>
            
            <div style="flex: 1;">
                <h3 style="color: #ff3366; margin-bottom: 10px; border-bottom: 1px solid #252b36; padding-bottom: 5px;">Detection Reasons</h3>
                <ul style="padding-left: 20px; color: #ff3366;">
                    ${reasonsHtml}
                </ul>
            </div>
        </div>
    `;

    flowModal.style.display = 'block';

    // Render local mini-chart for history (reuse existing logic hook)
    const ctx = document.getElementById('chart-flow-risk').getContext('2d');
    
    // Destroy existing mini chart attached to context if exists. Since chartJS caches by context,
    // we manage it through window explicitly for the modal
    if (window.forensicChartInstance) {
        window.forensicChartInstance.destroy();
    }

    const riskData = flow.risk_history || [];
    const labels = Array(riskData.length).fill('');

    window.forensicChartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Risk Score Evolution',
                data: riskData,
                borderColor: '#ff3366',
                backgroundColor: 'rgba(255, 51, 102, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: true, labels: { color: '#8b949e' } }
            },
            scales: {
                x: { display: false },
                y: {
                    min: 0,
                    max: 1.0,
                    grid: { color: '#252b36', borderDash: [4, 4] },
                    ticks: { stepSize: 0.2, color: '#8b949e' }
                }
            },
            elements: { point: { radius: 2, backgroundColor: '#ff3366' } }
        }
    });
}

// Global closer setup
export function initModalListeners() {
    const closeFlowModalBtn = document.getElementById('close-flow-modal');
    const flowModal = document.getElementById('flow-modal');

    if (closeFlowModalBtn) {
        closeFlowModalBtn.addEventListener('click', () => {
            if (flowModal) flowModal.style.display = 'none';
        });
    }

    // Close on outer click
    window.addEventListener('click', (e) => {
        if (e.target === flowModal) {
            flowModal.style.display = 'none';
        }
    });
}
