import { safeDivide } from './utils.js';

/**
 * Response Simulation Module
 * Handles visual representation of automated response plans.
 */

export function initResponseSimulation(socket) {
    console.log("Response Simulation Module Initialized");

    const actionText = document.getElementById('sim-recommended-action');
    const statusText = document.getElementById('sim-status-value');
    const stepText = document.getElementById('sim-current-step');
    const progressPercent = document.getElementById('sim-progress-percent');
    const progressFill = document.getElementById('sim-progress-fill');
    const progressBlocks = document.getElementById('sim-progress-blocks');
    const timelineList = document.getElementById('sim-timeline-list');
    const panel = document.querySelector('.response-simulation-panel');

    socket.on('response_simulation', (data) => {
        updateSimulationUI(data);
    });

    function updateSimulationUI(data) {
        if (!panel) return;

        // Update Panel State classes
        panel.className = `chart-panel response-simulation-panel sim-status-${data.status}`;

        if (actionText) actionText.innerText = data.action;
        if (statusText) statusText.innerText = data.status;
        if (stepText) stepText.innerText = data.step;
        if (progressPercent) progressPercent.innerText = `${data.progress}%`;
        if (progressFill) progressFill.style.width = `${data.progress}%`;

        // Update Progress Blocks [■■■■■■□□□□]
        if (progressBlocks) {
            const totalBlocks = 10;
            const filledBlocks = Math.round(safeDivide(data.progress, 100) * totalBlocks);
            let blocksHtml = '';
            for (let i = 0; i < totalBlocks; i++) {
                if (i < filledBlocks) {
                    blocksHtml += '<span class="filled">■</span>';
                } else {
                    blocksHtml += '<span>□</span>';
                }
            }
            progressBlocks.innerHTML = blocksHtml;
        }

        // Update Timeline
        if (timelineList) {
            // Remove empty placeholder
            const empty = timelineList.querySelector('.timeline-empty');
            if (empty) {
                empty.remove();
            }

            // If it's a new simulation (Status: PREPARING), clear the list
            if (data.status === 'PREPARING' && data.progress === 0) {
                timelineList.innerHTML = '';
            }

            // Add new event
            const now = new Date();
            const timeStr = now.getHours().toString().padStart(2, '0') + ":" +
                           now.getMinutes().toString().padStart(2, '0') + ":" +
                           now.getSeconds().toString().padStart(2, '0');

            const event = document.createElement('div');
            event.className = 'timeline-event';
            
            let msgClass = '';
            if (data.status === 'EXECUTING') msgClass = 'executing';
            else if (data.status === 'COMPLETED') msgClass = 'executed';

            event.innerHTML = `
                <span class="timeline-time">${timeStr}</span>
                <span class="timeline-msg ${msgClass}">${data.step}</span>
            `;

            timelineList.prepend(event);
            
            // Limit history
            if (timelineList.children.length > 20) {
                timelineList.removeChild(timelineList.lastChild);
            }
        }
    }

    const btnManual = document.getElementById('btnManualSim');
    if (btnManual) {
        btnManual.addEventListener('click', () => {
            // In a real system, this might trigger a specific flow analysis.
            // For simulation, we'll just ask the backend to run a generic INVESTIGATE plan
            socket.emit('start_manual_simulation', { action: 'INVESTIGATE' });
        });
    }
}

export function resetResponseSimulation() {
    const actionText = document.getElementById('sim-recommended-action');
    const statusText = document.getElementById('sim-status-value');
    const stepText = document.getElementById('sim-current-step');
    const progressPercent = document.getElementById('sim-progress-percent');
    const progressFill = document.getElementById('sim-progress-fill');
    const progressBlocks = document.getElementById('sim-progress-blocks');
    const timelineList = document.getElementById('sim-timeline-list');
    
    if (actionText) actionText.innerText = 'MONITOR';
    if (statusText) statusText.innerText = 'IDLE';
    if (stepText) stepText.innerText = 'Awaiting Recommendation...';
    if (progressPercent) progressPercent.innerText = '0%';
    if (progressFill) progressFill.style.width = '0%';
    if (progressBlocks) progressBlocks.innerHTML = '<span>□□□□□□□□□□</span>';
    if (timelineList) timelineList.innerHTML = '<div class="timeline-empty">Waiting for simulation triggers...</div>';
}
