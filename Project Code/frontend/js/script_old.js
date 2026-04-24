document.addEventListener('DOMContentLoaded', () => {

    // ================= GLOBAL STATE =================
    let isMonitoring = false;
    const socket = io(); // Connect to backend

    // --- Navigation Logic ---
    const navItems = document.querySelectorAll('.nav-item');
    const sections = document.querySelectorAll('.view-section');

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const viewId = item.getAttribute('data-view');
            if (!viewId) return;

            navItems.forEach(n => n.classList.remove('active'));
            item.classList.add('active');

            sections.forEach(s => s.classList.remove('active'));
            const targetSection = document.getElementById(viewId);
            if (targetSection) targetSection.classList.add('active');
        });
    });

    // --- Control Logic ---
    function updateUIState(active) {
        // Update Sidebar Status
        const sysDot = document.getElementById('systemDot');
        if (sysDot) sysDot.style.background = active ? '#00cc66' : '#666';

        // Update Live View Button
        const btnLive = document.getElementById('btnStartLive');
        if (btnLive) {
            btnLive.innerHTML = active ?
                '<i class="fa-solid fa-stop"></i> Stop Monitoring' :
                '<i class="fa-solid fa-play"></i> Start Monitoring';
            btnLive.className = active ? 'btn btn-stop' : 'btn btn-start';
        }

        // Update Detection View Pill
        const pill = document.getElementById('statusPill');
        const txt = document.getElementById('statusText');
        if (pill && txt) {
            if (active) { pill.classList.add('running'); txt.innerText = "Monitoring"; }
            else { pill.classList.remove('running'); txt.innerText = "Stopped"; }
        }
    }

    // Load interfaces
    fetch('/interfaces')
        .then(res => res.json())
        .then(data => {
            const select = document.getElementById('interface-select');
            if (select) {
                select.innerHTML = '';
                if (data.interfaces && data.interfaces.length > 0) {
                    data.interfaces.forEach(iface => {
                        const opt = document.createElement('option');
                        opt.value = iface;
                        opt.textContent = iface;
                        select.appendChild(opt);
                    });
                } else {
                    select.innerHTML = '<option value="">Default</option>';
                }
            }
        })
        .catch(err => console.error("Could not load interfaces", err));

    function toggleMonitoring(start) {
        if (start) {
            const select = document.getElementById("interface-select");
            const iface = select ? select.value : null;
            socket.emit('start_sniffing', { interface: iface });
        } else {
            socket.emit('stop_sniffing');
        }
    }

    // Socket.IO Events
    socket.on('connect', () => {
        console.log("Connected to backend");
    });

    socket.on('sniffer_status', (data) => {
        isMonitoring = data.active;
        updateUIState(isMonitoring);
    });

    // --- Explainable Alerts UI ---
    socket.on("alert_event", (alert) => {

        // Flash top indicator (optional)
        const riskLabel = document.getElementById("kpi-risk");
        if (riskLabel) {
            riskLabel.innerText = "ANOMALOUS";
            riskLabel.style.color = "#ff3366";

            // Add pulse animation if risk > 0.8
            if (alert.risk > 0.8) {
                riskLabel.closest('.kpi-card').classList.add('alert-highlight');
            }
        }

        const tbody = document.getElementById("alerts-body");
        if (!tbody) return;

        // Create table row
        const row = document.createElement("tr");

        const semStatus = alert.semantic_status || "N/A";
        const semReasons = alert.semantic_violations ? alert.semantic_violations.join(", ") : "None";

        row.innerHTML = `
            <td>${alert.timestamp}</td>
            <td>${alert.flow}</td>
            <td>${alert.risk}</td>
            <td>${alert.reasons.join(", ")}</td>
            <td>${semStatus}</td>
            <td>${semReasons}</td>
        `;

        row.style.color = "#ff3366";
        if (alert.risk > 0.8) {
            row.classList.add('alert-highlight');
        }
        tbody.prepend(row);
    });

    // --- Flow Intelligence UI ---
    socket.on('flow_update', (active_flows) => {
        const tbody = document.getElementById('flows-body');
        if (!tbody) return;
        tbody.innerHTML = "";

        // Sort by risk descending
        Object.values(active_flows).sort((a, b) => b.risk - a.risk).forEach(flow => {
            const row = document.createElement('tr');

            let statusColor = "#666";
            if (flow.risk >= 0.6) statusColor = "#ff3366";
            else if (flow.risk >= 0.4) statusColor = "#ff9933";
            else statusColor = "#00cc66";

            row.innerHTML = `
                <td>${flow.flow}</td>
                <td>${flow.risk}</td>
                <td>${flow.duration}s</td>
                <td>${flow.packets}</td>
                <td style="color:${statusColor}; font-weight:bold;">${flow.status}</td>
            `;

            // Add click listener for Phase 8 Forensic Modal
            row.style.cursor = "pointer";
            row.addEventListener('click', () => {
                openForensicModal(flow);
            });

            tbody.appendChild(row);
        });
    });

    // --- Forensic Risk Modal (Phase 8) ---
    const flowModal = document.getElementById('flow-modal');
    const closeFlowModalBtn = document.getElementById('close-flow-modal');
    const modalFlowTitle = document.querySelector('#modal-flow-title span');
    let forensicChart = null;

    if (closeFlowModalBtn) {
        closeFlowModalBtn.addEventListener('click', () => {
            if (flowModal) flowModal.style.display = 'none';
        });
    }

    function openForensicModal(flow) {
        if (!flowModal) return;

        modalFlowTitle.innerText = flow.flow;
        flowModal.style.display = 'block';

        const ctx = document.getElementById('chart-flow-risk').getContext('2d');

        if (forensicChart) {
            forensicChart.destroy();
        }

        const riskData = flow.risk_history || [];
        const labels = Array(riskData.length).fill('');

        forensicChart = new Chart(ctx, {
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

    // --- Packet Buffer & Filtering ---
    const packetBuffer = [];
    const MAX_BUFFER = 5000; // Increased to keep history during high traffic
    const filterInput = document.getElementById('packet-filter');

    function renderTable() {
        const tbody = document.getElementById('traffic-body');
        if (!tbody) return;

        const filterText = filterInput ? filterInput.value.toLowerCase() : "";
        tbody.innerHTML = "";

        packetBuffer.forEach(packet => {
            // Simple filter: check if any field contains the text
            const searchString = `${packet.src} ${packet.dst} ${packet.type} ${packet.info}`.toLowerCase();

            if (filterText === "" || searchString.includes(filterText)) {
                const row = document.createElement('tr');
                row.innerHTML = `
                    <td>${packet.timestamp}</td>
                    <td>${packet.src}</td>
                    <td>${packet.dst}</td>
                    <td>${packet.type}</td>
                    <td>${packet.size}</td>
                    <td>${packet.info}</td>
                `;
                // Highlight row if Type 3 or Alert
                if (packet.type === 3) row.style.color = "#ff9933";

                tbody.prepend(row); // Prepend to show newest first
            }
        });
    }

    if (filterInput) {
        filterInput.addEventListener('input', renderTable);
    }

    socket.on('new_packet', (packet) => {
        // Add to buffer
        packetBuffer.push(packet);
        if (packetBuffer.length > MAX_BUFFER) packetBuffer.shift(); // Keep buffer size fixed

        renderTable();

        // Update Counters (ICMP Only)
        // ICMP packets typically have type field or info string containing 'ICMP'
        if (packet.type === 'ICMP' || (packet.info && packet.info.toUpperCase().includes('ICMP'))) {
            totalPackets++;
            document.getElementById('kpi-total').innerText = totalPackets.toLocaleString();
        }

        // Count only ICMP Type 3 packets for KPI
        // Accept either explicit type field or info string containing 'Type 3'
        if (( packet.icmp_type === 3) || (packet.info && packet.info.includes("Type 3"))) {
            type3Count++;
            document.getElementById('kpi-type3').innerText = type3Count;
        }

        // Update Rate Chart (Real-ish: just update on packet arrival)
        // ... (rest of logic handled in metrics_update mostly, but rate chart here)
    });

    socket.on("metrics_update", (m) => {
        // Update Value Labels
        document.getElementById("val-entropy").innerText = m.entropy;
        document.getElementById("val-cv").innerText = m.cv;
        document.getElementById("val-ttl").innerText = m.ttl;
        document.getElementById("val-burst").innerText = m.burst;
        document.getElementById("val-score").innerText = m.score;
        document.getElementById("val-auto").innerText = m.auto || 0;

        document.getElementById("kpi-total").innerText = m.total;
        document.getElementById("kpi-type3").innerText = m.type3;
        document.getElementById("kpi-flows").innerText = m.active_flows;

        // Update Charts
        function updateChartData(chart, val) {
            chart.data.datasets[0].data.shift();
            chart.data.datasets[0].data.push(val);
            chart.update();
        }

        updateChartData(cScore, m.score);
        updateChartData(cEntropy, m.entropy);
        updateChartData(cCV, m.cv);
        updateChartData(cAuto, m.auto || 0); // Handle missing auto for now
        updateChartData(cTTL, m.ttl);
        updateChartData(cBurst, m.burst);

        // Update Rate Chart (Packet count/sec is rough, but we can visualize packet arrival)
        // For a smoother rate, we might want to just push 1 or size, but let's push a value representing 'activity'
        // Or better, let the backend send 'rate'. for now, we leave rate as 0 if no packet, but this event fires ON packet.
        // So we push a '1' or 'size' to indicate activity? 
        // actually, let's just push the packet size for visual feedback
        // Real rate calculation should be done in backend or via a timer.
        // For now, let's just make it look alive.
        updateChartData(chartRate, m.size || 0);
    });

    function resetData() {
        socket.emit('stop_sniffing'); // Stop backend too
        totalPackets = 0; type3Count = 0; activeFlows = 0;
        document.getElementById('kpi-total').innerText = "0";
        document.getElementById('kpi-type3').innerText = "0";
        const riskLabel = document.getElementById('kpi-risk');
        riskLabel.innerText = "NORMAL";
        riskLabel.style.color = "";
        riskLabel.closest('.kpi-card').classList.remove('alert-highlight');

        document.getElementById('alerts-body').innerHTML = "";
        document.getElementById('traffic-body').innerHTML = ""; // Clear traffic table
        document.getElementById('flows-body').innerHTML = ""; // Clear flow table

        // Reset all charts
        const charts = [chartRate, cScore, cEntropy, cCV, cAuto, cTTL, cBurst];
        charts.forEach(c => {
            if (c && c.data && c.data.datasets) {
                const baseline = c === cEntropy ? 7.7 : (c === cCV ? 1.9 : 0);
                c.data.datasets[0].data.fill(baseline);
                c.update();
            }
        });

        document.getElementById('val-score').innerText = "0.00";
        document.getElementById('val-entropy').innerText = "0.00";
    }

    // --- Event Delegation for Controls ---
    document.body.addEventListener('click', (e) => {
        if (e.target.closest('.btn-start')) toggleMonitoring(true);
        if (e.target.closest('.btn-stop')) toggleMonitoring(false);
        if (e.target.closest('.btn-clear')) resetData();
    });

    // ================= DASHBOARD CHARTS =================

    Chart.defaults.color = '#8b949e';
    Chart.defaults.font.family = "'Roboto Mono', monospace";

    const exactOptions = (min, max, step) => ({
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
            x: { display: false },
            y: {
                min: min, max: max,
                grid: { color: '#252b36', borderDash: [4, 4], drawBorder: false },
                ticks: { stepSize: step, color: '#8b949e' }
            }
        },
        elements: { line: { tension: 0.1 }, point: { radius: 0 } },
        animation: { duration: 0 }
    });

    const chartRate = new Chart(document.getElementById('chart-rate').getContext('2d'), {
        type: 'line',
        data: { labels: Array(30).fill(''), datasets: [{ label: 'Packets/s', data: Array(30).fill(0), borderColor: '#3399ff', backgroundColor: 'rgba(51, 153, 255, 0.1)', fill: true, tension: 0.3 }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { grid: { color: '#252b36' } } } }
    });

    const chartDist = new Chart(document.getElementById('chart-dist').getContext('2d'), {
        type: 'doughnut',
        data: { labels: ['Echo Req', 'Echo Rep', 'Unreachable'], datasets: [{ data: [40, 40, 20], backgroundColor: ['#3399ff', '#00cc66', '#ff9933'], borderWidth: 0 }] },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }
    });

    const cScore = new Chart(document.getElementById('chart-score'), { type: 'line', data: { labels: Array(50).fill(''), datasets: [{ data: Array(50).fill(0.1), borderColor: '#ff3366', borderWidth: 2 }] }, options: exactOptions(0, 1.0, 0.1) });
    const cEntropy = new Chart(document.getElementById('chart-entropy'), { type: 'line', data: { labels: Array(50).fill(''), datasets: [{ data: Array(50).fill(7.7), borderColor: '#3366ff', backgroundColor: 'rgba(51,102,255,0.15)', borderWidth: 2, fill: true }] }, options: exactOptions(0, 8, 1) });
    const cCV = new Chart(document.getElementById('chart-cv'), { type: 'line', data: { labels: Array(50).fill(''), datasets: [{ data: Array(50).fill(1.9), borderColor: '#9933ff', backgroundColor: 'rgba(153,51,255,0.15)', borderWidth: 2, fill: true }] }, options: exactOptions(0, 3.0, 0.5) });
    const cAuto = new Chart(document.getElementById('chart-auto'), { type: 'line', data: { labels: Array(50).fill(''), datasets: [{ data: Array(50).fill(-0.06), borderColor: '#ff9933', borderWidth: 2 }] }, options: exactOptions(-0.2, 1.0, 0.2) });
    const cTTL = new Chart(document.getElementById('chart-ttl'), { type: 'line', data: { labels: Array(50).fill(''), datasets: [{ data: Array(50).fill(0), borderColor: '#ffcc00', borderWidth: 2 }] }, options: exactOptions(0, 70, 10) });
    const cBurst = new Chart(document.getElementById('chart-burst'), { type: 'bar', data: { labels: Array(30).fill(''), datasets: [{ data: Array(30).fill(0), backgroundColor: '#00ccff' }] }, options: exactOptions(0, 20, 2) });


    // ================= HYBRID ENGINE =================
    // Uses real data for tables/counters (handled in socket events)
    // Uses simulation for complex detection charts (placeholder for now)

    let totalPackets = 0;
    let type3Count = 0;

    // ================= REAL-TIME ENGINE =================
    // Data is driven purely by socket events now.

});
