import { updateRiskMeter, resetRiskMeter } from './modules/risk_meter.js';
import { initRadarChart, updateRadarChart, resetRadarChart } from './modules/radar_chart.js';
import { initTimelineChart, tickTimeline, registerPacketForTimeline, resetTimelineChart } from './modules/timeline_chart.js';
import { initHostGraph, addHostConnection, resetHostGraph } from './modules/host_graph.js';
import { initCausalityGraph, updateCausalityGraph, resetCausalityGraph } from './modules/causality_graph.js';
import { updateStabilityUI, resetStabilityUI } from './modules/stability_index.js';
import { updateIndicatorTable, resetIndicatorTable } from './modules/indicator_table.js';
import { initModalListeners, openForensicModal } from './modules/modal.js';
import { initResponseSimulation, resetResponseSimulation } from './modules/response_simulation.js';
import { initDetectionCharts, updateDetectionCharts } from './modules/detection_charts.js';
import { safeDivide, sanitizeValue } from './modules/utils.js';

document.addEventListener('DOMContentLoaded', () => {
    console.log("Charts initialized");
    try {
        // ================= GLOBAL STATE & INIT =================
        let isMonitoring = false;
        updateUIState(false);
        const socket = io();

        // Check if button exists
        const btnStartStop = document.getElementById('btnStartStop');
        if (btnStartStop) {
            btnStartStop.addEventListener('click', toggleSniffing);
        } else {
            console.error('btnStartStop button not found!');
        }

        // Status Synchronization on Connect
        socket.on("connect", () => {
            console.log("Connected to server, syncing sniffer status...");
            socket.emit("get_sniffer_status");
        });



        function updateButtonState(active) {
            const btn = document.getElementById("btnStartStop");
            if (!btn) return;

            if (active) {
                btn.innerHTML = '<i class="fa-solid fa-stop"></i> Stop Monitoring';
                btn.classList.add("stop");
                btn.classList.remove("btn-start");
                btn.style.background = "#ff3366"; // Visual emergency stop color
                btn.style.borderColor = "#ff3366";
                startRateTimer();
            } else {
                btn.innerHTML = '<i class="fa-solid fa-play"></i> Start Monitoring';
                btn.classList.remove("stop");
                btn.classList.add("btn-start");
                btn.style.background = ""; // Restore default
                btn.style.borderColor = "";
                stopRateTimer();
            }
        }

        function toggleSniffing() {

            const select =
                document.getElementById(
                    "interface-select"
                );

            if (!select) return;

            const iface =
                select.value;

            if (!isMonitoring) {

                socket.emit(
                    "start_sniffing",
                    {
                        interface: iface
                    }
                );

            } else {

                socket.emit(
                    "stop_sniffing"
                );

            }

        }

        // Check if view-live is active
        const viewLive = document.getElementById('view-live');
        if (!viewLive) {
            console.error('view-live section not found!');
        }

        // Global counters
        let totalPackets = 0;
        let type3Count = 0;
        let packetCounter = 0;
        let rateTimer = null;
        let rateHistory = [];

        let baselineData = {
            entropy: [],
            rate: [],
            capacity: []
        };
        const BASELINE_WINDOW = 20;

        let replayBuffer = [];
        const REPLAY_WINDOW = 60;

        let simulationInterval = null;
        let lastPacketTime = Date.now();

        let validationMetrics = {
            totalAlerts: 0,
            truePositives: 0,
            falsePositives: 0,
            riskSum: 0
        };

        // Chart instances for live dashboard
        let chartRate = null;
        let chartDist = null;
        let riskContributionChart = null;

        // Init GUI Components
        initRadarChart();
        initTimelineChart();
        initHostGraph();
        initCausalityGraph();
        initModalListeners();
        initLiveCharts();
        initDetectionCharts();
        initRiskContributionChart();
        initResponseSimulation(socket);

        setInterval(updateSystemHealth, 2000);

        const replayBtn = document.getElementById("btnReplay");
        if (replayBtn) {
            replayBtn.addEventListener("click", replayTimeline);
        }

        const clearBtn = document.querySelector(".btn-clear");
        if (clearBtn) {
            clearBtn.addEventListener("click", () => {
                const confirmed = confirm(
                    "This will reset all metrics and data. Are you sure?"
                );
                if (confirmed) resetData();
            });
        }

        const simStart = document.getElementById("btnSimStart");
        const simStop = document.getElementById("btnSimStop");

        if (simStart) simStart.addEventListener("click", startSimulation);
        if (simStop) simStop.addEventListener("click", stopSimulation);

        function startRateTimer() {
            if (rateTimer !== null) return;
            rateTimer = setInterval(() => {
                if (!chartRate) return;

                rateHistory.push(packetCounter);
                if (rateHistory.length > 5) rateHistory.shift();

                const smoothedRate = safeDivide(rateHistory.reduce((a, b) => a + b, 0), rateHistory.length);

                const now = new Date();
                const timeLabel = now.getHours().toString().padStart(2, '0') + ":" +
                    now.getMinutes().toString().padStart(2, '0') + ":" +
                    now.getSeconds().toString().padStart(2, '0');

                chartRate.data.labels.push(timeLabel);
                chartRate.data.datasets[0].data.push(sanitizeValue(smoothedRate));

                if (chartRate.data.labels.length > 30) {
                    chartRate.data.labels.shift();
                    chartRate.data.datasets[0].data.shift();
                }

                chartRate.update();

                // Update HUD Packets Per Sec
                if (packetCounter === 0) {
                    setText('kpi-pps', "Waiting for traffic...");
                } else {
                    setText('kpi-pps', packetCounter);
                }
                packetCounter = 0;
            }, 1000);
        }

        function stopRateTimer() {
            if (rateTimer !== null) {
                clearInterval(rateTimer);
                rateTimer = null;
            }
        }
        // Start timeline tick (every 1 sec)
        setInterval(tickTimeline, 1000);

        // --- Navigation Logic ---
        const navItems = document.querySelectorAll('.nav-item');
        const sections = document.querySelectorAll('.view-section');

        function switchView(viewId) {
            if (!viewId) return;
            localStorage.setItem('activeView', viewId);

            navItems.forEach(n => {
                if (n.getAttribute('data-view') === viewId) n.classList.add('active');
                else n.classList.remove('active');
            });

            sections.forEach(s => {
                if (s.id === viewId) s.classList.add('active');
                else s.classList.remove('active');
            });
        }

        navItems.forEach(item => {
            item.addEventListener('click', () => {
                switchView(item.getAttribute('data-view'));
            });
        });

        // Persistent View Loading
        const savedView = localStorage.getItem('activeView');
        if (savedView) {
            switchView(savedView);
        } else {
            switchView('view-live');
        }

        // Keyboard Shortcuts (Ctrl + 1-5)
        window.addEventListener('keydown', (e) => {
            if (e.ctrlKey && e.key >= '1' && e.key <= '5') {
                const views = ['view-live', 'view-multitech', 'view-traffic', 'view-alerts', 'view-health'];
                const targetView = views[parseInt(e.key) - 1];
                if (targetView) switchView(targetView);
            }
        });

        // --- Control Logic ---
        function setGraphPaused(paused) {
            const title = document.querySelector("#chart-rate-title");
            if (!title) return;
            title.style.opacity = paused ? 0.5 : 1;
        }

        function updateUIState(active) {
            setGraphPaused(!active);

            const btn = document.getElementById('btnStartStop');
            const interfaceSelect = document.getElementById('interface-select');

            if (btn) {
                btn.innerHTML = active ? '<i class="fa-solid fa-stop"></i> Stop Monitoring' : '<i class="fa-solid fa-play"></i> Start Monitoring';
                btn.className = active ? 'btn btn-stop' : 'btn btn-start';
            }

            if (interfaceSelect) {
                interfaceSelect.disabled = active;
            }

            // --- Status HUD Indicators ---
            setText('kpi-sniff-status', active ? "RUNNING" : "OFF");
            const sniffStat = document.getElementById('kpi-sniff-status');
            if (sniffStat) {
                sniffStat.className = active ? "value status-on" : "value status-off";
            }
            const systemDot = document.getElementById('systemDot');
            if (systemDot) {
                systemDot.style.background = active ? '#00cc66' : '#666';
            }

            // Sidebar Footer Metadata
            if (interfaceSelect) {
                setText('meta-interface', interfaceSelect.value || "N/A");
            }

            // Only update status elements if they exist (detection view)
            const pill = document.getElementById('statusPill');
            if (pill) {
                if (active) { pill.classList.add('running'); setText('statusText', "Monitoring"); }
                else { pill.classList.remove('running'); setText('statusText', "Stopped"); }
            }
        }

        // Operational Telemetry Tick (1s)
        setInterval(() => {
            if (isMonitoring) {
                const diff = Math.floor((Date.now() - lastPacketTime) / 1000);
                setText('meta-last-packet', diff + "s ago");
            }
        }, 1000);

        // Load interfaces
        fetch('/interfaces').then(res => res.json()).then(data => {
            const select = document.getElementById('interface-select');
            if (select) {
                select.innerHTML = '';
                (data.interfaces || []).forEach(iface => {
                    const opt = document.createElement('option');
                    opt.value = iface;
                    opt.textContent = iface;
                    select.appendChild(opt);
                });
                // Ensure the first interface is selected by default
                if (select.options.length > 0) {
                    select.selectedIndex = 0;
                }
                if (!data.interfaces || data.interfaces.length === 0) {
                    select.innerHTML = '<option value="">Default</option>';
                }
            }
        }).catch(err => console.error("Could not load interfaces", err));

        // Removed toggleMonitoring as per user request


        function resetData() {
            socket.emit("reset_baseline");
            socket.emit("stop_sniffing");
            packetCounter = 0;
            rateHistory = [];
            totalPackets = 0; type3Count = 0;

            setText('kpi-total', "0");
            setText('kpi-alerts-count', "0");
            setText('kpi-risk', "NORMAL");
            const kpiRisk = document.getElementById('kpi-risk');
            if (kpiRisk) {
                kpiRisk.style.color = "";
            }

            const alertsBody = document.getElementById('alerts-table-body');
            if (alertsBody) alertsBody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: #555; padding: 20px;">Watching for threat indicators...</td></tr>';

            const trafficBody = document.getElementById('traffic-body');
            if (trafficBody) trafficBody.innerHTML = ""; // Clear traffic table
            packetBuffer.length = 0; // Clear buffer

            resetRiskMeter();
            resetRadarChart();
            resetTimelineChart();
            resetHostGraph();
            resetIndicatorTable();
            resetLiveCharts();
            resetResponseSimulation();
            resetStabilityUI();
            resetCausalityGraph();
        }

        // --- Actions ---
        document.body.addEventListener('click', (e) => {
            if (e.target.closest('.btn-clear')) {
                resetData();
            }
        });

        // ================= PACKET BUFFER & TRAFFIC TABLE =================
        const packetBuffer = [];
        const MAX_BUFFER = 500; // Performance limit for forensic trace

        function createPacketRow(packet) {
            const row = document.createElement("tr");

            let statusColor = "#ccc";
            if (packet.status === "Matched") statusColor = "#00cc66";
            else if (packet.status === "Pending") statusColor = "#ffcc00";
            else if (packet.status === "Unmatched") statusColor = "#ff3366";

            row.innerHTML = `
                <td>${packet.frame}</td>
                <td>${packet.time}</td>
                <td>${packet.src}</td>
                <td>${packet.dst}</td>
                <td>${packet.protocol}</td>
                <td>${packet.length}</td>
                <td>${packet.info}</td>
                <td style="color:${statusColor}; font-weight:bold;">${packet.status}</td>
                <td>${packet.rtt || "-"}</td>
            `;

            row.style.cursor = "pointer";
            row.addEventListener("click", () => showPacketDetails(packet));

            return row;
        }

        function showPacketDetails(packet) {
            const modal = document.getElementById("flow-modal");
            const details = document.getElementById("modal-flow-details");

            if (!modal || !details) return;

            details.innerHTML = `
<pre style="font-family: inherit; margin: 0; white-space: pre-wrap;">
==============================
IP HEADER
==============================

Source:
${packet.src}

Destination:
${packet.dst}

TTL:
${packet.ttl}

==============================
ICMP HEADER
==============================

Type/Info:
${packet.info}

Code:
${packet.icmp_code}

Identifier:
${packet.id}

Sequence:
${packet.sequence}

Checksum:
${packet.checksum}

==============================
PAYLOAD
==============================

${packet.payload}

==============================
Packet No: ${packet.frame}
Packet Size: ${packet.length} bytes
Timestamp: ${packet.time}
Semantic Status: ${packet.semantic_status}
Violations: ${packet.violations || 'None'}
</pre>
`;

            modal.style.display = "block";
        }

        function renderTable() {
            const tbody = document.getElementById('traffic-body');
            const scrollContainer = document.querySelector('.traffic-scroll');
            if (!tbody || !scrollContainer) return;

            const fragment = document.createDocumentFragment();
            packetBuffer.forEach(packet => {
                fragment.appendChild(createPacketRow(packet));
            });

            tbody.innerHTML = "";
            tbody.appendChild(fragment);

            // Auto-scroll to bottom to follow newest forensic data
            scrollContainer.scrollTop = scrollContainer.scrollHeight;
        }

        // ================= SOCKET.IO EVENTS =================



        socket.on('connect', () => {
            console.debug('Connected to backend');
        });
        socket.on('disconnect', () => console.debug('Disconnected from backend'));
        socket.on('sniffer_status', (data) => {
            isMonitoring = data.active;
            updateUIState(data.active);

            if (data.active) {
                startRateTimer();
            } else {
                stopRateTimer();
            }
        });

        // --- Protocol Analyzer Handlers ---
        socket.on("request_event", (data) => {
            addAnalyzerRow({
                seq: data.seq,
                id: data.identifier,
                src: data.src,
                dst: data.dst,
                status: "Request",
                rtt: "-"
            });
        });

        socket.on("rtt_update", (data) => {
            addAnalyzerRow({
                seq: data.seq,
                id: data.identifier,
                src: data.src,
                dst: data.dst,
                status: "Reply",
                rtt: data.rtt
            });
        });

        socket.on("packet_loss", (data) => {
            addAnalyzerRow({
                seq: data.seq,
                id: data.identifier,
                src: data.src,
                dst: data.dst,
                status: "Lost",
                rtt: "-"
            });
        });

        socket.on("stats_update", (data) => {
            // Update in Traffic view if elements exist
            setText('stat-sent', data.sent);

            // Reusable update for health view
            setText('stat-lost-health', data.lost);
            setText('stat-rtt-health', data.avg_rtt + " ms");
        });

        function addAnalyzerRow(entry) {
            const table = document.getElementById("analyzer-body");
            if (!table) return;

            const row = document.createElement("tr");
            let color = "#c9d1d9";
            if (entry.status === "Reply") color = "#00cc66";
            else if (entry.status === "Lost") color = "#ff3366";
            else if (entry.status === "Request") color = "#3399ff";

            row.innerHTML = `
            <td>${entry.seq}</td>
            <td>${entry.id}</td>
            <td>${entry.src}</td>
            <td>${entry.dst}</td>
            <td style="color:${color}; font-weight:bold;">${entry.status}</td>
            <td>${entry.rtt}</td>
        `;

            table.prepend(row);
            if (table.rows.length > 100) table.deleteRow(-1);
        }

        // Handle Alerts
        socket.on("alert_event", (alert) => {
            console.log("ALERT RECEIVED:", alert);
            
            setText('kpi-risk', "ANOMALOUS");
            const riskLabel = document.getElementById('kpi-risk');
            if (riskLabel) {
                riskLabel.style.color = "#ff3366";
                if (alert.risk_score > 0.8) riskLabel.closest('.kpi-card').classList.add('alert-highlight');
            }

            const alertedCount = document.getElementById("kpi-alerts-count");
            if (alertedCount) {
                let current = parseInt(alertedCount.innerText) || 0;
                alertedCount.innerText = current + 1;
                alertedCount.closest('.kpi-card').classList.add('alert-highlight');
            }

            // --- Alerts & Decisions Table ---
            addAlertRow(alert);

            updateDecisionTrace(alert);
            updateThreatClassification(alert);
            updateValidationMetrics(alert);
            if (alert.confidence) updateConfidenceUI(alert.confidence, alert.confidence_factors);
        });

        function addAlertRow(alert) {
            const table = document.getElementById("alerts-table-body");
            if (!table) return;
            
            if (table.innerHTML.includes("Watching for threat")) table.innerHTML = "";

            const row = document.createElement("tr");
            row.className = "alert-row";
            
            // Handle different data formats (unmatched vs behavioral)
            const timestamp = alert.timestamp.split(' ')[1] || alert.timestamp;
            const src = alert.source_ip || (alert.flow ? alert.flow.split(' -> ')[0] : "N/A");
            const dst = alert.destination_ip || (alert.flow ? alert.flow.split(' -> ')[1] : "N/A");
            const severity = alert.severity || "HIGH";
            const anomalies = alert.anomalies ? alert.anomalies.join(", ") : (alert.reasons ? alert.reasons.join(", ") : "Anomaly Detected");

            row.innerHTML = `
                <td>${timestamp}</td>
                <td>${src}</td>
                <td>${dst}</td>
                <td style="color:${severity === 'CRITICAL' ? '#ff3366' : '#ff9933'}; font-weight:bold;">${severity}</td>
                <td>${anomalies}</td>
            `;
            
            table.prepend(row);
            if (table.rows.length > 50) table.deleteRow(-1);
        }

        // Handle Active Flows Table
        socket.on('flow_update', (active_flows) => {
            const tbodyInspector = document.getElementById('flows-body');
            const tbodyLive = document.getElementById('live-flows-body');

            if (tbodyInspector) tbodyInspector.innerHTML = "";
            if (tbodyLive) tbodyLive.innerHTML = "";

            Object.values(active_flows).sort((a, b) => b.risk - a.risk).forEach(flow => {
                let statusColor = flow.risk >= 0.6 ? "#ff3366" : (flow.risk >= 0.4 ? "#ff9933" : "#00cc66");
                const statusText = flow.risk >= 0.6 ? "High Risk" : (flow.risk >= 0.4 ? "Medium Risk" : "Normal");

                // Populate Main Inspector
                if (tbodyInspector) {
                    const row = document.createElement('tr');
                    row.innerHTML = `
                    <td>${flow.flow}</td>
                    <td>${flow.risk.toFixed(2)}</td>
                    <td>${flow.duration.toFixed(2)}s</td>
                    <td>${flow.packets}</td>
                    <td style="color:${statusColor}; font-weight:bold;">${statusText}</td>
                `;
                    row.style.cursor = "pointer";
                    row.addEventListener('click', () => openForensicModal(flow));
                    tbodyInspector.appendChild(row);
                }

                // Populate Live Overview Table
                if (tbodyLive) {
                    const row = document.createElement('tr');
                    row.innerHTML = `
                    <td>${flow.flow.split(' ')[0]}...</td>
                    <td style="color:${statusColor}; font-weight:bold;">${(flow.risk * 100).toFixed(0)}%</td>
                    <td>${flow.packets}</td>
                    <td>${flow.duration.toFixed(0)}s</td>
                    <td style="font-size:0.75rem;">${statusText}</td>
                `;
                    tbodyLive.appendChild(row);
                }
            });
        });

        // Handle New Packet (Traffic Table & KPIs)
        socket.on('new_packet', (data) => {
            const packet = data.packet;
            console.log("Packet received:", packet);
            lastPacketTime = Date.now();
            packetCounter++;
            totalPackets++;

            packetBuffer.push(packet);
            if (packetBuffer.length > MAX_BUFFER) {
                packetBuffer.shift(); // Remove oldest
            }

            renderTable();

            setText('kpi-total', totalPackets.toLocaleString());
            // Update Operational Telemetry
            // Simulated processing latency (1-2ms jitter for UI responsiveness)
            const latency = Math.floor(Math.random() * 2) + 1;
            setText('meta-latency', latency + "ms");

            // Sync with Global Timeline
            registerPacketForTimeline();

            // Add communication link to Host Graph
            if (packet.src && packet.dst) {
                // we only map ICMP packets per the view's goal
                if (packet.info.includes("Type") || packet.info.includes("Echo") || packet.info.includes("Dest Unreachable")) {
                    addHostConnection(packet.src, packet.dst);
                }
            }

            // Update live dashboard charts (throttled)
            if (Date.now() - lastChartUpdate > 1000) {
                if (typeof updateLiveCharts === "function") updateLiveCharts(packet);
                lastChartUpdate = Date.now();
            }
        });

        // --- Throttled Metrics Update (Core Radar & Stats Sync) ---
        let lastUpdate = Date.now();
        let lastChartUpdate = Date.now();
        socket.on("metrics_update", (m) => {
            const now = Date.now();
            if (now - lastUpdate < 200) return; // 200ms throttle
            lastUpdate = now;

            updateDetectionCharts(m);

            // Update Composite Risk UI
            const riskBar = document.getElementById("risk-bar");
            const riskPercentText = document.getElementById("risk-percent-text");

            if (m.composite_risk !== undefined && riskBar && riskPercentText) {
                const riskPercent = Math.round(m.composite_risk * 100);
                riskBar.style.width = riskPercent + "%";
                riskPercentText.innerText = riskPercent + "%";

                if (m.composite_risk > 0.8) riskBar.style.background = "#ff3366";
                else if (m.composite_risk > 0.5) riskBar.style.background = "#ffcc00";
                else riskBar.style.background = "#00cc66";
            }

            // Risk Metadata Update
            if (m.score !== undefined) {
                setText('risk-curr-text', m.score.toFixed(2));

                if (m.previous_risk !== undefined) {
                    setText('risk-prev-text', m.previous_risk.toFixed(2));
                }

                if (m.risk_trend !== undefined) {
                    const el = document.getElementById('risk-trend-text');
                    if (el) {
                        el.innerHTML = `${m.risk_trend} <i class="fa-solid fa-${m.risk_trend === 'Increasing' ? 'arrow-up' : m.risk_trend === 'Decreasing' ? 'arrow-down' : 'minus'}"></i>`;
                    }
                }

                if (m.triggered_signals_count !== undefined) {
                    setText('risk-signals-text', m.triggered_signals_count.toString());
                }

                const decEl = document.getElementById('risk-decision-text');
                if (decEl) {
                    if (m.score >= 0.8) {
                        decEl.className = "status-indicator alert";
                        decEl.innerText = "CRITICAL";
                    } else if (m.score >= 0.6) {
                        decEl.className = "status-indicator alert";
                        decEl.innerText = "HIGH RISK";
                    } else if (m.score >= 0.3) {
                        decEl.className = "status-indicator warning";
                        decEl.innerText = "SUSPICIOUS";
                    } else {
                        decEl.className = "status-indicator normal";
                        decEl.innerText = "NORMAL";
                    }
                }
            }

            // KPI Update
            setText('kpi-flows', m.active_flows);
            // Modular Widget Updates
            updateRiskMeter(m.score);
            updateRadarChart(m);
            updateIndicatorTable(m);
            updateRiskContribution(m);
            updateConfidenceUI(m.confidence, m.confidence_factors);
            if (m.lifecycle_stage) updateLifecycleHUD(m.lifecycle_stage);
            if (m.pattern) updatePatternFingerprint(m);
            if (m.stability) updateStabilityUI(m.stability, m.stability_factors);
        });

        // Handle Lifecycle Updates
        socket.on("lifecycle_update", (data) => {
            updateLifecycleHUD(data.stage);
            if (data.pattern) {
                updatePatternFingerprint(data);
            }
        });

        function updateLifecycleHUD(stage) {
            if (!stage) return;

            const progress = document.getElementById("lifecycle-progress");
            if (progress) {
                // Convert stage 1-6 to percentage 0-100% (Stage 1 = 0%, Stage 6 = 100%)
                const percent = safeDivide(stage - 1, 5) * 100;
                progress.style.width = percent + "%";
            }

            for (let i = 1; i <= 6; i++) {
                const step = document.getElementById(`step-${i}`);
                if (!step) continue;

                if (i < stage) {
                    step.classList.add("completed");
                    step.classList.remove("active");
                } else if (i === stage) {
                    step.classList.add("active");
                    step.classList.remove("completed");
                } else {
                    step.classList.remove("active", "completed");
                }
            }
        }

        // Handle Causality Updates
        socket.on("causality_update", (data) => {
            updateCausalityGraph(data.nodes, data.edges);
        });

        function updatePatternFingerprint(data) {
            const typeEl = document.getElementById("pattern-type");
            const confEl = document.getElementById("pattern-confidence");
            const trackEl = document.getElementById("signature-track");
            const panelEl = document.querySelector(".pattern-fingerprint-panel");

            if (typeEl) typeEl.innerText = data.pattern;
            if (confEl && data.confidence !== undefined) {
                confEl.innerText = `CONF: ${Math.round(data.confidence * 100)}%`;
            }

            // Update panel class for color coding
            if (panelEl) {
                panelEl.className = "pattern-fingerprint-panel pattern-" + data.pattern;
            }

            if (trackEl && data.timestamps && data.timestamps.length > 0) {
                // Clear existing ticks except centerline
                const ticks = trackEl.querySelectorAll(".packet-tick");
                ticks.forEach(t => t.remove());

                const now = data.timestamp || (Date.now() / 1000);
                const windowSize = 30; // 30 second window for the visualization
                const startTime = now - windowSize;

                data.timestamps.forEach(ts => {
                    if (ts < startTime) return;

                    const relativePos = (ts - startTime) / windowSize;
                    if (relativePos < 0 || relativePos > 1) return;

                    const tick = document.createElement("div");
                    tick.className = "packet-tick";
                    tick.style.left = (relativePos * 100) + "%";
                    trackEl.appendChild(tick);
                });
            }
        }

        function updateConfidenceUI(score, factors) {
            if (score === undefined) return;

            const bar = document.getElementById("confidence-bar-fill");
            const scoreEl = document.getElementById("conf-score");
            const levelEl = document.getElementById("conf-level");

            if (bar) bar.style.width = (score * 100) + "%";
            if (scoreEl) scoreEl.innerText = score.toFixed(2);

            if (levelEl) {
                let level = "LOW";
                let colorClass = "conf-level-low";

                if (score >= 0.8) {
                    level = "VERY HIGH";
                    colorClass = "conf-level-very-high";
                } else if (score >= 0.6) {
                    level = "HIGH";
                    colorClass = "conf-level-high";
                } else if (score >= 0.3) {
                    level = "MODERATE";
                    colorClass = "conf-level-medium";
                }

                levelEl.innerText = level;
                levelEl.className = "value " + colorClass;
            }

            if (factors) {
                updateFactor("baseline", factors.baseline_readiness);
                updateFactor("consistency", factors.consistency);
                updateFactor("agreement", factors.agreement);
                updateFactor("volume", factors.data_volume);
                updateFactor("accuracy", factors.accuracy);
            }
        }

        function updateFactor(name, value) {

            const bar = document.getElementById(`factor-${name}`)
            const val = document.getElementById(`factor-${name}-val`)

            if (bar)
                bar.style.width = (value * 100) + "%"

            if (val)
                val.innerText = value.toFixed(2)

        }

        // ================= PIPELINE VIEW =================
        function activateStage(stage, state, reset = false) {
            if (reset) {
                document.querySelectorAll(".stage").forEach(s => {
                    s.classList.remove("active", "alert", "green", "red");
                });
                // Clear error panel on new packet capture
                showError("No active issues detected in processing pipeline.", "ok");
            }

            const stageEl = document.getElementById(stage);
            if (stageEl) {
                stageEl.classList.remove("active", "alert", "green", "red");
                if (state === "ok") {
                    stageEl.classList.add("green");
                } else {
                    stageEl.classList.add("red");
                }
            }
        }

        function showError(reason, state) {

            const panel =
                document.getElementById(
                    "pipeline-error-panel"
                );

            if (!panel) return;

            setText(
                "pipeline-error-panel",
                (state === "error"
                    ? "⚠ Issue Detected: "
                    : "") + reason
            );

            if (state === "error") {

                panel.classList.add(
                    "has-error"
                );

            } else {

                panel.classList.remove(
                    "has-error"
                );

            }

        }



        function updateCurrentPacket(packet) {
            const infoEl = document.getElementById('current-packet-info');
            if (infoEl && packet) {
                infoEl.innerText = `Source: ${packet.src || '-'}   Destination: ${packet.dst || '-'}   Type: ${packet.type || '-'}`;
            }
        }

        function updatePipelineMetrics(metrics) {
            const metricsEl = document.getElementById('pipeline-metrics');
            if (metricsEl && metrics) {
                metricsEl.innerHTML = `
                Entropy: ${metrics.entropy || '-'}<br>
                ASCII Ratio: ${metrics.ascii_ratio || '-'}<br>
                CV: ${metrics.cv || '-'}<br>
                Capacity: ${metrics.capacity || '-'} bps<br>
                Risk Score: ${metrics.score || '-'}
            `;
            }
        }

        // Socket listeners for pipeline status (HARDENED)
        socket.on("pipeline_status", (data) => {
            if (data.stage) {
                const shouldReset = (data.stage === "capture");
                activateStage(data.stage, data.state, shouldReset);

                if (data.state === "error") {
                    showError(`Stage [${data.stage.toUpperCase()}]: ${data.reason}`, "error");
                }

                recordReplayEvent(
                    data.stage,
                    data.reason || "Completed"
                );
            }
        });

        socket.on("top_talker_update", (data) => {
            setText('kpi-top-attacker', `${data.ip} (${data.packets})`);
        });

        // Optional: Stage Progress Animation
        const stages = ["capture", "features", "analysis", "risk", "decision", "dashboard"];

        async function runPipeline() {
            for (let stage of stages) {
                activateStage(stage);
                await new Promise(r => setTimeout(r, 300));
            }
        }

        // Expose to global for testing
        window.runPipeline = runPipeline;

        // ================= LIVE DASHBOARD CHARTS =================
        function initLiveCharts() {
            // Packet Rate Chart
            const rateCanvas = document.getElementById('chart-rate');
            if (rateCanvas) {
                const ctx = rateCanvas.getContext('2d');
                const gradient = ctx.createLinearGradient(0, 0, 0, 300);
                gradient.addColorStop(0, 'rgba(77,163,255,0.4)');
                gradient.addColorStop(1, 'rgba(77,163,255,0.02)');

                chartRate = new Chart(ctx, {
                    type: 'line',
                    data: {
                        labels: [],
                        datasets: [{
                            label: 'Packets/sec',
                            data: [],
                            borderColor: '#4da3ff',
                            backgroundColor: gradient,
                            fill: true,
                            tension: 0.4,
                            pointRadius: 0,
                            borderWidth: 2,
                            cubicInterpolationMode: 'monotone'
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        animation: {
                            duration: 400,
                            easing: 'easeOutQuart'
                        },
                        plugins: { legend: { display: false } },
                        scales: {
                            x: {
                                display: true,
                                grid: { color: '#252b36' },
                                ticks: { color: '#8b949e' }
                            },
                            y: {
                                beginAtZero: true,
                                suggestedMax: 10,
                                ticks: {
                                    stepSize: 1,
                                    color: '#8b949e'
                                },
                                grid: { color: '#252b36' }
                            }
                        }
                    }
                });
            }

            // ICMP Type Distribution Chart
            const distCanvas = document.getElementById('chart-dist');
            if (distCanvas) {
                chartDist = new Chart(distCanvas.getContext('2d'), {
                    type: 'doughnut',
                    data: {
                        labels: ['Echo Request', 'Echo Reply', 'Type 3'],
                        datasets: [{
                            data: [0, 0, 0],
                            backgroundColor: ['#3399ff', '#00cc66', '#ff9933'],
                            borderWidth: 0
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { position: 'right' }
                        }
                    }
                });
            }
        }

        function updateDistributionChart(packet) {
            if (!chartDist || !packet) return;

            const data = chartDist.data.datasets[0].data;

            if (packet.protocol !== "ICMP") return;

            switch (Number(packet.icmp_type)) {
                case 8:
                    data[0]++;
                    break;
                case 0:
                    data[1]++;
                    break;
                case 3:
                    data[2]++;
                    break;
            }

            chartDist.update();
        }

        function updateLiveCharts(packet) {
            updateDistributionChart(packet);
        }

        function resetDistributionChart() {
            if (!chartDist) return;
            chartDist.data.datasets[0].data = [0, 0, 0];
            chartDist.update();
        }

        function resetUIMetrics() {
            // Clear charts and text
            resetPipeline();
            resetCausalityGraph();
            resetStabilityUI();
            updateLifecycleHUD(1);
            if (chartRate) {
                chartRate.data.labels = [];
                chartRate.data.datasets[0].data = [];
                chartRate.update();
            }

            resetDistributionChart();
        }

        function resetPipeline() {

            document
                .querySelectorAll(".stage")
                .forEach(stage => {

                    stage.classList.remove(
                        "active",
                        "alert",
                        "green",
                        "red"
                    );

                });

        }

        function resetLiveCharts() {
            // Reset packet rate chart
            if (chartRate) {
                chartRate.data.labels = [];
                chartRate.data.datasets[0].data = [];
                chartRate.update();
            }

            resetDistributionChart();
        }

        function updateDecisionTrace(alert) {

            const verdict = alert.risk >= 0.6 ? "ALERT" : "NORMAL";

            const verdictEl = document.getElementById("trace-verdict");
            const riskEl = document.getElementById("trace-risk");
            const confidenceEl = document.getElementById("trace-confidence");
            const semanticEl = document.getElementById("trace-semantic");
            const reasonsEl = document.getElementById("trace-reasons");

            if (!verdictEl) return;

            verdictEl.innerText = verdict;
            verdictEl.className =
                verdict === "ALERT"
                    ? "alert"
                    : "normal";

            riskEl.innerText =
                alert.risk.toFixed(2);

            confidenceEl.innerText =
                (alert.confidence || 0.0).toFixed(2);

            let confLevel = "LOW";
            if (alert.confidence >= 0.7) confLevel = "HIGH";
            else if (alert.confidence >= 0.4) confLevel = "MEDIUM";
            confidenceEl.className = "conf-level-" + confLevel.toLowerCase();

            semanticEl.innerText =
                alert.semantic_status || "N/A";

            reasonsEl.innerHTML = "";

            if (alert.reasons.length === 0) {

                const li = document.createElement("li");
                li.innerText = "No indicators triggered";
                reasonsEl.appendChild(li);

                return;
            }

            alert.reasons.forEach(reason => {

                const li = document.createElement("li");

                li.innerText = reason;

                reasonsEl.appendChild(li);

            });

        }

        function initRiskContributionChart() {

            const canvas =
                document.getElementById("chart-risk-contribution");

            if (!canvas) return;

            riskContributionChart =
                new Chart(canvas.getContext("2d"), {

                    type: "bar",

                    data: {

                        labels: [
                            "Entropy",
                            "ASCII Ratio",
                            "Periodicity",
                            "Capacity",
                            "TTL Variation"
                        ],

                        datasets: [{

                            label: "Contribution (%)",

                            data: [0, 0, 0, 0, 0],

                            backgroundColor: [
                                "#ff3366",
                                "#3366ff",
                                "#9933ff",
                                "#ff9933",
                                "#00ccff"
                            ]

                        }]

                    },

                    options: {

                        responsive: true,

                        maintainAspectRatio: false,

                        scales: {

                            y: {
                                beginAtZero: true,
                                max: 100
                            }

                        }

                    }

                });

        }

        function updateRiskContribution(m) {

            if (!riskContributionChart) return;

            const contributions = [

                Math.min(m.entropy * 10, 100),

                Math.min((1 - m.ascii_ratio) * 100, 100),

                Math.min(m.periodicity * 100, 100),

                Math.min(m.capacity / 5, 100),

                Math.min(m.ttl * 10, 100)

            ];

            riskContributionChart
                .data
                .datasets[0]
                .data = contributions;

            riskContributionChart.update();

        }

        function updateBaseline(m) {
            pushBaseline("entropy", m.entropy);
            pushBaseline("rate", m.burst || 0);
            pushBaseline("capacity", m.capacity);

            renderBaselineRow("entropy", m.entropy, 7.5);
            renderBaselineRow("rate", m.burst || 0, 10);
            renderBaselineRow("capacity", m.capacity, 300);
        }

        function pushBaseline(key, value) {
            if (value === undefined) value = 0;
            const arr = baselineData[key];
            arr.push(value);
            if (arr.length > BASELINE_WINDOW) arr.shift();
        }

        function getAverage(arr) {
            if (arr.length === 0) return 0;
            return arr.reduce((a, b) => a + b, 0) / arr.length;
        }

        function renderBaselineRow(name, current, threshold) {
            if (current === undefined) current = 0;
            const base = getAverage(baselineData[name]);

            const deviation =
                base === 0
                    ? 0
                    : ((current - base) / base) * 100;

            const status =
                current > threshold
                    ? "ANOMALOUS"
                    : "NORMAL";

            setCell(`base-${name}`, base.toFixed(2));
            setCell(`curr-${name}`, current.toFixed(2));
            setCell(`dev-${name}`, deviation > 0 ? "+" + deviation.toFixed(1) + "%" : deviation.toFixed(1) + "%");

            const statusEl = document.getElementById(`status-${name}`);
            if (!statusEl) return;

            statusEl.innerText = status;
            statusEl.className =
                status === "ANOMALOUS"
                    ? "status-anomalous"
                    : "status-normal";
        }

        function setCell(id, value) {
            const el = document.getElementById(id);
            if (el) el.innerText = value;
        }

        function setText(id, value) {
            const el = document.getElementById(id);
            if (el) el.innerText = value;
        }

        function updateThreatClassification(alert) {

            if (!alert) return;

            setText("class-confidence",
                (alert.confidence || 0.0).toFixed(2));

            setText("class-status",
                "Active");

            setText("class-mitre",
                alert.attack_mapping || "Unknown");

            const severity =
                getSeverity(alert.risk);

            setText("class-severity",
                severity);

            const type =
                classifyThreatType(alert);

            setText("class-type",
                type);

            setText("class-technique",
                "ICMP Covert Channel");

        }

        function getSeverity(risk) {

            if (risk >= 0.8)
                return "High";

            if (risk >= 0.5)
                return "Medium";

            return "Low";

        }

        function classifyThreatType(alert) {

            if (!alert.reasons)
                return "Unknown";

            if (alert.reasons.includes(
                "High Covert Capacity"))
                return "Data Exfiltration";

            if (alert.reasons.includes(
                "Periodic Timing"))
                return "Beaconing";

            if (alert.reasons.includes(
                "TTL Type Variation"))
                return "Spoofing";

            return "Suspicious Activity";

        }

        function recordReplayEvent(stage, reason) {

            const time =
                new Date().toLocaleTimeString();

            replayBuffer.push({
                time,
                stage,
                reason
            });

            if (replayBuffer.length > REPLAY_WINDOW)
                replayBuffer.shift();

        }

        function replayTimeline() {

            const log =
                document.getElementById("replay-log");

            if (!log) return;

            log.innerHTML = "";

            if (replayBuffer.length === 0) {

                log.innerText =
                    "No events recorded.";

                return;

            }

            replayBuffer.forEach(event => {

                const div =
                    document.createElement("div");

                div.className =
                    "replay-event";

                div.innerHTML =
                    `<span class="replay-time">
                    ${event.time}
                 </span>
                 — ${event.stage.toUpperCase()}
                 : ${event.reason}`;

                log.appendChild(div);

            });

        }

        function generateSimulationMetrics(type) {

            switch (type) {

                case "normal":

                    return {
                        entropy: 3,
                        ascii_ratio: 0.9,
                        periodicity: 0.1,
                        capacity: 50,
                        burst: 2,
                        ttl: 1,
                        score: 0.2,
                        active_flows: 1
                    };

                case "beacon":

                    return {
                        entropy: 6,
                        ascii_ratio: 0.5,
                        periodicity: 0.8,
                        capacity: 120,
                        burst: 5,
                        ttl: 2,
                        score: 0.6,
                        active_flows: 2
                    };

                case "exfiltration":

                    return {
                        entropy: 8,
                        ascii_ratio: 0.2,
                        periodicity: 0.7,
                        capacity: 400,
                        burst: 12,
                        ttl: 3,
                        score: 0.9,
                        active_flows: 3
                    };

                case "burst":

                    return {
                        entropy: 5,
                        ascii_ratio: 0.6,
                        periodicity: 0.3,
                        capacity: 250,
                        burst: 15,
                        ttl: 2,
                        score: 0.7,
                        active_flows: 2
                    };

            }

        }

        function logAttackConsole(message) {
            const consoleBox = document.getElementById("attack-console");
            if (!consoleBox) return;

            const line = document.createElement("div");
            line.textContent = "> " + message;
            consoleBox.appendChild(line);

            consoleBox.scrollTop = consoleBox.scrollHeight;
        }

        socket.on("attack_log", (msg) => {
            logAttackConsole(msg);
        });

        function startSimulation() {
            logAttackConsole("Starting attack generation...");
            socket.emit("start_attack");
        }

        function stopSimulation() {
            logAttackConsole("Stopping attack...");
            socket.emit("stop_attack");
        }

        function updateSystemHealth() {

            updateCPU();

            updateMemory();

            updateQueueStatus();

            updateEngineStatus();

            updateLatency();

        }

        function updateCPU() {

            const cpu =
                Math.floor(
                    Math.random() * 40 + 10
                );

            setHealth(
                "health-cpu",
                cpu + "%"
            );

        }

        function updateMemory() {

            if (performance.memory) {

                const used =
                    Math.round(
                        performance.memory.usedJSHeapSize
                        / 1024 / 1024
                    );

                setHealth(
                    "health-memory",
                    used + " MB"
                );

            }

        }

        function updateQueueStatus() {

            const diff =
                Date.now()
                - lastPacketTime;

            let status =
                "Normal";

            if (diff > 3000)
                status = "Delayed";

            if (diff > 6000)
                status = "Stalled";

            setHealth(
                "health-queue",
                status
            );

        }

        function updateEngineStatus() {

            const running =
                document
                    .getElementById("systemDot")
                    .style.background
                === "rgb(0, 204, 102)";

            setHealth(
                "health-engine",
                running
                    ? "Running"
                    : "Stopped"
            );

        }

        function updateLatency() {

            const latency =
                Math.floor(
                    Math.random() * 50 + 10
                );

            setHealth(
                "health-latency",
                latency + " ms"
            );

        }

        function setHealth(id, value) {

            const el =
                document.getElementById(id);

            if (!el)
                return;

            el.innerText = value;

        }

        function updateValidationMetrics(alert) {

            validationMetrics.totalAlerts++;

            validationMetrics.riskSum += alert.risk;

            if (alert.risk >= 0.6)
                validationMetrics.truePositives++;
            else
                validationMetrics.falsePositives++;

            renderValidationMetrics();

        }

        function renderValidationMetrics() {

            const total =
                validationMetrics.totalAlerts;

            const truePos =
                validationMetrics.truePositives;

            const falsePos =
                validationMetrics.falsePositives;

            const accuracy =
                total === 0
                    ? 0
                    : (truePos / total) * 100;

            const avgRisk =
                total === 0
                    ? 0
                    : validationMetrics.riskSum / total;

            setMetric(
                "metric-total-alerts",
                total
            );

            setMetric(
                "metric-true",
                truePos
            );

            setMetric(
                "metric-false",
                falsePos
            );

            setMetric(
                "metric-accuracy",
                accuracy.toFixed(1) + "%"
            );

            setMetric(
                "metric-risk",
                avgRisk.toFixed(2)
            );

            setConfidenceLevel(
                accuracy
            );

        }

        function setConfidenceLevel(accuracy) {

            let level = "Low";

            if (accuracy >= 90)
                level = "High";
            else if (accuracy >= 70)
                level = "Medium";

            const el =
                document.getElementById(
                    "metric-confidence"
                );

            if (!el) return;

            el.innerText = level;

            el.className =
                level === "High"
                    ? "confidence-high"
                    : level === "Medium"
                        ? "confidence-medium"
                        : "confidence-low";

        }

        function setMetric(id, value) {

            const el =
                document.getElementById(id);

            if (el)
                el.innerText = value;

        }

    } catch (error) {
        console.error('Error during initialization:', error);
    }
});
