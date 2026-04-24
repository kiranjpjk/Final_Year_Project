Dashboard_new/
├── app.py                      # Another backend entry point or legacy server wrapper
├── implementation_plan.md      # Detailed plan tracking project implementation goals and steps
├── list_remaining.py           # Utility scripts potentially for checking task completion
├── replace_script.py           # Assorted utility/maintenance scripts 
├── replace_script_2.py
│
├── backend/                    # The Python backend engine driving the application
│   ├── server.py               # Main FastAPI (or equivalent) web server & WebSocket handler
│   ├── risk_engine.py          # Calculates the threat risk score of captured network traffic
│   ├── baseline_engine.py      # Establishes normal network patterns to detect anomalies
│   ├── semantic_validation.py  # Performs semantic checks on the data
│   ├── baseline.json           # JSON file storing baseline data parameters
│   ├── config.json             # Backend configuration file
│   └── analysis/               # Core forensic analytical modules
│       ├── capacity_estimation.py # Estimates payload capacity or bandwidth of malicious channels
│       ├── payload_analysis.py    # Analyzes payload content, structure, and entropy
│       └── timing_analysis.py     # Analyzes packet inter-arrival times and periodicity
│
├── frontend/                   # UI logic for the dashboard application
│   ├── index.html              # Main dashboard view
│   ├── multi-tech-grid-demo.html # A testing or prototype grid layout UI
│   ├── css/
│   │   └── style.css           # Styling for the overarching User Interface
│   └── js/
│       ├── main.js             # Main JavaScript entrypoint connecting WS handlers & UI bindings
│       ├── script_old.js       # Pre-refactor version of the frontend logic
│       └── modules/            # Specialized JavaScript components for UI charts and displays
│           ├── detection_charts.js    # Logic rendering Histogram, Periodicity, etc.
│           ├── causality_graph.js     # Logic rendering causality path graphics
│           ├── host_graph.js          # Graphing connected hosts
│           ├── indicator_table.js     # Manages the table of Indicators of Compromise
│           ├── modal.js               # Manages pop-ups/modals
│           ├── radar_chart.js         # Radar chart logic (e.g., threat models)
│           ├── response_simulation.js # View handling automated response handling/simulations
│           ├── risk_meter.js          # Guage or meter visuals representing current risk level
│           ├── stability_index.js     # Status tracking stability graphs
│           └── timeline_chart.js      # Visualizing time-series events
│
├── experiments/                # Simulated testing files and experimental scripts
│   ├── icmp_signal_generator.py   # Script mimicking malicious/covert ICMP traffic
│   ├── simulate_covert.py         # Test script to dispatch simulated covert behavior
│   ├── analysis.py                # Standalone script for testing analysis routines
│   ├── test_deep_verification.py  # Standalone experimental test drivers
│   ├── test_semantic_generator.py 
│   ├── test_socket_capture.py     # End-to-end socket testing scripts
│   └── experiment_log.csv         # Exported CSV logs from executed experiments
│
├── docs/                       # Project documentation
│   └── project_status_summary.md  # Notes detailing the current progress and roadmap
│
└── tests/                      # Formal test suites
    └── test_research_engine.py    # Formal tests for your data evaluation engine
