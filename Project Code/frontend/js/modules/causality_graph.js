let network = null;
let nodes = null;
let edges = null;

export function initCausalityGraph() {
    const container = document.getElementById('causality-graph-container');
    if (!container) return;

    // vis-network Datasets
    nodes = new vis.DataSet([]);
    edges = new vis.DataSet([]);

    const data = { nodes, edges };

    const options = {
        layout: {
            hierarchical: {
                direction: 'UD', // Up-Down
                sortMethod: 'directed',
                levelSeparation: 80,
                nodeSpacing: 150
            }
        },
        nodes: {
            shape: 'box',
            margin: 10,
            font: {
                size: 14,
                color: '#ffffff',
                face: "'Roboto Mono', monospace"
            },
            borderWidth: 2,
            shadow: true
        },
        edges: {
            width: 2,
            color: { color: 'rgba(255, 255, 255, 0.2)', highlight: '#3366ff' },
            arrows: { to: { enabled: true, scaleFactor: 0.5 } },
            smooth: { type: 'cubicBezier', forceDirection: 'vertical', roundness: 0.4 }
        },
        physics: false,
        interaction: { dragNodes: true, hover: true }
    };

    network = new vis.Network(container, data, options);
}

export function updateCausalityGraph(newNodes, newEdges) {
    if (!nodes || !edges) return;

    // We reset the graph for every major update to keep it focused (Per-Alert Focus)
    nodes.clear();
    edges.clear();

    // Map backend nodes to vis-network nodes
    const visNodes = newNodes.map(n => ({
        id: n.id,
        label: n.label,
        color: { background: n.color + '55', border: n.color }, // Higher opacity fill
        font: { color: '#ffffff' }
    }));

    nodes.add(visNodes);
    edges.add(newEdges);

    // Zoom to fit the entire causal chain
    if (network) {
        network.fit();
    }
}

export function resetCausalityGraph() {
    if (nodes) nodes.clear();
    if (edges) edges.clear();
}
