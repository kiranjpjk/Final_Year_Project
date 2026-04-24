let network = null;
let nodes = null;
let edges = null;

const MAX_NODES = 50;

export function initHostGraph() {
    const container = document.getElementById('host-graph-container');
    if (!container) return;

    // Destroy existing network
    if (network) {
        network.destroy();
    }

    // vis-network Datasets
    nodes = new vis.DataSet([]);
    edges = new vis.DataSet([]);

    const data = { nodes, edges };

    const options = {
        nodes: {
            shape: 'dot',
            size: 20,
            font: {
                size: 14,
                color: '#c9d1d9',
                face: "'Roboto Mono', monospace"
            },
            color: { background: '#3399ff', border: '#2b82d9' },
            borderWidth: 2
        },
        edges: {
            width: 2,
            color: { color: 'rgba(255, 51, 102, 0.5)', highlight: '#ff3366' },
            smooth: { type: 'continuous' }
        },
        physics: {
            barnesHut: { gravitationalConstant: -3000 }
        },
        interaction: { hover: true }
    };

    network = new vis.Network(container, data, options);
}

export function addHostConnection(src, dst, risk = 0) {
    if (!nodes || !edges) return;

    // Check node count safeguard
    if (nodes.length > MAX_NODES) {
        const firstNodeId = nodes.getIds()[0];
        nodes.remove(firstNodeId);
        
        // Remove connected edges to avoid ghosts
        const connectedEdges = edges.get().filter(e => e.from === firstNodeId || e.to === firstNodeId);
        connectedEdges.forEach(e => edges.remove(e.id));
    }

    // Add Src Node if missing
    if (!nodes.get(src)) {
        nodes.add({ id: src, label: src });
    }

    // Add Dst Node if missing
    if (!nodes.get(dst)) {
        nodes.add({ id: dst, label: dst });
    }

    // Determine color based on risk
    let colorHex = '#00cc66'; // NORMAL
    if (risk >= 0.6) colorHex = '#ff3366'; // HIGH RISK
    else if (risk >= 0.4) colorHex = '#ff9933'; // SUSPICIOUS

    const edgeColor = { color: colorHex, highlight: colorHex };

    // Add or update edge
    const edgeId = `${src}-${dst}`;
    if (!edges.get(edgeId)) {
        edges.add({ id: edgeId, from: src, to: dst, value: 1, color: edgeColor });
    } else {
         const edge = edges.get(edgeId);
         edges.update({ id: edgeId, value: edge.value + 1, color: edgeColor });
    }
}

export function resetHostGraph() {
    if (nodes) nodes.clear();
    if (edges) edges.clear();
}
