/**
 * Topology Page JavaScript for SDN IDPS
 * Using Ryu Topology Discovery API
 */

let network = null;
let topologyData = { nodes: [], edges: [] };

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadTopology();
    
    // Auto refresh every 10 seconds
    setInterval(loadTopology, 10000);
});

// Load topology from API
async function loadTopology() {
    try {
        const data = await apiGet('/topology');
        topologyData = data;
        updateTopologyStats(data);
        renderTopology(data);
    } catch (error) {
        console.error('Error loading topology:', error);
    }
}

// Refresh topology
function refreshTopology() {
    loadTopology();
    showToast('Topology refreshed', 'success');
}

// Clear all topology data (reset)
async function clearTopologyData() {
    if (!confirm('Xóa toàn bộ dữ liệu topology? Dữ liệu sẽ được cập nhật lại khi có kết nối mới.')) {
        return;
    }
    
    try {
        const result = await apiPost('/topology/reset', {});
        showToast(result.message || 'Topology data cleared', 'success');
        loadTopology();
    } catch (error) {
        console.error('Error clearing topology:', error);
    }
}

// Reset topology view
function resetTopology() {
    if (network) {
        network.fit({ animation: { duration: 500 } });
    }
}

// Update topology statistics
function updateTopologyStats(data) {
    document.getElementById('switch-count').textContent = data.switches || 0;
    document.getElementById('host-count').textContent = data.hosts || 0;
    document.getElementById('link-count').textContent = data.links || 0;
}

// Render topology using vis.js
function renderTopology(data) {
    const container = document.getElementById('topology-container');
    if (!container) return;
    
    // Transform nodes for vis.js
    const nodes = new vis.DataSet(data.nodes?.map(node => {
        let nodeConfig = {
            id: node.id,
            label: node.label,
            title: getNodeTooltip(node)
        };
        
        if (node.type === 'switch') {
            nodeConfig.shape = 'box';
            nodeConfig.color = {
                background: '#0d6efd',
                border: '#0a58ca',
                highlight: { background: '#3d8bfd', border: '#0a58ca' }
            };
            nodeConfig.font = { color: '#fff', size: 14 };
            nodeConfig.margin = 10;
        } else {
            // Host
            nodeConfig.shape = 'ellipse';
            nodeConfig.color = {
                background: '#198754',
                border: '#146c43',
                highlight: { background: '#25a268', border: '#146c43' }
            };
            nodeConfig.font = { color: '#fff', size: 12 };
        }
        
        return nodeConfig;
    }) || []);
    
    // Transform edges for vis.js
    const edges = new vis.DataSet(data.edges?.map(edge => {
        let edgeConfig = {
            from: edge.from,
            to: edge.to,
            font: { size: 10, align: 'middle' },
            smooth: { type: 'cubicBezier', roundness: 0.2 }
        };
        
        if (edge.type === 'switch_link') {
            // Link giữa các switches - đậm hơn
            edgeConfig.width = 3;
            edgeConfig.color = { color: '#6c757d', highlight: '#495057' };
            edgeConfig.label = edge.label;
            edgeConfig.dashes = false;
        } else {
            // Link từ host đến switch - mảnh hơn
            edgeConfig.width = 1.5;
            edgeConfig.color = { color: '#adb5bd', highlight: '#6c757d' };
            edgeConfig.label = edge.label;
            edgeConfig.dashes = [5, 5];
        }
        
        return edgeConfig;
    }) || []);
    
    // Network options
    const options = {
        nodes: {
            borderWidth: 2,
            shadow: {
                enabled: true,
                size: 5
            }
        },
        edges: {
            shadow: true,
            arrows: {
                to: { enabled: false }
            }
        },
        physics: {
            enabled: true,
            solver: 'forceAtlas2Based',
            forceAtlas2Based: {
                gravitationalConstant: -100,
                centralGravity: 0.01,
                springLength: 150,
                springConstant: 0.05,
                avoidOverlap: 0.5
            },
            stabilization: {
                enabled: true,
                iterations: 200,
                updateInterval: 25
            }
        },
        interaction: {
            hover: true,
            tooltipDelay: 100,
            zoomView: true,
            dragView: true,
            selectConnectedEdges: true
        },
        layout: {
            improvedLayout: true,
            hierarchical: {
                enabled: false
            }
        }
    };
    
    // Destroy existing network if any
    if (network) {
        network.destroy();
    }
    
    // Create network
    network = new vis.Network(container, { nodes, edges }, options);
    
    // Add click event
    network.on('click', (params) => {
        if (params.nodes.length > 0) {
            const nodeId = params.nodes[0];
            const node = data.nodes.find(n => n.id === nodeId);
            if (node) {
                showNodeDetails(node);
            }
        } else {
            hideNodeDetails();
        }
    });
    
    // Fit after stabilization
    network.once('stabilizationIterationsDone', () => {
        network.fit({ animation: { duration: 500 } });
    });
}

// Get node tooltip
function getNodeTooltip(node) {
    if (node.type === 'switch') {
        return `<div class="p-2">
            <strong>Switch ${node.dpid}</strong><br>
            DPID: ${node.dpid}<br>
            Ports: ${node.ports || 'N/A'}
        </div>`;
    } else {
        const ips = node.ipv4?.join(', ') || 'N/A';
        return `<div class="p-2">
            <strong>Host</strong><br>
            MAC: ${node.mac}<br>
            IP: ${ips}<br>
            Connected: Switch ${node.dpid} Port ${node.port}
        </div>`;
    }
}

// Show node details panel
function showNodeDetails(node) {
    const panel = document.getElementById('node-details');
    const body = document.getElementById('node-details-body');
    
    if (!panel || !body) return;
    
    let html = '';
    
    if (node.type === 'switch') {
        html = `
            <div class="row">
                <div class="col-md-6">
                    <p><strong><i class="bi bi-hdd-network me-2"></i>Type:</strong> Switch</p>
                    <p><strong>DPID:</strong> ${node.dpid}</p>
                </div>
                <div class="col-md-6">
                    <p><strong>ID:</strong> ${node.id}</p>
                    <p><strong>Ports:</strong> ${node.ports || 'N/A'}</p>
                </div>
            </div>
        `;
    } else {
        const ips = node.ipv4?.join(', ') || 'N/A';
        html = `
            <div class="row">
                <div class="col-md-6">
                    <p><strong><i class="bi bi-pc-display me-2"></i>Type:</strong> Host</p>
                    <p><strong>MAC:</strong> <code>${node.mac}</code></p>
                    <p><strong>IP Address:</strong> ${ips}</p>
                </div>
                <div class="col-md-6">
                    <p><strong>Connected Switch:</strong> ${node.dpid}</p>
                    <p><strong>Port:</strong> ${node.port}</p>
                </div>
            </div>
        `;
    }
    
    body.innerHTML = html;
    panel.style.display = 'block';
}

// Hide node details panel
function hideNodeDetails() {
    const panel = document.getElementById('node-details');
    if (panel) {
        panel.style.display = 'none';
    }
}

// Handle topology update from WebSocket
function handleTopologyUpdate(data) {
    topologyData = data;
    updateTopologyStats(data);
    renderTopology(data);
}

// Register WebSocket handler
if (typeof socket !== 'undefined') {
    socket.on('topology_update', handleTopologyUpdate);
}
