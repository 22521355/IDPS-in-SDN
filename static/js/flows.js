/**
 * Flows Page JavaScript for SDN IDPS
 */

let allFlows = [];

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadFlows();
    
    // Search functionality
    document.getElementById('flow-search')?.addEventListener('input', filterFlows);
    
    // Auto refresh every 5 seconds
    setInterval(loadFlows, 5000);
});

// Load flows from API
async function loadFlows() {
    try {
        const data = await apiGet('/flows');
        allFlows = data.flows || [];
        updateFlowsTable(allFlows);
        updateFlowStats(allFlows);
        document.getElementById('last-update').textContent = new Date().toLocaleTimeString('vi-VN');
    } catch (error) {
        console.error('Error loading flows:', error);
    }
}

// Refresh flows manually
function refreshFlows() {
    loadFlows();
    showToast('Flows refreshed', 'success');
}

// Update flows table
function updateFlowsTable(flows) {
    const tbody = document.getElementById('flows-body');
    if (!tbody) return;
    
    if (!flows || flows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted">No active flows</td></tr>';
        return;
    }
    
    tbody.innerHTML = flows.map(flow => {
        const rowClass = flow.status === 'blocked'
            ? 'table-danger'
            : (flow.status === 'rate_limited' ? 'table-warning' : '');
        
        let statusBadge = '';
        if (flow.status === 'blocked') {
            statusBadge = '<span class="badge bg-danger"><i class="bi bi-shield-x me-1"></i>Blocked</span>';
        } else if (flow.status === 'rate_limited') {
            statusBadge = '<span class="badge bg-warning text-dark"><i class="bi bi-speedometer2 me-1"></i>Rate Limited</span>';
        } else {
            statusBadge = '<span class="badge bg-success"><i class="bi bi-check-circle me-1"></i>Active</span>';
        }

        return `
        <tr class="${rowClass}">
            <td><code>${flow.src_ip}</code></td>
            <td><code>${flow.dst_ip}</code></td>
            <td><span class="badge bg-${getProtocolColor(flow.protocol)}">${flow.protocol}</span></td>
            <td>${formatNumber(flow.packet_count)}</td>
            <td>${formatBytes(flow.total_bytes)}</td>
            <td>${formatDuration(flow.duration)}</td>
            <td>${flow.pkt_rate.toFixed(1)} pkt/s</td>
            <td>
                ${statusBadge}
            </td>
        </tr>`;
    }).join('');
}

// Update flow statistics
function updateFlowStats(flows) {
    const tcpFlows = flows.filter(f => f.protocol === 'TCP').length;
    const udpFlows = flows.filter(f => f.protocol === 'UDP').length;
    const icmpFlows = flows.filter(f => f.protocol === 'ICMP').length;
    
    document.getElementById('flows-count').textContent = flows.length;
    document.getElementById('tcp-count').textContent = tcpFlows;
    document.getElementById('udp-count').textContent = udpFlows;
    document.getElementById('icmp-count').textContent = icmpFlows;
}

// Filter flows based on search
function filterFlows() {
    const searchTerm = document.getElementById('flow-search').value.toLowerCase();
    
    if (!searchTerm) {
        updateFlowsTable(allFlows);
        return;
    }
    
    const filtered = allFlows.filter(flow => 
        flow.src_ip.toLowerCase().includes(searchTerm) ||
        flow.dst_ip.toLowerCase().includes(searchTerm) ||
        flow.protocol.toLowerCase().includes(searchTerm)
    );
    
    updateFlowsTable(filtered);
}

// Get protocol badge color
function getProtocolColor(protocol) {
    const colors = {
        'TCP': 'primary',
        'UDP': 'info',
        'ICMP': 'warning'
    };
    return colors[protocol] || 'secondary';
}

// Handle flows update from WebSocket
function handleFlowsUpdate(data) {
    allFlows = data.flows || [];
    updateFlowsTable(allFlows);
    updateFlowStats(allFlows);
    document.getElementById('last-update').textContent = new Date().toLocaleTimeString('vi-VN');
}
