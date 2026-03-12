/**
 * Blocked Flows Page JavaScript for SDN IDPS
 */

let blockedFlows = [];

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadBlocked();
    
    // Search functionality
    document.getElementById('blocked-search')?.addEventListener('input', filterBlocked);
    
    // Auto refresh every 10 seconds
    setInterval(loadBlocked, 10000);
});

// Load blocked flows from API
async function loadBlocked() {
    try {
        const data = await apiGet('/blocked');
        blockedFlows = data.blocked || [];
        updateBlockedTable(blockedFlows);
        updateBlockedStats(blockedFlows);
    } catch (error) {
        console.error('Error loading blocked flows:', error);
    }
}

// Refresh blocked flows manually
function refreshBlocked() {
    loadBlocked();
    showToast('Blocked flows refreshed', 'success');
}

// Update blocked flows table
function updateBlockedTable(blocked) {
    const tbody = document.getElementById('blocked-body');
    if (!tbody) return;
    
    if (!blocked || blocked.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted">No blocked flows</td></tr>';
        return;
    }
    
    // Sort by blocked_at descending
    const sorted = [...blocked].sort((a, b) => (b.blocked_at || 0) - (a.blocked_at || 0));
    
    tbody.innerHTML = sorted.map(flow => {
        const protocolClass = {
            'TCP': 'bg-primary',
            'UDP': 'bg-info',
            'ICMP': 'bg-success'
        }[flow.protocol] || 'bg-secondary';
        
        return `
        <tr>
            <td><code>${flow.src_ip}</code></td>
            <td><code>${flow.dst_ip}</code></td>
            <td><span class="badge ${protocolClass}">${flow.protocol}</span></td>
            <td>${flow.blocked_at ? formatTimestamp(flow.blocked_at) : 'N/A'}</td>
            <td>${flow.reason || 'Attack detected'}</td>
            <td>
                ${flow.confidence 
                    ? `<span class="badge bg-danger">${flow.confidence.toFixed(1)}%</span>`
                    : '<span class="badge bg-secondary">N/A</span>'
                }
            </td>
            <td>
                <button class="btn btn-sm btn-outline-success" 
                        onclick="unblockFlow('${flow.src_ip}', '${flow.dst_ip}', '${flow.protocol}')" 
                        title="Unblock">
                    <i class="bi bi-shield-check"></i> Unblock
                </button>
            </td>
        </tr>
    `}).join('');
}

// Update blocked flows statistics
function updateBlockedStats(blocked) {
    document.getElementById('blocked-total').textContent = blocked.length;
    
    // Count auto-blocked (those with confidence score)
    const autoBlocked = blocked.filter(flow => flow.confidence && flow.confidence > 0).length;
    document.getElementById('auto-blocked').textContent = autoBlocked;
}

// Filter blocked flows
function filterBlocked() {
    const searchTerm = document.getElementById('blocked-search')?.value.toLowerCase() || '';
    
    if (!searchTerm) {
        updateBlockedTable(blockedFlows);
        return;
    }
    
    const filtered = blockedFlows.filter(flow => 
        flow.src_ip.toLowerCase().includes(searchTerm) ||
        flow.dst_ip.toLowerCase().includes(searchTerm) ||
        flow.protocol.toLowerCase().includes(searchTerm) ||
        (flow.reason && flow.reason.toLowerCase().includes(searchTerm))
    );
    
    updateBlockedTable(filtered);
}

// Add flow to blocked list
async function addBlockedFlow() {
    const srcIp = document.getElementById('block-src-ip')?.value.trim();
    const dstIp = document.getElementById('block-dst-ip')?.value.trim();
    const protocol = document.getElementById('block-protocol')?.value;
    const reason = document.getElementById('block-reason')?.value.trim() || 'Manual block';
    
    if (!srcIp || !dstIp) {
        showToast('Please enter both Source IP and Destination IP', 'warning');
        return;
    }
    
    // Simple IP validation
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (!ipRegex.test(srcIp) || !ipRegex.test(dstIp)) {
        showToast('Invalid IP address format', 'warning');
        return;
    }
    
    try {
        const result = await apiPost('/blocked', { 
            src_ip: srcIp, 
            dst_ip: dstIp, 
            protocol: protocol,
            reason: reason 
        });
        showToast(result.message || 'Flow blocked successfully', 'success');
        
        // Close modal and refresh
        bootstrap.Modal.getInstance(document.getElementById('addBlockModal')).hide();
        document.getElementById('block-src-ip').value = '';
        document.getElementById('block-dst-ip').value = '';
        loadBlocked();
    } catch (error) {
        console.error('Error blocking flow:', error);
    }
}

// Unblock flow
async function unblockFlow(srcIp, dstIp, protocol) {
    if (!confirm(`Are you sure you want to unblock flow ${srcIp} → ${dstIp} (${protocol})?`)) {
        return;
    }
    
    try {
        const result = await apiPost('/blocked/remove', {
            src_ip: srcIp,
            dst_ip: dstIp,
            protocol: protocol
        });
        showToast(result.message || 'Flow unblocked successfully', 'success');
        loadBlocked();
    } catch (error) {
        console.error('Error unblocking flow:', error);
    }
}
