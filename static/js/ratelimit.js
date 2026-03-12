/**
 * Rate Limited Flows Page JavaScript for SDN IDPS
 */

let rateLimitedFlows = [];

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadRateLimited();
    loadConfig();
    
    // Search functionality
    document.getElementById('ratelimit-search')?.addEventListener('input', filterRateLimited);
    
    // Auto refresh every 5 seconds (rate limit changes more frequently)
    setInterval(loadRateLimited, 5000);
});

// Load rate limited flows from API
async function loadRateLimited() {
    try {
        const data = await apiGet('/ratelimit');
        rateLimitedFlows = data.rate_limited || [];
        updateRateLimitTable(rateLimitedFlows);
        updateRateLimitStats(data);
    } catch (error) {
        console.error('Error loading rate limited flows:', error);
    }
}

// Load config to get rate limit value
async function loadConfig() {
    try {
        const config = await apiGet('/config');
        if (config.rate_limit_kbps) {
            document.getElementById('rate-limit-value').textContent = config.rate_limit_kbps;
        }
    } catch (error) {
        console.error('Error loading config:', error);
    }
}

// Refresh rate limited flows manually
function refreshRateLimited() {
    loadRateLimited();
    showToast('Rate limited flows refreshed', 'success');
}

// Update rate limited flows table
function updateRateLimitTable(flows) {
    const tbody = document.getElementById('ratelimit-body');
    if (!tbody) return;
    
    if (!flows || flows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted">No rate limited flows</td></tr>';
        return;
    }
    
    const currentTime = Date.now() / 1000;
    
    // Sort by detected_at descending
    const sorted = [...flows].sort((a, b) => (b.detected_at || 0) - (a.detected_at || 0));
    
    tbody.innerHTML = sorted.map(flow => {
        const protocolClass = {
            'TCP': 'bg-primary',
            'UDP': 'bg-info',
            'ICMP': 'bg-success'
        }[flow.protocol] || 'bg-secondary';
        
        const duration = flow.detected_at ? currentTime - flow.detected_at : 0;
        const durationStr = formatDuration(duration);
        
        // Highlight if from known attacker
        const rowClass = flow.is_known_attacker ? 'table-warning' : '';
        
        return `
        <tr class="${rowClass}">
            <td><code>${flow.meter_id}</code></td>
            <td>
                <code>${flow.src_ip}</code>
                ${flow.is_known_attacker ? '<span class="badge bg-danger ms-1" title="Known Attacker"><i class="bi bi-exclamation-triangle"></i></span>' : ''}
            </td>
            <td><code>${flow.dst_ip}</code></td>
            <td><span class="badge ${protocolClass}">${flow.protocol}</span></td>
            <td><span class="badge bg-dark">${flow.dpid}</span></td>
            <td>${flow.detected_at ? formatTimestamp(flow.detected_at) : 'N/A'}</td>
            <td>
                ${flow.confidence 
                    ? `<span class="badge bg-warning text-dark">${flow.confidence.toFixed(1)}%</span>`
                    : '<span class="badge bg-secondary">N/A</span>'
                }
            </td>
            <td>${durationStr}</td>
            <td>
                <button class="btn btn-sm btn-outline-success" 
                        onclick="removeRateLimit(${flow.meter_id}, '${flow.src_ip}', '${flow.dst_ip}', '${flow.protocol}')" 
                        title="Remove Rate Limit">
                    <i class="bi bi-unlock"></i> Remove
                </button>
            </td>
        </tr>
    `}).join('');
}

// Update rate limit statistics
function updateRateLimitStats(data) {
    document.getElementById('ratelimit-total').textContent = data.count || 0;
    document.getElementById('known-attackers').textContent = data.known_attackers_count || 0;
}

// Filter rate limited flows
function filterRateLimited() {
    const searchTerm = document.getElementById('ratelimit-search')?.value.toLowerCase() || '';
    
    if (!searchTerm) {
        updateRateLimitTable(rateLimitedFlows);
        return;
    }
    
    const filtered = rateLimitedFlows.filter(flow => 
        flow.src_ip.toLowerCase().includes(searchTerm) ||
        flow.dst_ip.toLowerCase().includes(searchTerm) ||
        flow.protocol.toLowerCase().includes(searchTerm) ||
        String(flow.meter_id).includes(searchTerm) ||
        String(flow.dpid).includes(searchTerm)
    );
    
    updateRateLimitTable(filtered);
}

// Remove rate limit from flow
async function removeRateLimit(meterId, srcIp, dstIp, protocol) {
    if (!confirm(`Bạn có chắc muốn xóa rate limit cho flow ${srcIp} → ${dstIp} (${protocol})?`)) {
        return;
    }
    
    try {
        const result = await apiPost('/ratelimit/remove', {
            meter_id: meterId,
            src_ip: srcIp,
            dst_ip: dstIp,
            protocol: protocol
        });
        showToast(result.message || 'Rate limit removed successfully', 'success');
        loadRateLimited();
    } catch (error) {
        console.error('Error removing rate limit:', error);
    }
}

// Format duration in seconds to human readable
function formatDuration(seconds) {
    if (seconds < 60) {
        return `${Math.floor(seconds)}s`;
    } else if (seconds < 3600) {
        const mins = Math.floor(seconds / 60);
        const secs = Math.floor(seconds % 60);
        return `${mins}m ${secs}s`;
    } else {
        const hours = Math.floor(seconds / 3600);
        const mins = Math.floor((seconds % 3600) / 60);
        return `${hours}h ${mins}m`;
    }
}
