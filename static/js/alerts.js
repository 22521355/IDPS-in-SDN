/**
 * Alerts Page JavaScript for SDN IDPS
 */

let allAlerts = [];
let currentMetrics = null;

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadAlerts();
    loadMetrics();
    
    // Search and filter
    document.getElementById('alert-search')?.addEventListener('input', filterAlerts);
    document.getElementById('alert-filter')?.addEventListener('change', filterAlerts);
    
    // Auto refresh every 10 seconds
    setInterval(loadAlerts, 10000);
    
    // Refresh metrics every 5 seconds
    setInterval(loadMetrics, 5000);
    
    // Listen for WebSocket metrics updates
    if (typeof socket !== 'undefined') {
        socket.on('metrics_update', handleMetricsUpdate);
    }
});

// Load alerts from API
async function loadAlerts() {
    try {
        const data = await apiGet('/alerts');
        allAlerts = data.alerts || [];
        updateAlertStats(allAlerts);
        // Áp dụng lại bộ lọc hiện tại thay vì hiển thị tất cả
        filterAlerts();
    } catch (error) {
        console.error('Error loading alerts:', error);
    }
}

// Refresh alerts manually
function refreshAlerts() {
    loadAlerts();
    showToast('Alerts refreshed', 'success');
}

// Clear all alerts (frontend only - would need API endpoint for persistence)
function clearAlerts() {
    if (confirm('Are you sure you want to clear all alerts from the view?')) {
        allAlerts = [];
        updateAlertsTable([]);
        updateAlertStats([]);
        showToast('Alerts cleared', 'info');
    }
}

// Update alerts table
function updateAlertsTable(alerts) {
    const tbody = document.getElementById('alerts-body');
    if (!tbody) return;
    
    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No alerts recorded</td></tr>';
        return;
    }
    
    // Sort by timestamp descending
    const sortedAlerts = [...alerts].sort((a, b) => b.timestamp - a.timestamp);
    
    tbody.innerHTML = sortedAlerts.map((alert, index) => {
        // Tạo message mặc định nếu không có
        const message = alert.message || `${alert.src_ip} → ${alert.dst_ip} (${alert.protocol})`;
        
        // Xác định màu sắc row dựa trên action
        const rowClass = alert.action === 'blocked' ? 'table-danger' : 'table-warning';
        
        // Format timing info
        let timingHtml = '<small>';
        if (alert.detection_time_ms) {
            timingHtml += `<div title="Detection Time"><i class="bi bi-search text-primary"></i> ${formatTime(alert.detection_time_ms)}</div>`;
        }
        if (alert.response_time_ms) {
            timingHtml += `<div title="Response Time"><i class="bi bi-shield-check text-success"></i> ${formatTime(alert.response_time_ms)}</div>`;
        }
        if (!alert.detection_time_ms && !alert.response_time_ms) {
            timingHtml += '<span class="text-muted">-</span>';
        }
        timingHtml += '</small>';
        
        return `
        <tr class="${rowClass}">
            <td>${alert.id || (sortedAlerts.length - index)}</td>
            <td><small>${formatTimestamp(alert.timestamp)}</small></td>
            <td>
                <div class="fw-medium">${escapeHtml(message)}</div>
                <small class="text-muted">
                    <code>${alert.src_ip}</code> → <code>${alert.dst_ip}</code>
                    <span class="badge bg-${getProtocolColor(alert.protocol)} ms-1">${alert.protocol}</span>
                </small>
            </td>
            <td>
                <div class="progress" style="height: 20px;">
                    <div class="progress-bar ${getConfidenceClass(alert.confidence)}" 
                         style="width: ${alert.confidence}%">
                        ${alert.confidence}%
                    </div>
                </div>
            </td>
            <td>${timingHtml}</td>
            <td>
                <span class="badge bg-${alert.action === 'blocked' ? 'danger' : 'warning'}">
                    ${alert.action === 'blocked' ? '🚫 BLOCKED' : '⚡ RATE LIMITED'}
                </span>
            </td>
        </tr>
    `}).join('');
}

// Escape HTML để tránh XSS
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Update alert statistics
function updateAlertStats(alerts) {
    document.getElementById('total-alerts').textContent = alerts.length;
    
    // Calculate alerts in last 24 hours
    const now = Date.now() / 1000;
    const last24h = alerts.filter(a => (now - a.timestamp) < 86400).length;
    document.getElementById('alerts-24h').textContent = last24h;
    
    // Calculate average confidence
    if (alerts.length > 0) {
        const avgConf = alerts.reduce((sum, a) => sum + a.confidence, 0) / alerts.length;
        document.getElementById('avg-confidence').textContent = avgConf.toFixed(1) + '%';
    } else {
        document.getElementById('avg-confidence').textContent = '0%';
    }
}

// Filter alerts
function filterAlerts() {
    const searchTerm = document.getElementById('alert-search')?.value.toLowerCase() || '';
    const protocolFilter = document.getElementById('alert-filter')?.value || 'all';
    
    let filtered = allAlerts;
    
    // Filter by search term
    if (searchTerm) {
        filtered = filtered.filter(alert => 
            alert.src_ip.toLowerCase().includes(searchTerm) ||
            alert.dst_ip.toLowerCase().includes(searchTerm)
        );
    }
    
    // Filter by protocol
    if (protocolFilter !== 'all') {
        filtered = filtered.filter(alert => alert.protocol === protocolFilter);
    }
    
    updateAlertsTable(filtered);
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

// Get confidence class
function getConfidenceClass(confidence) {
    if (confidence >= 90) return 'bg-danger';
    if (confidence >= 70) return 'bg-warning';
    return 'bg-info';
}

// Handle alerts update from WebSocket
function handleAlertsUpdate(data) {
    allAlerts = data.alerts || [];
    updateAlertsTable(allAlerts);
    updateAlertStats(allAlerts);
}

// Load metrics from API
async function loadMetrics() {
    try {
        const data = await apiGet('/metrics');
        currentMetrics = data;
        updateMetricsUI(data);
    } catch (error) {
        console.error('Error loading metrics:', error);
    }
}

// Handle metrics update from WebSocket
function handleMetricsUpdate(data) {
    currentMetrics = data;
    updateMetricsUI(data);
}

// Update metrics UI
function updateMetricsUI(metrics) {
    if (!metrics) return;
    
    // ===== Timing Metrics =====
    const timing = metrics.timing || {};
    
    // Detection Time
    document.getElementById('avg-detection-time').textContent = formatTime(timing.avg_detection_time_ms);
    document.getElementById('min-detection-time').textContent = formatTime(timing.min_detection_time_ms);
    document.getElementById('max-detection-time').textContent = formatTime(timing.max_detection_time_ms);
    
    // Response Time
    document.getElementById('avg-response-time').textContent = formatTime(timing.avg_response_time_ms);
    document.getElementById('min-response-time').textContent = formatTime(timing.min_response_time_ms);
    document.getElementById('max-response-time').textContent = formatTime(timing.max_response_time_ms);
    
    // Totals
    document.getElementById('total-detections').textContent = timing.total_detections || 0;
    document.getElementById('total-blocks').textContent = timing.total_blocks || 0;
}

// Format time in ms to human readable
function formatTime(ms) {
    if (!ms || ms === 0) return '0 ms';
    if (ms < 1) return (ms * 1000).toFixed(2) + ' μs';
    if (ms < 1000) return ms.toFixed(2) + ' ms';
    return (ms / 1000).toFixed(2) + ' s';
}

// Format large numbers
function formatNumber(num) {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
}

// Format uptime
function formatUptime(seconds) {
    if (seconds < 60) return seconds.toFixed(0) + 's';
    if (seconds < 3600) return Math.floor(seconds / 60) + 'm ' + (seconds % 60).toFixed(0) + 's';
    const hours = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    return hours + 'h ' + mins + 'm';
}

// Get CPU class based on usage
function getCpuClass(percent) {
    if (percent >= 80) return 'bg-danger';
    if (percent >= 60) return 'bg-warning';
    return 'bg-primary';
}
