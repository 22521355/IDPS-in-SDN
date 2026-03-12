/**
 * WebSocket Client for SDN IDPS Dashboard
 */

// Global socket instance
let socket = null;
let reconnectAttempts = 0;
const MAX_RECONNECT_ATTEMPTS = 5;

// Initialize socket connection
function initSocket() {
    socket = io({
        transports: ['websocket', 'polling'],
        reconnection: true,
        reconnectionAttempts: MAX_RECONNECT_ATTEMPTS,
        reconnectionDelay: 1000
    });

    // Connection events
    socket.on('connect', () => {
        console.log('Connected to server');
        reconnectAttempts = 0;
        updateConnectionStatus(true);
        showToast('Connected to server', 'success');
    });

    socket.on('disconnect', () => {
        console.log('Disconnected from server');
        updateConnectionStatus(false);
        showToast('Disconnected from server', 'warning');
    });

    socket.on('connect_error', (error) => {
        console.error('Connection error:', error);
        reconnectAttempts++;
        if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
            showToast('Unable to connect to server', 'danger');
        }
    });

    // Data events
    socket.on('stats_update', (data) => {
        if (typeof handleStatsUpdate === 'function') {
            handleStatsUpdate(data);
        }
    });

    socket.on('attack_detected', (data) => {
        handleAttackDetected(data);
    });

    socket.on('new_flow', (data) => {
        if (typeof handleNewFlow === 'function') {
            handleNewFlow(data);
        }
    });

    socket.on('flow_removed', (data) => {
        if (typeof handleFlowRemoved === 'function') {
            handleFlowRemoved(data);
        }
    });

    socket.on('flows_update', (data) => {
        if (typeof handleFlowsUpdate === 'function') {
            handleFlowsUpdate(data);
        }
    });

    socket.on('alerts_update', (data) => {
        if (typeof handleAlertsUpdate === 'function') {
            handleAlertsUpdate(data);
        }
    });

    socket.on('metrics_update', (data) => {
        if (typeof handleMetricsUpdate === 'function') {
            handleMetricsUpdate(data);
        }
        if (typeof handleDashboardMetricsUpdate === 'function') {
            handleDashboardMetricsUpdate(data);
        }
    });

    return socket;
}

// Update connection status indicator
function updateConnectionStatus(connected) {
    const statusEl = document.getElementById('connection-status');
    if (statusEl) {
        if (connected) {
            statusEl.className = 'badge bg-success me-2';
            statusEl.innerHTML = '<i class="bi bi-circle-fill me-1"></i>Connected';
        } else {
            statusEl.className = 'badge bg-danger me-2';
            statusEl.innerHTML = '<i class="bi bi-circle-fill me-1"></i>Disconnected';
        }
    }
}

// Handle attack detection event
function handleAttackDetected(data) {
    console.log('Attack detected:', data);
    
    // Sử dụng message chi tiết nếu có, nếu không tạo message mặc định
    let toastMessage = data.message || `Attack detected from ${data.src_ip} to ${data.dst_ip} (${data.protocol})`;
    
    // Xác định loại toast dựa trên action
    const toastType = data.action === 'blocked' ? 'danger' : 'warning';
    const toastDuration = data.action === 'blocked' ? 8000 : 10000;
    
    // Show alert toast
    showToast(toastMessage, toastType, toastDuration);

    // Play alert sound (optional)
    // playAlertSound();

    // Update recent alerts if on dashboard
    if (typeof updateRecentAlerts === 'function') {
        updateRecentAlerts(data);
    }
}

// Show toast notification
function showToast(message, type = 'info', duration = 5000) {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toastId = 'toast-' + Date.now();
    const iconMap = {
        'success': 'bi-check-circle-fill',
        'danger': 'bi-exclamation-triangle-fill',
        'warning': 'bi-exclamation-circle-fill',
        'info': 'bi-info-circle-fill'
    };

    const toastHtml = `
        <div id="${toastId}" class="toast align-items-center text-white bg-${type} border-0" role="alert">
            <div class="d-flex">
                <div class="toast-body">
                    <i class="bi ${iconMap[type] || iconMap['info']} me-2"></i>
                    ${message}
                </div>
                <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast"></button>
            </div>
        </div>
    `;

    container.insertAdjacentHTML('beforeend', toastHtml);
    
    const toastEl = document.getElementById(toastId);
    const toast = new bootstrap.Toast(toastEl, { delay: duration });
    toast.show();

    // Remove toast element after hidden
    toastEl.addEventListener('hidden.bs.toast', () => {
        toastEl.remove();
    });
}

// Request stats update
function requestStats() {
    if (socket && socket.connected) {
        socket.emit('request_stats');
    }
}

// Request flows update
function requestFlows() {
    if (socket && socket.connected) {
        socket.emit('request_flows');
    }
}

// Request alerts update
function requestAlerts() {
    if (socket && socket.connected) {
        socket.emit('request_alerts');
    }
}

// Request metrics update
function requestMetrics() {
    if (socket && socket.connected) {
        socket.emit('request_metrics');
    }
}

// Format bytes to human readable
function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(decimals)) + ' ' + sizes[i];
}

// Format number with commas
function formatNumber(num) {
    return num.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

// Format timestamp to local time
function formatTimestamp(timestamp) {
    const date = new Date(timestamp * 1000);
    return date.toLocaleString('vi-VN');
}

// Format duration
function formatDuration(seconds) {
    if (seconds < 60) {
        return seconds.toFixed(1) + 's';
    } else if (seconds < 3600) {
        return (seconds / 60).toFixed(1) + 'm';
    } else {
        return (seconds / 3600).toFixed(1) + 'h';
    }
}

// API helper functions
async function apiGet(endpoint) {
    try {
        const response = await fetch(`/api${endpoint}`);
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        return await response.json();
    } catch (error) {
        console.error('API GET error:', error);
        showToast('Error fetching data: ' + error.message, 'danger');
        throw error;
    }
}

async function apiPost(endpoint, data) {
    try {
        const response = await fetch(`/api${endpoint}`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(data)
        });
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        return await response.json();
    } catch (error) {
        console.error('API POST error:', error);
        showToast('Error sending data: ' + error.message, 'danger');
        throw error;
    }
}

async function apiPut(endpoint, data) {
    try {
        const response = await fetch(`/api${endpoint}`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(data)
        });
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        return await response.json();
    } catch (error) {
        console.error('API PUT error:', error);
        showToast('Error updating data: ' + error.message, 'danger');
        throw error;
    }
}

async function apiDelete(endpoint) {
    try {
        const response = await fetch(`/api${endpoint}`, {
            method: 'DELETE'
        });
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        return await response.json();
    } catch (error) {
        console.error('API DELETE error:', error);
        showToast('Error deleting data: ' + error.message, 'danger');
        throw error;
    }
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
    initSocket();
});
