/**
 * Dashboard JavaScript for SDN IDPS
 */

// Chart instances
let trafficChart = null;
let detectionChart = null;

// Traffic history for chart
const trafficHistory = {
    labels: [],
    packets: [],
    bytes: [],
    maxPoints: 20
};

// Initialize dashboard
document.addEventListener('DOMContentLoaded', () => {
    initCharts();
    loadInitialData();
    
    // Request stats every 5 seconds
    setInterval(() => {
        requestStats();
    }, 5000);

    // Load initial control-plane metrics
    loadDashboardMetrics();
});

// Initialize charts
function initCharts() {
    // Traffic Chart
    const trafficCtx = document.getElementById('trafficChart');
    if (trafficCtx) {
        trafficChart = new Chart(trafficCtx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Packets',
                    data: [],
                    borderColor: 'rgb(75, 192, 192)',
                    backgroundColor: 'rgba(75, 192, 192, 0.1)',
                    tension: 0.4,
                    fill: true,
                    yAxisID: 'y'
                }, {
                    label: 'Bytes (KB)',
                    data: [],
                    borderColor: 'rgb(255, 99, 132)',
                    backgroundColor: 'rgba(255, 99, 132, 0.1)',
                    tension: 0.4,
                    fill: true,
                    yAxisID: 'y1'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: 'index',
                    intersect: false,
                },
                scales: {
                    y: {
                        type: 'linear',
                        display: true,
                        position: 'left',
                        title: {
                            display: true,
                            text: 'Packets'
                        }
                    },
                    y1: {
                        type: 'linear',
                        display: true,
                        position: 'right',
                        title: {
                            display: true,
                            text: 'KB'
                        },
                        grid: {
                            drawOnChartArea: false
                        }
                    }
                },
                plugins: {
                    legend: {
                        position: 'top',
                    }
                }
            }
        });
    }

    // Detection Chart
    const detectionCtx = document.getElementById('detectionChart');
    if (detectionCtx) {
        detectionChart = new Chart(detectionCtx, {
            type: 'doughnut',
            data: {
                labels: ['Analyzed', 'Detected', 'Blocked'],
                datasets: [{
                    data: [0, 0, 0],
                    backgroundColor: [
                        'rgb(54, 162, 235)',
                        'rgb(255, 205, 86)',
                        'rgb(255, 99, 132)'
                    ],
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: 'bottom',
                    }
                }
            }
        });
    }
}

// Load initial data
async function loadInitialData() {
    try {
        const stats = await apiGet('/stats');
        updateDashboardStats(stats);
        
        const alerts = await apiGet('/alerts');
        updateRecentAlertsTable(alerts.alerts || []);
    } catch (error) {
        console.error('Error loading initial data:', error);
    }
}

// Handle stats update from WebSocket
function handleStatsUpdate(data) {
    updateDashboardStats(data);
    updateTrafficChart(data);
}

// Update dashboard statistics
function updateDashboardStats(stats) {
    // Main stats
    updateElement('stat-flows', formatNumber(stats.total_flows || 0));
    updateElement('stat-packets', formatNumber(stats.total_packets || 0));
    updateElement('stat-attacks', formatNumber(stats.detection_stats?.detected || 0));
    updateElement('stat-blocked', formatNumber(stats.blocked_flows || 0));
    
    // Secondary stats
    updateElement('stat-switches', stats.total_switches || 0);
    updateElement('stat-analyzed', formatNumber(stats.detection_stats?.analyzed || 0));
    updateElement('stat-rate-limited', formatNumber(stats.detection_stats?.rate_limited || 0));
    updateElement('stat-bytes', formatBytes(stats.total_bytes || 0));
    
    // Update detection chart
    if (detectionChart && stats.detection_stats) {
        detectionChart.data.datasets[0].data = [
            stats.detection_stats.analyzed || 0,
            stats.detection_stats.detected || 0,
            stats.detection_stats.blocked || 0
        ];
        detectionChart.update('none');
    }
}

// Update traffic chart
function updateTrafficChart(stats) {
    if (!trafficChart) return;
    
    const now = new Date().toLocaleTimeString('vi-VN');
    
    // Add new data point
    trafficHistory.labels.push(now);
    trafficHistory.packets.push(stats.total_packets || 0);
    trafficHistory.bytes.push((stats.total_bytes || 0) / 1024); // Convert to KB
    
    // Keep only last N points
    if (trafficHistory.labels.length > trafficHistory.maxPoints) {
        trafficHistory.labels.shift();
        trafficHistory.packets.shift();
        trafficHistory.bytes.shift();
    }
    
    // Update chart
    trafficChart.data.labels = trafficHistory.labels;
    trafficChart.data.datasets[0].data = trafficHistory.packets;
    trafficChart.data.datasets[1].data = trafficHistory.bytes;
    trafficChart.update('none');
}

// Update recent alerts table
function updateRecentAlertsTable(alerts) {
    const tbody = document.getElementById('recent-alerts-body');
    if (!tbody) return;
    
    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">No alerts yet</td></tr>';
        return;
    }
    
    // Show last 5 alerts
    const recentAlerts = alerts.slice(-5).reverse();
    
    tbody.innerHTML = recentAlerts.map(alert => `
        <tr>
            <td>${formatTimestamp(alert.timestamp)}</td>
            <td><code>${alert.src_ip}</code></td>
            <td><code>${alert.dst_ip}</code></td>
            <td><span class="badge bg-secondary">${alert.protocol}</span></td>
            <td>
                <div class="progress" style="width: 100px;">
                    <div class="progress-bar bg-danger" style="width: ${alert.confidence}%">
                        ${alert.confidence}%
                    </div>
                </div>
            </td>
            <td><span class="badge bg-warning text-dark">${alert.action}</span></td>
        </tr>
    `).join('');
}

// Update recent alerts from WebSocket event
function updateRecentAlerts(alert) {
    const tbody = document.getElementById('recent-alerts-body');
    if (!tbody) return;
    
    // Check if "No alerts" message exists
    if (tbody.innerHTML.includes('No alerts')) {
        tbody.innerHTML = '';
    }
    
    // Add new alert at the top
    const row = document.createElement('tr');
    row.className = 'table-danger fade-in';
    row.innerHTML = `
        <td>${formatTimestamp(alert.timestamp)}</td>
        <td><code>${alert.src_ip}</code></td>
        <td><code>${alert.dst_ip}</code></td>
        <td><span class="badge bg-secondary">${alert.protocol}</span></td>
        <td>
            <div class="progress" style="width: 100px;">
                <div class="progress-bar bg-danger" style="width: ${alert.confidence}%">
                    ${alert.confidence}%
                </div>
            </div>
        </td>
        <td><span class="badge bg-warning text-dark">${alert.action}</span></td>
    `;
    
    tbody.insertBefore(row, tbody.firstChild);
    
    // Keep only 5 rows
    while (tbody.children.length > 5) {
        tbody.removeChild(tbody.lastChild);
    }
}

// ===== Control-Plane Overhead (Dashboard) =====

async function loadDashboardMetrics() {
    try {
        const metrics = await apiGet('/metrics');
        handleDashboardMetricsUpdate(metrics);
    } catch (error) {
        console.error('Error loading dashboard metrics:', error);
    }
}

function handleDashboardMetricsUpdate(metrics) {
    if (!metrics) return;

    // CPU
    const cpuPercent = metrics.cpu_percent || 0;
    updateElement('cpu-usage-main', cpuPercent.toFixed(1) + '%');
    const cpuProgress = document.getElementById('cpu-progress-main');
    if (cpuProgress) {
        cpuProgress.style.width = Math.min(cpuPercent, 100) + '%';
        cpuProgress.className = 'progress-bar ' + getCpuClass(cpuPercent);
    }

    // Memory
    const memoryMb = metrics.memory_mb || 0;
    updateElement('memory-usage-main', memoryMb.toFixed(1) + ' MB');
    const memoryProgress = document.getElementById('memory-progress-main');
    if (memoryProgress) {
        const memoryPercent = (memoryMb / 1024) * 100; // giả sử 1GB
        memoryProgress.style.width = Math.min(memoryPercent, 100) + '%';
    }

    // Messages
    const mps = metrics.messages_per_second || 0;
    updateElement('messages-per-sec-main', mps.toFixed(1));
    const totalMsgs = (metrics.messages_sent || 0) + (metrics.messages_received || 0);
    updateElement('total-messages-main', formatNumber(totalMsgs));
    updateElement('messages-sent-main', formatNumber(metrics.messages_sent || 0));
    updateElement('messages-received-main', formatNumber(metrics.messages_received || 0));

    // Uptime
    updateElement('uptime-main', formatUptime(metrics.uptime_seconds || 0));
}

function getCpuClass(percent) {
    if (percent >= 80) return 'bg-danger';
    if (percent >= 60) return 'bg-warning';
    return 'bg-primary';
}

function formatUptime(seconds) {
    if (!seconds || seconds <= 0) return '0s';
    if (seconds < 60) return seconds.toFixed(0) + 's';
    if (seconds < 3600) return Math.floor(seconds / 60) + 'm ' + (seconds % 60).toFixed(0) + 's';
    const hours = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    return hours + 'h ' + mins + 'm';
}

// Helper to update element text
function updateElement(id, value) {
    const el = document.getElementById(id);
    if (el) {
        el.textContent = value;
    }
}
