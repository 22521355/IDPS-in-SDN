/**
 * Configuration Page JavaScript for SDN IDPS
 */

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadConfig();
    checkHealth();
    loadQuickStats();
    
    // Refresh quick stats every 5 seconds
    setInterval(loadQuickStats, 5000);
});

// Load current configuration
async function loadConfig() {
    try {
        const config = await apiGet('/config');
        
        document.getElementById('detection_min_packets').value = config.detection_min_packets || 10;
        document.getElementById('detection_min_duration').value = config.detection_min_duration || 1.0;
        document.getElementById('detection_interval').value = config.detection_interval || 5.0;
        document.getElementById('confidence_threshold').value = config.confidence_threshold || 70;
        document.getElementById('rate_limit_kbps').value = config.rate_limit_kbps || 100;
        document.getElementById('idle_timeout').value = config.idle_timeout || 2;
        
    } catch (error) {
        console.error('Error loading config:', error);
    }
}

// Save configuration
async function saveConfig() {
    const config = {
        detection_min_packets: parseInt(document.getElementById('detection_min_packets').value),
        detection_min_duration: parseFloat(document.getElementById('detection_min_duration').value),
        detection_interval: parseFloat(document.getElementById('detection_interval').value),
        confidence_threshold: parseFloat(document.getElementById('confidence_threshold').value),
        rate_limit_kbps: parseInt(document.getElementById('rate_limit_kbps').value)
    };
    
    // Validate
    if (config.detection_min_packets < 1) {
        showToast('Minimum packets must be at least 1', 'warning');
        return;
    }
    if (config.confidence_threshold < 1 || config.confidence_threshold > 100) {
        showToast('Confidence threshold must be between 1 and 100', 'warning');
        return;
    }
    if (config.rate_limit_kbps < 1) {
        showToast('Rate limit must be at least 1 kbps', 'warning');
        return;
    }
    
    try {
        const result = await apiPut('/config', config);
        showToast('Configuration saved successfully', 'success');
        console.log('Config updated:', result);
    } catch (error) {
        console.error('Error saving config:', error);
    }
}

// Check system health
async function checkHealth() {
    try {
        const health = await apiGet('/health');
        
        // Update controller status
        const controllerStatus = document.getElementById('status-controller');
        if (health.controller_available) {
            controllerStatus.className = 'badge bg-success';
            controllerStatus.textContent = 'Online';
        } else {
            controllerStatus.className = 'badge bg-danger';
            controllerStatus.textContent = 'Offline';
        }
        
        // Update model status
        const modelStatus = document.getElementById('status-model');
        if (health.model_loaded) {
            modelStatus.className = 'badge bg-success';
            modelStatus.textContent = 'Loaded';
        } else {
            modelStatus.className = 'badge bg-danger';
            modelStatus.textContent = 'Not Loaded';
        }
        
        // Update WebSocket status
        const wsStatus = document.getElementById('status-websocket');
        if (socket && socket.connected) {
            wsStatus.className = 'badge bg-success';
            wsStatus.textContent = 'Connected';
        } else {
            wsStatus.className = 'badge bg-danger';
            wsStatus.textContent = 'Disconnected';
        }
        
        showToast('Health check completed', 'info');
        
    } catch (error) {
        console.error('Error checking health:', error);
        
        document.getElementById('status-controller').className = 'badge bg-danger';
        document.getElementById('status-controller').textContent = 'Error';
    }
}

// Load quick stats
async function loadQuickStats() {
    try {
        const stats = await apiGet('/stats');
        
        document.getElementById('quick-flows').textContent = stats.total_flows || 0;
        document.getElementById('quick-blocked').textContent = stats.blocked_flows || 0;
        document.getElementById('quick-attacks').textContent = stats.detection_stats?.detected || 0;
        
    } catch (error) {
        console.error('Error loading quick stats:', error);
    }
}

// Handle stats update from WebSocket
function handleStatsUpdate(data) {
    document.getElementById('quick-flows').textContent = data.total_flows || 0;
    document.getElementById('quick-blocked').textContent = data.blocked_flows || 0;
    document.getElementById('quick-attacks').textContent = data.detection_stats?.detected || 0;
}
