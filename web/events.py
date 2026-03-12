from flask_socketio import emit
try:
    from web.app import get_controller
except ImportError:
    from .app import get_controller
import time
import threading

# Background task for periodic stats update
stats_thread = None
stats_running = False


def register_events(socketio):
    """Register all WebSocket event handlers"""
    
    @socketio.on('connect')
    def handle_connect():
        """Handle client connection"""
        print('[WebSocket] Client connected')
        # Send initial stats
        emit_stats_update()
    
    @socketio.on('disconnect')
    def handle_disconnect():
        """Handle client disconnection"""
        print('[WebSocket] Client disconnected')
    
    @socketio.on('request_stats')
    def handle_request_stats():
        """Handle stats request from client"""
        emit_stats_update()
    
    @socketio.on('request_flows')
    def handle_request_flows():
        """Handle flows request from client"""
        emit_flows_update()
    
    @socketio.on('request_alerts')
    def handle_request_alerts():
        """Handle alerts request from client"""
        emit_alerts_update()
    
    @socketio.on('request_metrics')
    def handle_request_metrics():
        """Handle metrics request from client"""
        emit_metrics_update()
    
    # Start background stats broadcaster
    start_stats_broadcaster(socketio)


def emit_stats_update():
    """Emit current stats to requesting client"""
    try:
        controller = get_controller()
        if not controller:
            emit('stats_update', {'error': 'Controller not available'})
            return
        
        # Copy để tránh race condition
        flows_copy = dict(controller.flows)
        total_flows = len(flows_copy)
        total_packets = sum(f.get('packet_count', 0) for f in flows_copy.values())
        total_bytes = sum(f.get('total_bytes', 0) for f in flows_copy.values())
        
        stats = {
            'total_flows': total_flows,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'total_switches': len(controller.datapaths),
            'blocked_flows': len(controller.blocked_flows),
            'detection_stats': controller.early_detection_stats.copy(),
            'timestamp': time.time()
        }
        emit('stats_update', stats)
    except Exception as e:
        emit('stats_update', {'error': str(e)})


def emit_flows_update():
    """Emit current flows to requesting client"""
    try:
        controller = get_controller()
        if not controller:
            emit('flows_update', {'error': 'Controller not available'})
            return
        
        flows_list = []
        current_time = time.time()
        
        # Copy để tránh race condition
        flows_copy = dict(controller.flows)
        
        for flow_key, flow_data in flows_copy.items():
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            duration = current_time - flow_data.get('start_time', current_time)
            
            flows_list.append({
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol_name,
                'packet_count': flow_data.get('packet_count', 0),
                'total_bytes': flow_data.get('total_bytes', 0),
                'duration': round(duration, 2),
                'is_blocked': flow_data.get('is_blocked', False)
            })
        
        flows_list.sort(key=lambda x: x['packet_count'], reverse=True)
        
        emit('flows_update', {
            'flows': flows_list,
            'count': len(flows_list),
            'timestamp': current_time
        })
    except Exception as e:
        emit('flows_update', {'error': str(e)})


def emit_alerts_update():
    """Emit alerts to requesting client"""
    try:
        controller = get_controller()
        if not controller:
            emit('alerts_update', {'error': 'Controller not available'})
            return
        
        # Copy để tránh race condition
        alerts = list(getattr(controller, 'attack_history', []))
        
        emit('alerts_update', {
            'alerts': alerts,
            'count': len(alerts),
            'timestamp': time.time()
        })
    except Exception as e:
        emit('alerts_update', {'error': str(e)})


def emit_metrics_update():
    """Emit control-plane metrics to requesting client"""
    try:
        controller = get_controller()
        if not controller:
            emit('metrics_update', {'error': 'Controller not available'})
            return
        
        # Get metrics từ controller
        if hasattr(controller, 'get_control_plane_metrics'):
            metrics = controller.get_control_plane_metrics()
        else:
            metrics = {
                'cpu_percent': 0,
                'memory_mb': 0,
                'messages_sent': 0,
                'messages_received': 0,
                'messages_per_second': 0,
                'uptime_seconds': 0,
                'timing': {
                    'avg_detection_time_ms': 0,
                    'avg_response_time_ms': 0,
                    'total_detections': 0,
                    'total_blocks': 0,
                }
            }
        
        emit('metrics_update', metrics)
    except Exception as e:
        emit('metrics_update', {'error': str(e)})


def start_stats_broadcaster(socketio):
    """Start background thread for periodic stats broadcast"""
    global stats_thread, stats_running
    
    def broadcast_stats():
        global stats_running
        stats_running = True
        while stats_running:
            time.sleep(5)  # Broadcast every 5 seconds
            try:
                controller = get_controller()
                if controller:
                    # Copy để tránh race condition
                    flows_copy = dict(controller.flows)
                    total_flows = len(flows_copy)
                    total_packets = sum(f.get('packet_count', 0) for f in flows_copy.values())
                    total_bytes = sum(f.get('total_bytes', 0) for f in flows_copy.values())
                    
                    stats = {
                        'total_flows': total_flows,
                        'total_packets': total_packets,
                        'total_bytes': total_bytes,
                        'total_switches': len(controller.datapaths),
                        'blocked_flows': len(controller.blocked_flows),
                        'detection_stats': controller.early_detection_stats.copy(),
                        'timestamp': time.time()
                    }
                    socketio.emit('stats_update', stats)
                    
                    # Broadcast control-plane metrics
                    if hasattr(controller, 'get_control_plane_metrics'):
                        metrics = controller.get_control_plane_metrics()
                        socketio.emit('metrics_update', metrics)
            except Exception as e:
                print(f"[WebSocket] Error broadcasting stats: {e}")
    
    stats_thread = threading.Thread(target=broadcast_stats, daemon=True)
    stats_thread.start()


def broadcast_attack_detected(socketio, attack_info):
    """
    Broadcast attack detection event to all clients
    Called from controller when attack is detected
    """
    socketio.emit('attack_detected', attack_info)


def broadcast_new_flow(socketio, flow_info):
    """
    Broadcast new flow event to all clients
    Called from controller when new flow is created
    """
    socketio.emit('new_flow', flow_info)


def broadcast_flow_removed(socketio, flow_info):
    """
    Broadcast flow removed event to all clients
    Called from controller when flow is removed
    """
    socketio.emit('flow_removed', flow_info)
