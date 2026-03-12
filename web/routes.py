from flask import Blueprint, jsonify, request
try:
    from web.app import get_controller
except ImportError:
    from .app import get_controller
import time

api_bp = Blueprint('api', __name__, url_prefix='/api')


@api_bp.route('/stats', methods=['GET'])
def get_stats():
    """Get overall statistics"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        # Copy flows dict để tránh race condition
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
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/flows', methods=['GET'])
def get_flows():
    """Get all active flows"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        flows_list = []
        current_time = time.time()
        
        # Copy flows dict để tránh race condition
        flows_copy = dict(controller.flows)
        blocked_set = set(getattr(controller, 'blocked_flows', set()))
        rate_limited_flows = getattr(controller, 'rate_limited_flows', {})
        rate_limited_keys = set(info.get('flow_key') for info in rate_limited_flows.values())
        
        for flow_key, flow_data in flows_copy.items():
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            duration = current_time - flow_data.get('start_time', current_time)
            pkt_rate = flow_data.get('packet_count', 0) / duration if duration > 0 else 0
            byte_rate = flow_data.get('total_bytes', 0) / duration if duration > 0 else 0

            # Xác định trạng thái chính xác của flow
            is_blocked = flow_key in blocked_set
            is_rate_limited = (flow_key in rate_limited_keys) and not is_blocked
            if is_blocked:
                status = 'blocked'
            elif is_rate_limited:
                status = 'rate_limited'
            else:
                status = 'active'
            
            flows_list.append({
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol_name,
                'protocol_num': protocol,
                'packet_count': flow_data.get('packet_count', 0),
                'total_bytes': flow_data.get('total_bytes', 0),
                'duration': round(duration, 2),
                'pkt_rate': round(pkt_rate, 2),
                'byte_rate': round(byte_rate, 2),
                'is_blocked': is_blocked,
                'is_rate_limited': is_rate_limited,
                'status': status,
                'in_port': flow_data.get('in_port'),
                'start_time': flow_data.get('start_time', 0)
            })
        
        # Sort by packet count descending
        flows_list.sort(key=lambda x: x['packet_count'], reverse=True)
        
        return jsonify({
            'flows': flows_list,
            'count': len(flows_list),
            'timestamp': current_time
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/alerts', methods=['GET'])
def get_alerts():
    """Get attack alerts history"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        # Get alerts from controller (if exists)
        alerts = list(getattr(controller, 'attack_history', []))
        
        return jsonify({
            'alerts': alerts,
            'count': len(alerts),
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/blocked', methods=['GET'])
def get_blocked():
    """Get blocked flows list"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        blocked_list = []
        blocked_info = getattr(controller, 'blocked_flows_info', {})
        
        # Copy set để tránh race condition
        blocked_flows_copy = set(controller.blocked_flows)
        
        for flow_key in blocked_flows_copy:
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            info = blocked_info.get(flow_key, {})
            blocked_list.append({
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol_name,
                'protocol_num': protocol,
                'blocked_at': info.get('blocked_at', 0),
                'reason': info.get('reason', 'Attack detected'),
                'confidence': info.get('confidence', 0)
            })
        
        return jsonify({
            'blocked': blocked_list,
            'count': len(blocked_list),
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/blocked', methods=['POST'])
def add_blocked():
    """Add flow to blocked list"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Data required'}), 400
        
        # Hỗ trợ cả block theo flow (src_ip, dst_ip, protocol) 
        src_ip = data.get('src_ip')
        dst_ip = data.get('dst_ip')
        protocol = data.get('protocol', 6)  # Default TCP
        reason = data.get('reason', 'Manual block')
        
        if not src_ip or not dst_ip:
            return jsonify({'error': 'src_ip and dst_ip required'}), 400
        
        # Convert protocol name to number if needed
        if isinstance(protocol, str):
            protocol = {'TCP': 6, 'UDP': 17, 'ICMP': 1}.get(protocol.upper(), 6)
        
        flow_key = (src_ip, dst_ip, protocol)
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
        
        controller.blocked_flows.add(flow_key)
        
        # Store additional info
        if not hasattr(controller, 'blocked_flows_info'):
            controller.blocked_flows_info = {}
        controller.blocked_flows_info[flow_key] = {
            'blocked_at': time.time(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol,
            'reason': reason,
            'confidence': 100
        }
        
        return jsonify({
            'success': True,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol_name,
            'message': f'Flow {src_ip} -> {dst_ip} ({protocol_name}) has been blocked'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/blocked/remove', methods=['POST'])
def remove_blocked():
    """Remove flow from blocked list"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Data required'}), 400
        
        src_ip = data.get('src_ip')
        dst_ip = data.get('dst_ip')
        protocol = data.get('protocol', 6)
        
        if not src_ip or not dst_ip:
            return jsonify({'error': 'src_ip and dst_ip required'}), 400
        
        # Convert protocol name to number if needed
        if isinstance(protocol, str):
            protocol = {'TCP': 6, 'UDP': 17, 'ICMP': 1}.get(protocol.upper(), 6)
        
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
        
        # Gọi method unblock_flow trong controller để xóa cả flow rule trên switch
        if hasattr(controller, 'unblock_flow'):
            success = controller.unblock_flow(src_ip, dst_ip, protocol)
            if success:
                return jsonify({
                    'success': True,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': protocol_name,
                    'message': f'Flow {src_ip} -> {dst_ip} ({protocol_name}) has been unblocked'
                })
            else:
                return jsonify({'error': f'Failed to unblock flow {src_ip} -> {dst_ip} ({protocol_name})'}), 500
        else:
            # Fallback: chỉ xóa từ memory (không khuyến khích)
            flow_key = (src_ip, dst_ip, protocol)
            if flow_key in controller.blocked_flows:
                controller.blocked_flows.discard(flow_key)
                if hasattr(controller, 'blocked_flows_info') and flow_key in controller.blocked_flows_info:
                    del controller.blocked_flows_info[flow_key]
                return jsonify({
                    'success': True,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': protocol_name,
                    'message': f'Flow {src_ip} -> {dst_ip} ({protocol_name}) has been unblocked (memory only)'
                })
            else:
                return jsonify({'error': f'Flow {src_ip} -> {dst_ip} ({protocol_name}) not found in blocked list'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/ratelimit', methods=['GET'])
def get_ratelimited():
    """Get rate limited flows list"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        rate_limited_list = []
        rate_limited_flows = getattr(controller, 'rate_limited_flows', {})
        attacker_ips = getattr(controller, 'attacker_ips', {})
        
        for meter_id, flow_info in rate_limited_flows.items():
            flow_key = flow_info.get('flow_key', (None, None, None))
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            rate_limited_list.append({
                'meter_id': meter_id,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol_name,
                'protocol_num': protocol,
                'dpid': flow_info.get('dpid', 'N/A'),
                'detected_at': flow_info.get('detected_at', 0),
                'confidence': flow_info.get('confidence', 0),
                'is_known_attacker': src_ip in attacker_ips
            })
        
        return jsonify({
            'rate_limited': rate_limited_list,
            'count': len(rate_limited_list),
            'known_attackers_count': len(attacker_ips),
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/ratelimit/remove', methods=['POST'])
def remove_ratelimit():
    """Remove rate limit from a flow"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        data = request.get_json()
        if not data:
            return jsonify({'error': 'Data required'}), 400
        
        meter_id = data.get('meter_id')
        src_ip = data.get('src_ip')
        dst_ip = data.get('dst_ip')
        protocol = data.get('protocol', 6)
        
        if meter_id is None:
            return jsonify({'error': 'meter_id required'}), 400
        
        # Convert protocol name to number if needed
        if isinstance(protocol, str):
            protocol = {'TCP': 6, 'UDP': 17, 'ICMP': 1}.get(protocol.upper(), 6)
        
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
        
        # Call method in controller to remove rate limit
        if hasattr(controller, 'remove_rate_limit'):
            success = controller.remove_rate_limit(meter_id)
            if success:
                return jsonify({
                    'success': True,
                    'meter_id': meter_id,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': protocol_name,
                    'message': f'Rate limit removed for flow {src_ip} → {dst_ip} ({protocol_name})'
                })
            else:
                return jsonify({'error': f'Failed to remove rate limit for meter_id {meter_id}'}), 500
        else:
            # Fallback: chỉ xóa từ memory
            rate_limited_flows = getattr(controller, 'rate_limited_flows', {})
            if meter_id in rate_limited_flows:
                del rate_limited_flows[meter_id]
                return jsonify({
                    'success': True,
                    'meter_id': meter_id,
                    'message': f'Rate limit removed from memory (meter_id: {meter_id})'
                })
            else:
                return jsonify({'error': f'Meter ID {meter_id} not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/topology', methods=['GET'])
def get_topology():
    """Get network topology using Ryu topology discovery"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        # Sử dụng method get_topology_data từ controller
        if hasattr(controller, 'get_topology_data'):
            return jsonify(controller.get_topology_data())
        
        # Fallback nếu chưa có topology data
        return jsonify({
            'nodes': [],
            'edges': [],
            'switches': 0,
            'hosts': 0,
            'links': 0,
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ==================== VICTIM / BLACKLIST ====================


@api_bp.route('/victim', methods=['GET'])
@api_bp.route('/whitelist', methods=['GET'])  # Giữ endpoint cũ để tương thích
def get_whitelist():
    """Get victim list (with TTL remaining)"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503

        victims = []
        current_time = time.time()
        victim_ips = getattr(controller, 'victim_ips', {})

        # Copy to avoid race condition
        for ip, expires_at in dict(victim_ips).items():
            ttl = max(0, expires_at - current_time)
            victims.append({
                'ip': ip,
                'expires_at': expires_at,
                'ttl_remaining': ttl
            })

        # Sort soonest to expire first
        victims.sort(key=lambda x: x['expires_at'])

        return jsonify({
            'victims': victims,
            'whitelist': victims,  # Giữ key cũ để tương thích
            'count': len(victims),
            'timestamp': current_time
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/victim/remove', methods=['POST'])
@api_bp.route('/whitelist/remove', methods=['POST'])  # Giữ endpoint cũ để tương thích
def remove_whitelist():
    """Remove IP from victim list"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503

        data = request.get_json()
        ip = (data or {}).get('ip')
        if not ip:
            return jsonify({'error': 'ip required'}), 400

        victim_ips = getattr(controller, 'victim_ips', {})
        if ip in victim_ips:
            del victim_ips[ip]
            return jsonify({'success': True, 'message': f'{ip} removed from victim list'})
        return jsonify({'error': f'{ip} not found in victim list'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/blacklist', methods=['GET'])
def get_blacklist():
    """Get attacker blacklist"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503

        attacker_ips = getattr(controller, 'attacker_ips', {})
        blacklist = []
        for ip, added_at in dict(attacker_ips).items():
            blacklist.append({
                'ip': ip,
                'added_at': added_at
            })

        blacklist.sort(key=lambda x: x['added_at'], reverse=True)

        return jsonify({
            'blacklist': blacklist,
            'count': len(blacklist),
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/blacklist/remove', methods=['POST'])
def remove_blacklist():
    """Remove IP from attacker blacklist"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503

        data = request.get_json()
        ip = (data or {}).get('ip')
        if not ip:
            return jsonify({'error': 'ip required'}), 400

        attacker_ips = getattr(controller, 'attacker_ips', {})
        if ip in attacker_ips:
            del attacker_ips[ip]
            return jsonify({'success': True, 'message': f'{ip} removed from blacklist'})
        return jsonify({'error': f'{ip} not found in blacklist'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/topology/reset', methods=['POST'])
def reset_topology():
    """Reset all topology data"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        if hasattr(controller, 'reset_topology'):
            controller.reset_topology()
            return jsonify({
                'success': True,
                'message': 'Topology data has been reset'
            })
        
        return jsonify({'error': 'Reset not available'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/config', methods=['GET'])
def get_config():
    """Get current configuration"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        # Get configurable values
        config = {
            'detection_min_packets': getattr(controller, 'detection_min_packets', 10),
            'detection_min_duration': getattr(controller, 'detection_min_duration', 1.0),
            'detection_interval': getattr(controller, 'detection_interval', 5.0),
            'rate_limit_kbps': getattr(controller, 'rate_limit_kbps', 100),
            'confidence_threshold': getattr(controller, 'confidence_threshold', 70),
            'idle_timeout': getattr(controller, 'idle_timeout_for_stats', 2)
        }
        
        return jsonify(config)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/config', methods=['PUT'])
def update_config():
    """Update configuration"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        updated = {}
        
        if 'detection_min_packets' in data:
            controller.detection_min_packets = int(data['detection_min_packets'])
            updated['detection_min_packets'] = controller.detection_min_packets
        
        if 'detection_min_duration' in data:
            controller.detection_min_duration = float(data['detection_min_duration'])
            updated['detection_min_duration'] = controller.detection_min_duration
        
        if 'detection_interval' in data:
            controller.detection_interval = float(data['detection_interval'])
            updated['detection_interval'] = controller.detection_interval
        
        if 'rate_limit_kbps' in data:
            controller.rate_limit_kbps = int(data['rate_limit_kbps'])
            updated['rate_limit_kbps'] = controller.rate_limit_kbps
        
        if 'confidence_threshold' in data:
            controller.confidence_threshold = float(data['confidence_threshold'])
            updated['confidence_threshold'] = controller.confidence_threshold
        
        return jsonify({
            'success': True,
            'updated': updated,
            'message': 'Configuration updated successfully'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    try:
        controller = get_controller()
        return jsonify({
            'status': 'healthy',
            'controller_available': controller is not None,
            'model_loaded': controller.model is not None if controller else False,
            'timestamp': time.time()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/metrics', methods=['GET'])
def get_metrics():
    """Get control-plane metrics (CPU, RAM, messages/sec, timing)"""
    try:
        controller = get_controller()
        if not controller:
            return jsonify({'error': 'Controller not available'}), 503
        
        # Gọi method get_control_plane_metrics từ controller
        if hasattr(controller, 'get_control_plane_metrics'):
            metrics = controller.get_control_plane_metrics()
            return jsonify(metrics)
        
        # Fallback nếu chưa có method
        return jsonify({
            'cpu_percent': 0,
            'memory_mb': 0,
            'messages_sent': 0,
            'messages_received': 0,
            'messages_per_second': 0,
            'uptime_seconds': 0,
            'timing': {
                'avg_detection_time_ms': 0,
                'avg_response_time_ms': 0,
                'min_detection_time_ms': 0,
                'max_detection_time_ms': 0,
                'min_response_time_ms': 0,
                'max_response_time_ms': 0,
                'total_detections': 0,
                'total_blocks': 0,
            }
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500
