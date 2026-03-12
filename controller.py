"""
SDN IDPS Controller
===================
Main Ryu Application với OpenFlow event handlers.
Sử dụng Mixin pattern để tách logic thành các module riêng biệt.
"""

import sys
import os

# Thêm thư mục project vào Python path để import module 'web' và 'idps'
try:
    PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
except NameError:
    PROJECT_DIR = os.getcwd()

# Fallback: nếu không có thư mục 'web' ở PROJECT_DIR, thử tìm
if not os.path.isdir(os.path.join(PROJECT_DIR, 'web')):
    if os.path.isdir(os.path.join(os.getcwd(), 'web')):
        PROJECT_DIR = os.getcwd()

if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

# Cấu hình logging - giảm log verbose từ Ryu
import logging
logging.getLogger('ryu.base.app_manager').setLevel(logging.WARNING)
logging.getLogger('ryu.controller.controller').setLevel(logging.WARNING)
logging.getLogger('ryu.topology').setLevel(logging.WARNING)
logging.getLogger('eventlet.wsgi.server').setLevel(logging.WARNING)

# Ryu imports
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, ether_types
from ryu.lib import hub
from ryu.topology import event as topo_event

# Standard library imports
import time
import threading
from operator import attrgetter

# Import IDPS modules
from idps.config import (
    IDLE_TIMEOUT_FOR_STATS,
    DEFAULT_FLOW_PRIORITY,
    ATTACK_BLOCK_PRIORITY,
    MODEL_PATH,
    RATE_LIMIT_KBPS,
    DETECTION_MIN_PACKETS,
    DETECTION_MIN_DURATION,
    DETECTION_INTERVAL,
    CLASS_LABELS,
    VICTIM_WHITELIST_TTL,
    MAX_ATTACK_HISTORY,
)
from idps.model_loader import load_model
from idps.detection import DetectionMixin
from idps.mitigation import MitigationMixin
from idps.topology import TopologyMixin


class SDN_IDPS(DetectionMixin, MitigationMixin, TopologyMixin, app_manager.RyuApp):
    """
    SDN Intrusion Detection and Prevention System.
    Kế thừa từ các Mixin classes để tách logic thành các module riêng biệt.
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SDN_IDPS, self).__init__(*args, **kwargs)
        
        # ==================== FLOW MANAGEMENT ====================
        self.mac_to_port = {}
        self.flows = {} 
        self.datapaths = {}
        self.active_flows_per_switch = {}  
        self.last_analysis_time = {}  # {flow_key: timestamp}
        
        # ==================== DETECTION STATE ====================
        self.early_detection_stats = {'analyzed': 0, 'detected': 0, 'blocked': 0, 'rate_limited': 0} 
        self.blocked_flows = set()  # Block theo flow key (src_ip, dst_ip, protocol)
        self.blocked_flows_info = {}  # Thông tin chi tiết về flow bị chặn
        self.meter_id_counter = 1  # Counter cho meter ID
        self.rate_limited_flows = {}  # {meter_id: {'flow_key': ..., 'datapath': ..., 'dpid': ...}}
        
        # Attacker/Victim tracking
        self.attacker_ips = {}  # {attacker_ip: timestamp_phát_hiện_lần_đầu}
        self.victim_ips = {}  # {victim_ip: timestamp_hết_hạn}
        self.victim_ttl = VICTIM_WHITELIST_TTL
        self.victim_whitelist_ttl = self.victim_ttl  # Alias để tương thích ngược
        
        # Attack history for web dashboard
        self.attack_history = []
        self.max_attack_history = MAX_ATTACK_HISTORY
        self.attack_id_counter = 1
        
        # ==================== CONFIGURABLE PARAMETERS ====================
        self.detection_min_packets = DETECTION_MIN_PACKETS
        self.detection_min_duration = DETECTION_MIN_DURATION
        self.detection_interval = DETECTION_INTERVAL
        self.rate_limit_kbps = RATE_LIMIT_KBPS
        self.confidence_threshold = 70  # Ngưỡng tin cậy (%)
        self.idle_timeout_for_stats = IDLE_TIMEOUT_FOR_STATS
        self.class_labels = CLASS_LABELS
        
        # ==================== WEB DASHBOARD ====================
        self.flask_app = None
        self.socketio = None
        self.web_thread = None
        
        # ==================== TOPOLOGY DATA ====================
        self.topology_switches = {}  # {dpid: switch_info}
        self.topology_links = []     # [{src_dpid, src_port, dst_dpid, dst_port}]
        self.topology_hosts = {}     # {mac: host_info}

        # ==================== CONTROL-PLANE METRICS ====================
        self.metrics = {
            'messages_sent': 0,           # Tổng số OpenFlow messages đã gửi
            'messages_received': 0,       # Tổng số messages đã nhận
            'last_messages_sent': 0,      # Messages sent trong window trước
            'last_messages_received': 0,  # Messages received trong window trước
            'messages_per_second': 0,     # Messages/second hiện tại
            'start_time': time.time(),    # Thời điểm bắt đầu controller
            'last_metrics_update': time.time(),
        }
        
        # Timing metrics cho detection và response
        self.timing_metrics = {
            'avg_detection_time': 0,      # Thời gian trung bình từ flow bắt đầu → phát hiện
            'avg_response_time': 0,       # Thời gian trung bình từ phát hiện → block hoàn toàn
            'min_detection_time': float('inf'),
            'max_detection_time': 0,
            'min_response_time': float('inf'),
            'max_response_time': 0,
            'detection_times': [],        # Danh sách các detection times gần đây
            'response_times': [],         # Danh sách các response times gần đây
            'total_detections': 0,
            'total_blocks': 0,
        }

        # ==================== ML MODEL ====================
        self.model = load_model(MODEL_PATH, self.logger)
        
        # ==================== START SERVICES ====================
        self.monitor_thread = hub.spawn(self._monitor)
        self._start_web_dashboard()
    
    # ==================== WEB DASHBOARD ====================
    
    def _start_web_dashboard(self):
        """Khởi động Flask web server trong thread riêng"""
        try:
            import importlib.util
            
            controller_dir = os.path.dirname(os.path.abspath(__file__))
            web_app_path = os.path.join(controller_dir, 'web', 'app.py')
            
            self.logger.info(f"[WEB] Controller dir: {controller_dir}")
            self.logger.info(f"[WEB] Web app path: {web_app_path}")
            self.logger.info(f"[WEB] File exists: {os.path.isfile(web_app_path)}")
            
            if controller_dir not in sys.path:
                sys.path.insert(0, controller_dir)
            
            spec = importlib.util.spec_from_file_location("web.app", web_app_path)
            web_app_module = importlib.util.module_from_spec(spec)
            sys.modules['web.app'] = web_app_module
            spec.loader.exec_module(web_app_module)
            
            create_app = web_app_module.create_app
            run_server = web_app_module.run_server
            
            self.flask_app, self.socketio = create_app(controller=self)
            
            def run_flask():
                self.logger.info("🌐 Khởi động Web Dashboard tại http://0.0.0.0:5000")
                run_server(host='0.0.0.0', port=5000)
            
            self.web_thread = threading.Thread(target=run_flask, daemon=True)
            self.web_thread.start()
            self.logger.info("✅ Web Dashboard đã khởi động!")
        except Exception as e:
            import traceback
            self.logger.error(f"❌ Không thể khởi động Web Dashboard: {str(e)}")
            self.logger.error(f"[WEB] Traceback: {traceback.format_exc()}")
    
    def _emit_attack_event(self, attack_info):
        """Gửi sự kiện tấn công đến web clients"""
        try:
            if self.socketio:
                self.socketio.emit('attack_detected', attack_info)
        except Exception as e:
            self.logger.debug(f"Không thể emit attack event: {str(e)}")
    
    def _add_attack_to_history(self, src_ip, dst_ip, protocol, confidence, action='rate_limited', detection_time_ms=None, response_time_ms=None):
        """Thêm attack vào lịch sử với thông tin chi tiết"""
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
        
        # Tạo message dựa trên action
        if action == 'rate_limited':
            message = f"🚨 Phát hiện tấn công {protocol_name} từ {src_ip} → {dst_ip} | Hành động: RATE LIMIT ({self.rate_limit_kbps} kbps)"
        elif action == 'blocked':
            message = f"🚫 Đã CHẶN flow {src_ip} → {dst_ip} ({protocol_name}) do vượt quá rate limit"
        else:
            message = f"⚠️ Flow {src_ip} → {dst_ip} ({protocol_name}) - Action: {action}"
        
        attack_info = {
            'id': self.attack_id_counter,
            'timestamp': time.time(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol_name,
            'confidence': round(confidence, 2),
            'action': action,
            'message': message,
            'detection_time_ms': round(detection_time_ms, 3) if detection_time_ms else None,
            'response_time_ms': round(response_time_ms, 3) if response_time_ms else None,
        }
        
        self.attack_id_counter += 1
        self.attack_history.append(attack_info)
        
        # Giới hạn lịch sử
        if len(self.attack_history) > self.max_attack_history:
            self.attack_history = self.attack_history[-self.max_attack_history:]
        
        self._emit_attack_event(attack_info)
        return attack_info

    # ==================== MONITOR THREAD ====================

    def _monitor(self):
        """Thread monitor chính - thu thập stats và phân tích flows"""
        while True:
            for dp in list(self.datapaths.values()):
                self._request_stats(dp)
            
            self._analyze_active_flows()
            
            # Update control-plane metrics
            self._update_metrics()
            
            hub.sleep(7)

    def _request_stats(self, datapath):
        """Gửi yêu cầu thống kê đến switch"""
        self.logger.debug('Gửi yêu cầu thống kê đến switch: %016x', datapath.id)
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        
        req_flow = parser.OFPFlowStatsRequest(datapath)
        self._send_msg_with_tracking(datapath, req_flow)
        
        req_port = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        self._send_msg_with_tracking(datapath, req_port)
        
        req_meter = parser.OFPMeterStatsRequest(datapath, 0, ofproto.OFPM_ALL)
        self._send_msg_with_tracking(datapath, req_meter)

    # ==================== OPENFLOW EVENT HANDLERS ====================

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        """Xử lý khi switch kết nối/ngắt kết nối"""
        datapath = ev.datapath
        dpid = datapath.id
        if ev.state == MAIN_DISPATCHER:
            if dpid not in self.datapaths:
                self.logger.info(f'[SWITCH] Switch {dpid} đã kết nối')
                self.datapaths[dpid] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if dpid in self.datapaths:
                self.logger.info(f'[SWITCH] Switch {dpid} đã ngắt kết nối')
                del self.datapaths[dpid]
                self._cleanup_switch_topology(dpid)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Cài đặt table-miss flow entry khi switch kết nối"""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        """Xử lý Packet-In event"""
        self.metrics['messages_received'] += 1
        
        if not self.model:
            self.logger.warning("IDPS: Model chưa tải, bỏ qua xử lý PacketIn")
            return

        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if not eth or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst_mac = eth.dst
        src_mac = eth.src
        dpid = format(datapath.id, "d").zfill(16)
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src_mac] = in_port
        out_port = self.mac_to_port[dpid].get(dst_mac, ofproto.OFPP_FLOOD)
        actions_packet_out = [parser.OFPActionOutput(out_port)]

        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        if ipv4_pkt: 
            src_ip = ipv4_pkt.src
            dst_ip = ipv4_pkt.dst
            protocol = ipv4_pkt.proto
            packet_length = msg.total_len

            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)

            if protocol == 6 or protocol == 17 or protocol == 1:
                flow_key = self.get_flow_key(src_ip, dst_ip, protocol)
                now = time.time()
                # Truyền thêm datapath.id để mỗi flow biết mình thuộc switch nào
                self.update_flow(flow_key, now, packet_length, tcp_pkt, ipv4_pkt, in_port, datapath.id)

                dpid_num = datapath.id
                self.active_flows_per_switch.setdefault(dpid_num, 0)
                self.active_flows_per_switch[dpid_num] += 1

                match_fields_dict = {'eth_type': ether_types.ETH_TYPE_IP, 'ipv4_src': src_ip, 'ipv4_dst': dst_ip, 'ip_proto': protocol}
                match_for_flow_rule = parser.OFPMatch(**match_fields_dict)

                self.add_flow(datapath, DEFAULT_FLOW_PRIORITY, match_for_flow_rule, actions_packet_out,
                                msg.buffer_id if msg.buffer_id != ofproto.OFP_NO_BUFFER else None,
                                idle_timeout=self.idle_timeout_for_stats, 
                                flags=ofproto.OFPFF_SEND_FLOW_REM)  
        
        data_to_send = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out_message = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                          in_port=in_port, actions=actions_packet_out, data=data_to_send)
        self._send_msg_with_tracking(datapath, out_message)

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed_handler(self, ev):
        """Xử lý khi flow bị xóa"""
        msg = ev.msg
        datapath = msg.datapath
        match_fields = msg.match
        src_ip = match_fields.get('ipv4_src')
        dst_ip = match_fields.get('ipv4_dst')
        protocol = match_fields.get('ip_proto')
        if not (src_ip and dst_ip and protocol is not None):
            return

        flow_key_reconstructed = self.get_flow_key(src_ip, dst_ip, protocol)
        if flow_key_reconstructed in self.flows:
            del self.flows[flow_key_reconstructed]
        dpid_num = datapath.id
        if dpid_num in self.active_flows_per_switch and self.active_flows_per_switch[dpid_num] > 0:
            self.active_flows_per_switch[dpid_num] -= 1

    # ==================== STATS REPLY HANDLERS ====================

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """Xử lý Flow Stats Reply"""
        self.metrics['messages_received'] += 1
        body = ev.msg.body
        flow_groups = {}
        
        for stat in [flow for flow in body if flow.priority == 1]:
            src_ip = stat.match.get('ipv4_src')
            dst_ip = stat.match.get('ipv4_dst')
            protocol = stat.match.get('ip_proto')
            
            if src_ip and dst_ip and protocol is not None:
                group_key = (src_ip, dst_ip, protocol)
                
                if group_key not in flow_groups:
                    flow_groups[group_key] = {
                        'src_ip': src_ip,
                        'dst_ip': dst_ip,
                        'protocol': protocol,
                        'total_packets': 0,
                        'total_bytes': 0,
                        'flow_count': 0,
                        'ports': set()  
                    }
                
                flow_groups[group_key]['total_packets'] += stat.packet_count
                flow_groups[group_key]['total_bytes'] += stat.byte_count
                flow_groups[group_key]['flow_count'] += 1
                
                in_port = stat.match.get('in_port')
                if in_port is not None:
                    flow_groups[group_key]['ports'].add(in_port)
        
        if flow_groups:
            self.logger.info('=== FLOW STATISTICS (GROUPED BY SRC/DST IP) ===')
            self.logger.info('datapath         src_ip          dst_ip          protocol  flows  packets    bytes    ports')
            self.logger.info('---------------- --------------- --------------- --------  -----  --------  --------  -----')
            
            sorted_groups = sorted(flow_groups.items(), 
                                 key=lambda x: x[1]['total_packets'], reverse=True)
            
            for group_key, group_data in sorted_groups:
                src_ip, dst_ip, protocol = group_key
                protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO{protocol}')
                ports_str = ','.join(map(str, sorted(group_data['ports']))) if group_data['ports'] else 'N/A'
                
                self.logger.info('%016x %15s %15s %8s %6d %8d %8d  %s',
                                ev.msg.datapath.id,
                                src_ip, dst_ip, protocol_name,
                                group_data['flow_count'],
                                group_data['total_packets'],
                                group_data['total_bytes'],
                                ports_str)
            
            total_groups = len(flow_groups)
            total_flows = sum(g['flow_count'] for g in flow_groups.values())
            total_packets = sum(g['total_packets'] for g in flow_groups.values())
            total_bytes = sum(g['total_bytes'] for g in flow_groups.values())
            
            self.logger.info('=== SUMMARY ===')
            self.logger.info('Total IP groups: %d, Total flows: %d, Total packets: %d, Total bytes: %d',
                            total_groups, total_flows, total_packets, total_bytes)
        else:
            self.logger.info('No IP flows found in flow statistics')

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def _port_stats_reply_handler(self, ev):
        """Xử lý Port Stats Reply"""
        self.metrics['messages_received'] += 1
        body = ev.msg.body

        self.logger.info('datapath         port     '
                        'rx-pkts    rx-bytes   '
                        'tx-pkts    tx-bytes   ')
        self.logger.info('---------------- -------- '
                        '---------- ---------- '
                        '---------- ---------- ')
        for stat in sorted(body, key=attrgetter('port_no')):
            self.logger.info('%016x %8x %10d %10d %10d %10d',
                            ev.msg.datapath.id, stat.port_no,
                            stat.rx_packets, stat.rx_bytes,
                            stat.tx_packets, stat.tx_bytes)

    @set_ev_cls(ofp_event.EventOFPMeterStatsReply, MAIN_DISPATCHER)
    def _meter_stats_reply_handler(self, ev):
        """Xử lý meter stats - nếu có traffic bị drop thì block hoàn toàn"""
        self.metrics['messages_received'] += 1
        body = ev.msg.body
        datapath = ev.msg.datapath
        
        meters_to_remove = []
        
        for stat in body:
            meter_id = stat.meter_id
            
            if meter_id not in self.rate_limited_flows:
                continue
            
            for band_stat in stat.band_stats:
                if band_stat.byte_band_count > 0:
                    flow_info = self.rate_limited_flows[meter_id]
                    flow_key = flow_info['flow_key']
                    
                    src_ip, dst_ip, protocol = flow_key
                    protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
                    
                    self.logger.warning(f"🚨 Flow ({src_ip}, {dst_ip}, {protocol_name}) vượt rate limit! Dropped: {band_stat.byte_band_count} bytes → BLOCK hoàn toàn")
                    
                    self._block_flow_completely(flow_info, datapath)
                    # Sau khi block hoàn toàn, xóa luôn meter + flow rate-limit để tránh dư thừa
                    if hasattr(self, '_cleanup_rate_limit_after_block'):
                        self._cleanup_rate_limit_after_block(meter_id, flow_info)
                    meters_to_remove.append(meter_id)
                    break
        
        for meter_id in meters_to_remove:
            if meter_id in self.rate_limited_flows:
                del self.rate_limited_flows[meter_id]

    # ==================== TOPOLOGY EVENT HANDLERS ====================

    @set_ev_cls(topo_event.EventSwitchEnter)
    def _switch_enter_handler(self, ev):
        """Xử lý khi switch mới kết nối (topology)"""
        self.handle_switch_enter(ev.switch)

    @set_ev_cls(topo_event.EventSwitchLeave)
    def _switch_leave_handler(self, ev):
        """Xử lý khi switch ngắt kết nối (topology)"""
        self.handle_switch_leave(ev.switch.dp.id)

    @set_ev_cls(topo_event.EventLinkAdd)
    def _link_add_handler(self, ev):
        """Xử lý khi link mới được phát hiện"""
        self.handle_link_add(ev.link)

    @set_ev_cls(topo_event.EventLinkDelete)
    def _link_delete_handler(self, ev):
        """Xử lý khi link bị xóa"""
        self.handle_link_delete(ev.link)

    @set_ev_cls(topo_event.EventHostAdd)
    def _host_add_handler(self, ev):
        """Xử lý khi host mới được phát hiện"""
        self.handle_host_add(ev.host)

    # ==================== METRICS HELPERS ====================
    
    def _send_msg_with_tracking(self, datapath, msg):
        """Gửi OpenFlow message và track metrics"""
        datapath.send_msg(msg)
        self.metrics['messages_sent'] += 1
    
    def _update_metrics(self):
        """Cập nhật metrics mỗi chu kỳ"""
        current_time = time.time()
        elapsed = current_time - self.metrics['last_metrics_update']
        
        if elapsed >= 1.0:  # Update mỗi giây
            sent_diff = self.metrics['messages_sent'] - self.metrics['last_messages_sent']
            recv_diff = self.metrics['messages_received'] - self.metrics['last_messages_received']
            
            self.metrics['messages_per_second'] = (sent_diff + recv_diff) / elapsed
            self.metrics['last_messages_sent'] = self.metrics['messages_sent']
            self.metrics['last_messages_received'] = self.metrics['messages_received']
            self.metrics['last_metrics_update'] = current_time
    
    def record_detection_time(self, detection_time_ms):
        """Ghi nhận thời gian phát hiện tấn công"""
        self.timing_metrics['detection_times'].append(detection_time_ms)
        self.timing_metrics['total_detections'] += 1
        
        # Giữ tối đa 100 records gần nhất
        if len(self.timing_metrics['detection_times']) > 100:
            self.timing_metrics['detection_times'] = self.timing_metrics['detection_times'][-100:]
        
        # Cập nhật min/max/avg
        self.timing_metrics['min_detection_time'] = min(self.timing_metrics['min_detection_time'], detection_time_ms)
        self.timing_metrics['max_detection_time'] = max(self.timing_metrics['max_detection_time'], detection_time_ms)
        self.timing_metrics['avg_detection_time'] = sum(self.timing_metrics['detection_times']) / len(self.timing_metrics['detection_times'])
    
    def record_response_time(self, response_time_ms):
        """Ghi nhận thời gian từ phát hiện đến block hoàn toàn"""
        self.timing_metrics['response_times'].append(response_time_ms)
        self.timing_metrics['total_blocks'] += 1
        
        # Giữ tối đa 100 records gần nhất
        if len(self.timing_metrics['response_times']) > 100:
            self.timing_metrics['response_times'] = self.timing_metrics['response_times'][-100:]
        
        # Cập nhật min/max/avg
        self.timing_metrics['min_response_time'] = min(self.timing_metrics['min_response_time'], response_time_ms)
        self.timing_metrics['max_response_time'] = max(self.timing_metrics['max_response_time'], response_time_ms)
        self.timing_metrics['avg_response_time'] = sum(self.timing_metrics['response_times']) / len(self.timing_metrics['response_times'])
    
    def get_control_plane_metrics(self):
        """Lấy các metrics về control-plane overhead"""
        import psutil
        import os
        
        try:
            process = psutil.Process(os.getpid())
            cpu_percent = process.cpu_percent(interval=0.1)
            memory_info = process.memory_info()
            memory_mb = memory_info.rss / (1024 * 1024)  # Convert to MB
        except Exception as e:
            cpu_percent = 0
            memory_mb = 0
            self.logger.debug(f"Cannot get process metrics: {e}")
        
        return {
            'cpu_percent': round(cpu_percent, 2),
            'memory_mb': round(memory_mb, 2),
            'messages_sent': self.metrics['messages_sent'],
            'messages_received': self.metrics['messages_received'],
            'messages_per_second': round(self.metrics['messages_per_second'], 2),
            'uptime_seconds': round(time.time() - self.metrics['start_time'], 2),
            'timing': {
                'avg_detection_time_ms': round(self.timing_metrics['avg_detection_time'], 3),
                'avg_response_time_ms': round(self.timing_metrics['avg_response_time'], 3),
                'min_detection_time_ms': round(self.timing_metrics['min_detection_time'], 3) if self.timing_metrics['min_detection_time'] != float('inf') else 0,
                'max_detection_time_ms': round(self.timing_metrics['max_detection_time'], 3),
                'min_response_time_ms': round(self.timing_metrics['min_response_time'], 3) if self.timing_metrics['min_response_time'] != float('inf') else 0,
                'max_response_time_ms': round(self.timing_metrics['max_response_time'], 3),
                'total_detections': self.timing_metrics['total_detections'],
                'total_blocks': self.timing_metrics['total_blocks'],
            }
        }

    # ==================== FLOW MANAGEMENT ====================

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=0, hard_timeout=0, flags=0):
        """Thêm flow entry vào switch"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod_args = {
            'datapath': datapath, 'priority': priority, 'match': match,
            'instructions': inst, 'idle_timeout': idle_timeout, 
            'hard_timeout': hard_timeout, 'flags': flags 
        }
        if buffer_id and buffer_id != ofproto.OFP_NO_BUFFER:
             mod_args['buffer_id'] = buffer_id
        mod = parser.OFPFlowMod(**mod_args)
        self._send_msg_with_tracking(datapath, mod)

    def get_flow_key(self, src_ip, dst_ip, protocol):
        """Tạo flow key từ IP nguồn, IP đích và protocol"""
        return (src_ip, dst_ip, protocol)

    def get_reverse_flow_key(self, src_ip, dst_ip, protocol):
        """Tạo reverse flow key (đảo nguồn/đích)"""
        return (dst_ip, src_ip, protocol)

    def update_flow(self, flow_key, now, packet_length, tcp_pkt, ipv4_pkt, in_port=None, datapath_id=None):
        """Cập nhật thông tin flow"""
        src_ip, dst_ip, protocol_info = flow_key
        
        flow_stats = self.flows.setdefault(flow_key, {
            'start_time': now, 'last_time': now,
            'packet_times': [],
            'packet_lengths': [],
            'packet_count': 0,
            'total_bytes': 0,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol_info,
            'in_port': in_port,
            'dpid': datapath_id,
            'is_blocked': False,
            'first_packet_time': now,
            'last_packet_time': now,
            'tx_bytes': 0,  
            'rx_bytes': 0,  
            'packet_ins_count': 0,  
        })

        # Cập nhật dpid nếu được truyền vào (đảm bảo flow luôn gắn với đúng switch)
        if datapath_id is not None:
            flow_stats['dpid'] = datapath_id

        flow_stats['last_time'] = now
        flow_stats['last_packet_time'] = now
        flow_stats['packet_times'].append(now)
        flow_stats['packet_lengths'].append(packet_length)
        flow_stats['packet_count'] += 1
        flow_stats['total_bytes'] += packet_length
        flow_stats['packet_ins_count'] += 1

        flow_stats['tx_bytes'] = flow_stats['total_bytes'] // 2
        flow_stats['rx_bytes'] = flow_stats['total_bytes'] - flow_stats['tx_bytes']
