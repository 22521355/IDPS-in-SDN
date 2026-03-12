import time
from ryu.lib.packet import ether_types
from idps.config import ATTACK_BLOCK_PRIORITY


class MitigationMixin:
    """Các method liên quan đến mitigation (rate limit, block, unblock)."""

    def _is_victim(self, ip, current_time=None):
        """Kiểm tra IP có phải là victim còn hiệu lực hay không."""
        if ip not in self.victim_ips:
            return False
        
        if current_time is None:
            current_time = time.time()
        
        expire_time = self.victim_ips[ip]
        
        if current_time > expire_time:
            # Victim TTL đã hết hạn - xóa khỏi danh sách victim
            del self.victim_ips[ip]
            self.logger.info(f"⏰ Victim TTL hết hạn cho {ip} - có thể bị phân tích lại")
            return False
        
        return True
    
    def _add_victim(self, victim_ip):
        """Thêm victim vào danh sách với TTL."""
        ttl = getattr(self, 'victim_ttl', None) or getattr(self, 'victim_whitelist_ttl', 300)
        expire_time = time.time() + ttl
        self.victim_ips[victim_ip] = expire_time
        self.logger.info(f"✅ Đã thêm {victim_ip} vào danh sách victim (TTL: {ttl}s)")

    def _is_known_attacker(self, ip):
        """Kiểm tra IP có phải là attacker đã biết không."""
        return ip in self.attacker_ips
    
    def _add_to_attacker_blacklist(self, attacker_ip):
        """Thêm IP vào danh sách attacker đã biết (để tracking/logging)."""
        if attacker_ip not in self.attacker_ips:
            self.attacker_ips[attacker_ip] = time.time()
            self.logger.warning(f"⚠️ Đã đánh dấu {attacker_ip} là ATTACKER")

    def _add_meter(self, datapath, meter_id, rate_kbps):
        """Tạo meter entry để rate limit."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        bands = [
            parser.OFPMeterBandDrop(
                rate=rate_kbps,
                burst_size=rate_kbps * 10
            )
        ]
        meter_mod = parser.OFPMeterMod(
            datapath=datapath,
            command=ofproto.OFPMC_ADD,
            flags=ofproto.OFPMF_KBPS,
            meter_id=meter_id,
            bands=bands
        )
        if hasattr(self, '_send_msg_with_tracking'):
            self._send_msg_with_tracking(datapath, meter_mod)
        else:
            datapath.send_msg(meter_mod)
        return meter_id

    def _add_flow_with_meter(self, datapath, priority, match, actions, meter_id, hard_timeout=0):
        """Thêm flow entry với meter instruction."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [
            parser.OFPInstructionMeter(meter_id=meter_id, type_=ofproto.OFPIT_METER),
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
        ]
        
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst,
            hard_timeout=hard_timeout
        )
        if hasattr(self, '_send_msg_with_tracking'):
            self._send_msg_with_tracking(datapath, mod)
        else:
            datapath.send_msg(mod)

    def _rate_limit_flow(self, flow_key, flow_data, confidence_score, current_time):
        """Rate limit flow trên tất cả switches, chỉ block khi vượt ngưỡng."""
        try:
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            flow_key_str = (src_ip, dst_ip, protocol_name)
            
            datapaths_copy = dict(self.datapaths)
            if not datapaths_copy:
                self.logger.warning(f"⚠️ Không có switch nào kết nối! Không thể rate limit flow {flow_key_str}")
                return False
            
            match_fields = {
                'eth_type': ether_types.ETH_TYPE_IP,
                'ipv4_src': src_ip,
                'ipv4_dst': dst_ip,
                'ip_proto': protocol,
            }
            
            meter_id = self.meter_id_counter
            self.meter_id_counter += 1
            
            datapaths_installed = []
            for dpid, datapath in datapaths_copy.items():
                try:
                    ofproto = datapath.ofproto
                    parser = datapath.ofproto_parser
                    self._add_meter(datapath, meter_id, self.rate_limit_kbps)
                    
                    rate_limit_match = parser.OFPMatch(**match_fields)
                    out_port = flow_data.get('out_port', ofproto.OFPP_NORMAL)
                    actions = [parser.OFPActionOutput(out_port)]
                    
                    # Thêm flow với meter instruction trên switch này
                    self._add_flow_with_meter(
                        datapath, 
                        ATTACK_BLOCK_PRIORITY, 
                        rate_limit_match, 
                        actions, 
                        meter_id, 
                        hard_timeout=3600
                    )
                    
                    datapaths_installed.append(dpid)
                except Exception as e:
                    self.logger.error(f"❌ Lỗi khi cài rate limit trên switch {dpid}: {str(e)}")
            
            if not datapaths_installed:
                self.logger.warning(f"⚠️ Không cài được rate limit trên switch nào cho flow {flow_key_str}")
                return False
            
            primary_datapath = datapaths_copy[datapaths_installed[0]]
            self.rate_limited_flows[meter_id] = {
                'flow_key': flow_key,
                'datapath': primary_datapath,
                'dpid': primary_datapath.id,
                'datapaths': {dpid: datapaths_copy[dpid] for dpid in datapaths_installed},  # Lưu TẤT CẢ switches
                'match_fields': match_fields,
                'confidence': confidence_score,
                # Thời điểm bắt đầu áp dụng rate limit (bắt đầu "đếm" token bucket phía controller)
                'detected_at': current_time,
                # Byte đã gửi tới thời điểm bắt đầu rate limit (để tính bytes vượt ngưỡng sau đó)
                'bytes_at_start': flow_data.get('total_bytes', 0),
                # Lưu luôn meter_id để tiện cleanup khi đã block
                'meter_id': meter_id,
            }
            
            self.logger.info(f"⚡ Đã cài rule RATE LIMIT ({self.rate_limit_kbps} kbps) cho flow {flow_key_str} trên {len(datapaths_installed)} switches: {datapaths_installed}")
            return True
            
        except Exception as e:
            self.logger.error(f"❌ Lỗi khi rate limit flow {flow_key}: {str(e)}")
            return False

    def _remove_victim_rate_limits(self, victim_ip):
        """
        Xóa TẤT CẢ rate limit rules có src_ip là victim.
        Được gọi khi phát hiện attack để đảm bảo victim không bị ảnh hưởng.
        """
        meters_to_remove = []
        
        for meter_id, flow_info in self.rate_limited_flows.items():
            flow_key = flow_info['flow_key']
            src_ip, dst_ip, protocol = flow_key
            
            # Nếu src_ip là victim → xóa rate limit này
            if src_ip == victim_ip:
                try:
                    datapath = flow_info['datapath']
                    ofproto = datapath.ofproto
                    parser = datapath.ofproto_parser
                    
                    # Xóa meter
                    meter_mod = parser.OFPMeterMod(
                        datapath=datapath,
                        command=ofproto.OFPMC_DELETE,
                        meter_id=meter_id
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(datapath, meter_mod)
                    else:
                        datapath.send_msg(meter_mod)
                    
                    # Xóa flow rule tương ứng
                    match_fields = flow_info['match_fields']
                    match = parser.OFPMatch(**match_fields)
                    mod = parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=match
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(datapath, mod)
                    else:
                        datapath.send_msg(mod)
                    
                    protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
                    self.logger.info(f"🔓 Đã XÓA rate limit cho victim {src_ip} → {dst_ip} ({protocol_name})")
                    
                    meters_to_remove.append(meter_id)
                    
                except Exception as e:
                    self.logger.error(f"❌ Lỗi khi xóa rate limit cho victim: {str(e)}")
        
        # Xóa khỏi dict
        for meter_id in meters_to_remove:
            del self.rate_limited_flows[meter_id]
        
        # Xóa khỏi blocked_flows nếu có
        flows_to_unblock = []
        for flow_key in self.blocked_flows:
            src_ip, dst_ip, protocol = flow_key
            if src_ip == victim_ip:
                flows_to_unblock.append(flow_key)
        
        for flow_key in flows_to_unblock:
            self.blocked_flows.discard(flow_key)
            if flow_key in self.blocked_flows_info:
                del self.blocked_flows_info[flow_key]
            self.logger.info(f"🔓 Đã unblock flow từ victim: {flow_key}")

    # ==================== BLOCK ====================

    def _block_flow_completely(self, flow_info, datapath):
        """Block hoàn toàn flow trên TẤT CẢ switches sau khi vượt rate limit - THÊM vào blocked_flows"""
        try:
            flow_key = flow_info['flow_key']
            match_fields = flow_info['match_fields']
            confidence = flow_info.get('confidence', 0)
            detected_at = flow_info.get('detected_at', time.time())
            
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            # ===== TÍNH TOÁN RESPONSE TIME =====
            # Thời gian từ lúc phát hiện (rate limit) đến lúc block hoàn toàn
            current_time = time.time()
            response_time_ms = (current_time - detected_at) * 1000  # Convert to milliseconds
            
            # Ghi nhận vào timing metrics
            if hasattr(self, 'record_response_time'):
                self.record_response_time(response_time_ms)
            
            self.logger.info(f"⏱️ Response Time: {response_time_ms:.2f}ms (phát hiện → block hoàn toàn)")
            
            # QUAN TRỌNG: KHÔNG block nếu src_ip là victim (trong thời gian TTL)
            #if self._is_victim(src_ip):
            #    self.logger.info(f"⏭️ Bỏ qua block cho ({src_ip}, {dst_ip}, {protocol_name}): src_ip là victim (TTL còn hiệu lực)")
            #    return
            
            # Lấy danh sách TẤT CẢ switches đã cài rate limit (nếu có), nếu không thì dùng TẤT CẢ switches
            datapaths_to_block = flow_info.get('datapaths', {})
            if not datapaths_to_block:
                # Fallback: block trên TẤT CẢ switches hiện có
                datapaths_to_block = dict(self.datapaths)
            
            # Block trên TẤT CẢ switches
            datapaths_blocked = []
            for dpid, target_datapath in datapaths_to_block.items():
                try:
                    ofproto = target_datapath.ofproto
                    parser = target_datapath.ofproto_parser
                    
                    # Tạo match
                    block_match = parser.OFPMatch(**match_fields)
                    
                    # Actions rỗng = DROP hoàn toàn
                    actions = []
                    
                    # Thêm flow rule block với priority cao hơn để override rate limit rule
                    inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
                    mod = parser.OFPFlowMod(
                        datapath=target_datapath,
                        priority=ATTACK_BLOCK_PRIORITY + 1,
                        match=block_match,
                        instructions=inst,
                        hard_timeout=3600
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(target_datapath, mod)
                    else:
                        target_datapath.send_msg(mod)
                    
                    datapaths_blocked.append(dpid)
                except Exception as e:
                    self.logger.error(f"❌ Lỗi khi block flow trên switch {dpid}: {str(e)}")
            
            if not datapaths_blocked:
                self.logger.warning(f"⚠️ Không block được flow trên switch nào!")
                return
            
            # BÂY GIỜ mới thêm vào blocked_flows (sau khi block hoàn toàn)
            current_time = time.time()
            self.blocked_flows.add(flow_key)
            self.blocked_flows_info[flow_key] = {
                'blocked_at': current_time,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'protocol': protocol,
                'reason': f'Exceeded rate limit - blocked completely',
                'confidence': confidence
            }
            
            # Thêm vào lịch sử với action 'blocked'
            self._add_attack_to_history(src_ip, dst_ip, protocol, confidence, 'blocked', response_time_ms=response_time_ms)
            
            self.early_detection_stats['blocked'] += 1
            self.logger.info(f"🚫 Đã BLOCK hoàn toàn flow ({src_ip}, {dst_ip}, {protocol_name}) trên {len(datapaths_blocked)} switches: {datapaths_blocked}")
            
        except Exception as e:
            self.logger.error(f"❌ Lỗi khi block hoàn toàn flow: {str(e)}")

    # ==================== UNBLOCK ====================

    def unblock_flow(self, src_ip, dst_ip, protocol):
        """
        Unblock một flow: xóa flow rule DROP trên switch và xóa khỏi danh sách blocked.
        Được gọi từ Web API.
        """
        try:
            flow_key = (src_ip, dst_ip, protocol)
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            # Kiểm tra flow có trong danh sách blocked không
            if flow_key not in self.blocked_flows:
                self.logger.warning(f"⚠️ Flow {flow_key} không có trong danh sách blocked")
                return False
            
            # Xóa flow rule DROP trên TẤT CẢ switches
            datapaths_copy = dict(self.datapaths)
            
            if not datapaths_copy:
                self.logger.warning(f"⚠️ Không có switch nào kết nối! Chỉ xóa khỏi memory")
            else:
                for dpid, datapath in datapaths_copy.items():
                    try:
                        ofproto = datapath.ofproto
                        parser = datapath.ofproto_parser
                        
                        # Tạo match giống như khi block
                        match_fields = {
                            'eth_type': 0x0800,  # ETH_TYPE_IP
                            'ipv4_src': src_ip,
                            'ipv4_dst': dst_ip,
                            'ip_proto': protocol,
                        }
                        match = parser.OFPMatch(**match_fields)
                        
                        # Gửi FlowMod DELETE để xóa flow rule block
                        mod = parser.OFPFlowMod(
                            datapath=datapath,
                            command=ofproto.OFPFC_DELETE,
                            out_port=ofproto.OFPP_ANY,
                            out_group=ofproto.OFPG_ANY,
                            priority=ATTACK_BLOCK_PRIORITY + 1,
                            match=match
                        )
                        if hasattr(self, '_send_msg_with_tracking'):
                            self._send_msg_with_tracking(datapath, mod)
                        else:
                            datapath.send_msg(mod)
                        
                        # Cũng xóa flow rule rate limit (priority = ATTACK_BLOCK_PRIORITY)
                        mod_rate = parser.OFPFlowMod(
                            datapath=datapath,
                            command=ofproto.OFPFC_DELETE,
                            out_port=ofproto.OFPP_ANY,
                            out_group=ofproto.OFPG_ANY,
                            priority=ATTACK_BLOCK_PRIORITY,
                            match=match
                        )
                        if hasattr(self, '_send_msg_with_tracking'):
                            self._send_msg_with_tracking(datapath, mod_rate)
                        else:
                            datapath.send_msg(mod_rate)
                        
                        self.logger.info(f"🔓 Đã xóa flow rule block/rate-limit cho ({src_ip}, {dst_ip}, {protocol_name}) trên switch {dpid}")
                        
                    except Exception as e:
                        self.logger.error(f"❌ Lỗi khi xóa flow rule trên switch {dpid}: {str(e)}")
            
            # Xóa khỏi blocked_flows và blocked_flows_info
            self.blocked_flows.discard(flow_key)
            if flow_key in self.blocked_flows_info:
                del self.blocked_flows_info[flow_key]
            
            # Xóa khỏi rate_limited_flows nếu có
            meters_to_remove = []
            for m_id, info in self.rate_limited_flows.items():
                if info.get('flow_key') == flow_key:
                    meters_to_remove.append(m_id)
            for m_id in meters_to_remove:
                del self.rate_limited_flows[m_id]
            
            # Xóa attacker khỏi blacklist (optional - cho phép kẻ tấn công được phân tích lại)
            if src_ip in self.attacker_ips:
                del self.attacker_ips[src_ip]
                self.logger.info(f"🔓 Đã xóa {src_ip} khỏi danh sách attacker")
            
            # Reset is_blocked flag trong flows nếu có
            if flow_key in self.flows:
                self.flows[flow_key]['is_blocked'] = False
            
            self.logger.info(f"✅ Đã UNBLOCK hoàn toàn flow ({src_ip}, {dst_ip}, {protocol_name})")
            return True
            
        except Exception as e:
            self.logger.error(f"❌ Lỗi khi unblock flow: {str(e)}")
            return False

    # ==================== REMOVE RATE LIMIT ====================

    def remove_rate_limit(self, meter_id):
        """
        Xóa rate limit cho một flow dựa trên meter_id.
        Được gọi từ Web API.
        """
        try:
            if meter_id not in self.rate_limited_flows:
                self.logger.warning(f"⚠️ Meter ID {meter_id} không tồn tại trong rate_limited_flows")
                return False
            
            flow_info = self.rate_limited_flows[meter_id]
            flow_key = flow_info['flow_key']
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            datapath = flow_info.get('datapath')
            if datapath:
                try:
                    ofproto = datapath.ofproto
                    parser = datapath.ofproto_parser
                    
                    # Xóa meter
                    meter_mod = parser.OFPMeterMod(
                        datapath=datapath,
                        command=ofproto.OFPMC_DELETE,
                        meter_id=meter_id
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(datapath, meter_mod)
                    else:
                        datapath.send_msg(meter_mod)
                    
                    # Xóa flow rule rate limit
                    match_fields = flow_info.get('match_fields', {})
                    if match_fields:
                        match = parser.OFPMatch(**match_fields)
                        mod = parser.OFPFlowMod(
                            datapath=datapath,
                            command=ofproto.OFPFC_DELETE,
                            out_port=ofproto.OFPP_ANY,
                            out_group=ofproto.OFPG_ANY,
                            priority=ATTACK_BLOCK_PRIORITY,
                            match=match
                        )
                        if hasattr(self, '_send_msg_with_tracking'):
                            self._send_msg_with_tracking(datapath, mod)
                        else:
                            datapath.send_msg(mod)
                    
                    self.logger.info(f"🔓 Đã xóa meter {meter_id} và flow rule rate limit cho ({src_ip}, {dst_ip}, {protocol_name}) trên switch {datapath.id}")
                    
                except Exception as e:
                    self.logger.error(f"❌ Lỗi khi xóa meter/flow rule: {str(e)}")
            
            # Xóa khỏi rate_limited_flows dict
            del self.rate_limited_flows[meter_id]
            
            # Reset is_blocked flag trong flows nếu có
            if flow_key in self.flows:
                self.flows[flow_key]['is_blocked'] = False
            
            # Xóa từ last_analysis_time để có thể phân tích lại
            if flow_key in self.last_analysis_time:
                del self.last_analysis_time[flow_key]
            
            self.logger.info(f"✅ Đã xóa rate limit cho flow ({src_ip}, {dst_ip}, {protocol_name})")
            return True
            
        except Exception as e:
            self.logger.error(f"❌ Lỗi khi xóa rate limit: {str(e)}")
            return False

    # ==================== INTERNAL CLEANUP HELPERS ====================

    def _cleanup_rate_limit_after_block(self, meter_id, flow_info):
        """
        Xóa meter và flow rule rate-limit trên TẤT CẢ switches sau khi đã BLOCK hoàn toàn flow.
        Khác với remove_rate_limit: KHÔNG đụng tới is_blocked/last_analysis_time,...
        """
        try:
            match_fields = flow_info.get('match_fields', {})
            if not match_fields:
                return

            # Lấy danh sách TẤT CẢ switches đã cài rate limit (nếu có)
            datapaths_to_cleanup = flow_info.get('datapaths', {})
            if not datapaths_to_cleanup:
                # Fallback: cleanup trên switch primary
                primary_datapath = flow_info.get('datapath')
                if primary_datapath:
                    datapaths_to_cleanup = {primary_datapath.id: primary_datapath}

            src_ip, dst_ip, protocol = flow_info['flow_key']
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            
            datapaths_cleaned = []
            for dpid, target_datapath in datapaths_to_cleanup.items():
                try:
                    ofproto = target_datapath.ofproto
                    parser = target_datapath.ofproto_parser

                    # Xóa meter trên switch này
                    meter_mod = parser.OFPMeterMod(
                        datapath=target_datapath,
                        command=ofproto.OFPMC_DELETE,
                        meter_id=meter_id
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(target_datapath, meter_mod)
                    else:
                        target_datapath.send_msg(meter_mod)

                    # Xóa flow rule rate limit (priority = ATTACK_BLOCK_PRIORITY) trên switch này
                    match = parser.OFPMatch(**match_fields)
                    mod = parser.OFPFlowMod(
                        datapath=target_datapath,
                        command=ofproto.OFPFC_DELETE,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        priority=ATTACK_BLOCK_PRIORITY,
                        match=match
                    )
                    if hasattr(self, '_send_msg_with_tracking'):
                        self._send_msg_with_tracking(target_datapath, mod)
                    else:
                        target_datapath.send_msg(mod)
                    
                    datapaths_cleaned.append(dpid)
                except Exception as e:
                    self.logger.error(f"❌ Lỗi khi cleanup rate limit trên switch {dpid}: {str(e)}")

            if datapaths_cleaned:
                self.logger.info(f"🧹 Đã cleanup rule RATE LIMIT cho ({src_ip}, {dst_ip}, {protocol_name}) trên {len(datapaths_cleaned)} switches: {datapaths_cleaned}")
        except Exception as e:
            self.logger.error(f"❌ Lỗi khi cleanup rate limit sau block: {str(e)}")
