import numpy as np
import pandas as pd
from model.preprocess import process_col, normalization
from idps.config import MODEL_FEATURE_COLUMNS


class DetectionMixin:
    """Các method liên quan đến detection bằng ML model."""
    
    def _analyze_active_flows(self):
        """Phân tích tất cả các flow đang hoạt động."""
        if not self.model:
            return

        current_time = self._get_current_time()
        flows_to_analyze = []

        for flow_key, flow_data in self.flows.items():
            if self._should_analyze_flow_early(flow_key, flow_data, current_time):
                flows_to_analyze.append((flow_key, flow_data))

        # Phân tích các flow bằng model - model quyết định có phải attack hay không
        for flow_key, flow_data in flows_to_analyze:
            self._analyze_single_flow_early(flow_key, flow_data, current_time)

    def _should_analyze_flow_early(self, flow_key, flow_data, current_time):
        """Kiểm tra xem flow có đủ điều kiện để phân tích không"""
             
        # Check theo flow key
        if flow_key in self.blocked_flows:
            return False

        if flow_data['packet_count'] < self.detection_min_packets:
            return False

        duration = current_time - flow_data['start_time']
        if duration < self.detection_min_duration:
            return False

        last_analysis = self.last_analysis_time.get(flow_key, 0)
        if current_time - last_analysis < self.detection_interval:
            return False

        if flow_data.get('is_blocked', False):
            return False

        return True

    def _prepare_model_input(self, features_df):
        """Chuẩn bị input cho model từ features DataFrame"""
        processed_df = process_col(features_df.copy())
        normalized_df = normalization(processed_df)
        normalized_df = normalized_df.drop(columns=['label'], errors='ignore')

        protocol_mapping = {'icmp': 0, 'tcp': 1, 'udp': 2}
        if 'protocol' in normalized_df.columns and 'protocol' in features_df.columns:
            proto_val = str(features_df.iloc[0].get('protocol', '')).lower()
            normalized_df['protocol'] = protocol_mapping.get(proto_val, 2)

        for col in MODEL_FEATURE_COLUMNS:
            if col not in normalized_df.columns:
                normalized_df[col] = 0.0

        normalized_df = normalized_df[MODEL_FEATURE_COLUMNS]

        model_input = normalized_df.values.astype(np.float32)
        model_input = np.expand_dims(model_input, axis=2)
        return model_input
    
    def _analyze_single_flow_early(self, flow_key, flow_data, current_time):
        """Phân tích một flow và đưa ra quyết định"""
        try:
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            flow_key_str = (src_ip, dst_ip, protocol_name)
            
            # Nếu src_ip là victim, KHÔNG phân tích (trong thời gian TTL)
            is_victim_check = self._is_victim(src_ip, current_time)
            if is_victim_check:
                self.logger.info(f"⏭️ Bỏ qua phân tích model cho {flow_key_str}: src_ip {src_ip} là victim (TTL còn hiệu lực)")
                flow_data['is_blocked'] = True  # Đánh dấu để không phân tích lại
                return
            
            self.last_analysis_time[flow_key] = current_time

            flows_count = len(self.flows)

            features_df = self.extract_features(flow_data, flows_count=flows_count)
            model_input = self._prepare_model_input(features_df)
            prediction_probabilities = self.model.predict(model_input, verbose=0)[0]
            predicted_class_idx = int(np.argmax(prediction_probabilities))
            malicious_probability = float(prediction_probabilities[1]) if len(prediction_probabilities) > 1 else float(prediction_probabilities[0])
            confidence_score = malicious_probability * 100

            predicted_class_name = self.class_labels[predicted_class_idx] if predicted_class_idx < len(self.class_labels) else f'CLASS_{predicted_class_idx}'

            self.early_detection_stats['analyzed'] += 1
            
            src_ip, dst_ip, protocol = flow_key
            protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
            flow_key_str = (src_ip, dst_ip, protocol_name)

            self.logger.info(f"🔍 Flow {flow_key_str} - Class: {predicted_class_name}, Confidence: {confidence_score:.2f}%")

            if predicted_class_idx == 1 and confidence_score > self.confidence_threshold:
                self._handle_attack_detection(flow_key, flow_data, confidence_score, current_time)

        except Exception as e:
            self.logger.error(f"❌ Lỗi khi phân tích flow {flow_key}: {str(e)}")

    def _handle_attack_detection(self, flow_key, flow_data, confidence_score, current_time):
        """Xử lý khi phát hiện tấn công"""
        src_ip, dst_ip, protocol = flow_key
        protocol_name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, f'PROTO_{protocol}')
        flow_key_str = (src_ip, dst_ip, protocol_name)
        
        # ===== TÍNH TOÁN DETECTION TIME =====
        # Thời gian từ khi flow bắt đầu đến khi phát hiện tấn công
        flow_start_time = flow_data.get('start_time', current_time)
        detection_time_ms = (current_time - flow_start_time) * 1000  # Convert to milliseconds
        
        # Ghi nhận vào timing metrics
        if hasattr(self, 'record_detection_time'):
            self.record_detection_time(detection_time_ms)
        
        self.logger.info(f"⏱️ Detection Time: {detection_time_ms:.2f}ms (flow bắt đầu → phát hiện)")
        
        # Kiểm tra xem dst_ip (victim tiềm năng) có phải là attacker đã biết không
        # Nếu dst_ip đã từng tấn công ai đó, KHÔNG thêm vào danh sách victim
        is_dst_an_attacker = self._is_known_attacker(dst_ip)
        
        self.early_detection_stats['detected'] += 1
        self.logger.warning(f"🚨 DETECTION: Phát hiện tấn công sớm trong flow {flow_key_str}! Confidence: {confidence_score:.2f}%")
        
        # Thêm attacker vào BLACKLIST - flow mới từ IP này sẽ bị BLOCK NGAY
        self._add_to_attacker_blacklist(src_ip)
        
        # CHỈ thêm victim vào danh sách NẾU dst_ip KHÔNG phải là attacker đã biết
        if not is_dst_an_attacker:
            self._add_victim(dst_ip)
            
            # XÓA rate limit của victim nếu đã có (tránh block nhầm victim)
            self._remove_victim_rate_limits(dst_ip)
        else:
            self.logger.warning(f"⚠️ KHÔNG thêm {dst_ip} vào danh sách victim: IP này đã là attacker!")
        
        # Đánh dấu để tránh phân tích lại
        flow_data['is_blocked'] = True
        
        # Rate limit flow 
        if self._rate_limit_flow(flow_key, flow_data, confidence_score, current_time):
            self.early_detection_stats['rate_limited'] += 1
            self._add_attack_to_history(src_ip, dst_ip, protocol, confidence_score, 'rate_limited', detection_time_ms=detection_time_ms)

    def check_pairflow(self, flow_key):
        """Kiểm tra paired flow (bidirectional)"""
        src_ip, dst_ip, protocol = flow_key
        reverse_key = self.get_reverse_flow_key(src_ip, dst_ip, protocol)
        return 1 if reverse_key in self.flows else 0

    def extract_features(self, flow_data_dict, flows_count=1, datapath_id=None):
        """Trích xuất features từ flow data để đưa vào model"""
        duration = flow_data_dict['last_time'] - flow_data_dict['start_time']
        if duration <= 0: 
            duration = 1e-6   

        if datapath_id is not None:
            switch_id = datapath_id 
        else:
            switch_id = 0
        
        pktcount = flow_data_dict['packet_count']
        bytecount = flow_data_dict['total_bytes']
        dur_sec = int(duration)
        dur_nsec = int(duration * 1_000_000_000)
        tot_dur = dur_nsec
        
        src_ip = flow_data_dict.get('src_ip', '10.0.0.1')
        try:
            src_last_octet = int(src_ip.split('.')[-1]) if src_ip else 1
            src = max(0, min(18, src_last_octet - 1))
        except:
            src = 0
        
        dst_ip = flow_data_dict.get('dst_ip', '10.0.0.8')
        try:
            dst_last_octet = int(dst_ip.split('.')[-1]) if dst_ip else 8
            dst = max(0, min(17, dst_last_octet - 1))
        except:
            dst = 16
        
        port_no_raw = flow_data_dict.get('in_port', 1)
        port_no = (port_no_raw - 1) % 5
        
        tx_bytes = flow_data_dict.get('tx_bytes', bytecount // 2)
        rx_bytes = flow_data_dict.get('rx_bytes', bytecount - tx_bytes)
        
        byteperflow = bytecount
        packetins = flow_data_dict.get('packet_ins_count', pktcount)  
        flows = flows_count
        
        rx_kbps = (rx_bytes * 8 / 1000) / duration if duration > 0 else 0
                
        flow_key = (flow_data_dict.get('src_ip', ''), flow_data_dict.get('dst_ip', ''), flow_data_dict.get('protocol', 0))
        Pairflow = self.check_pairflow(flow_key)
        
        protocol_raw = flow_data_dict.get('protocol', 17)
        if protocol_raw == 6:      
            protocol_name = 'TCP'
        elif protocol_raw == 17:   
            protocol_name = 'UDP'
        elif protocol_raw == 1:    
            protocol_name = 'ICMP'
        else:
            protocol_name = 'UDP'
        
        tot_kbps = (bytecount * 8 / 1000) / duration if duration > 0 else 0

        flows_safe = max(1, flows) if flows else 1
        pktperflow = pktcount / flows_safe
        pktrate = (pktcount / duration) if duration > 0 else pktcount
        tx_kbps = (tx_bytes * 8 / 1000) / duration if duration > 0 else 0

        feature_map = {
            'switch': switch_id,
            'src': src,
            'dst': dst,
            'pktcount': pktcount,
            'bytecount': bytecount,
            'dur': dur_sec,
            'dur_nsec': dur_nsec,
            'tot_dur': tot_dur,
            'flows': flows,
            'packetins': packetins,
            'pktperflow': pktperflow,
            'byteperflow': byteperflow,
            'pktrate': pktrate,
            'pairflow': Pairflow,
            'protocol': protocol_name.lower(),
            'port_no': port_no,
            'tx_bytes': tx_bytes,
            'rx_bytes': rx_bytes,
            'tx_kbps': tx_kbps,
            'rx_kbps': rx_kbps,
            'tot_kbps': tot_kbps,
            'duration_sec': duration,
            'label': 0,
        }

        features_df = pd.DataFrame([feature_map])
        return features_df
    
    def _get_current_time(self):
        """Helper method để lấy thời gian hiện tại - có thể override trong test"""
        import time
        return time.time()
