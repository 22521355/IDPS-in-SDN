# MÔ TẢ CHI TIẾT LUỒNG HOẠT ĐỘNG TỔNG QUAN CỦA HỆ THỐNG SDN IDPS

## 1. TỔNG QUAN HỆ THỐNG

Hệ thống SDN IDPS (Software-Defined Networking Intrusion Detection and Prevention System) là một hệ thống phát hiện và ngăn chặn tấn công DDoS sử dụng:
- **SDN Controller (Ryu)**: Quản lý và điều khiển các OpenFlow switches
- **Machine Learning Model (LSTM)**: Phát hiện tấn công dựa trên đặc trưng của flow
- **Web Dashboard (Flask + SocketIO)**: Giao diện quản lý và giám sát real-time
- **OpenFlow Protocol**: Giao tiếp giữa controller và switches

---

## 2. KIẾN TRÚC HỆ THỐNG

### 2.1. Các thành phần chính:

```
┌─────────────────────────────────────────────────────────────┐
│                    SDN IDPS Controller                       │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ Detection    │  │ Mitigation   │  │ Topology     │      │
│  │ Mixin        │  │ Mixin        │  │ Mixin        │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │         ML Model (LSTM) - Phát hiện tấn công        │  │
│  └──────────────────────────────────────────────────────┘  │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │         Web Dashboard (Flask + SocketIO)             │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
           │                    │                    │
           ▼                    ▼                    ▼
    ┌──────────┐         ┌──────────┐         ┌──────────┐
    │ Switch 1 │         │ Switch 2 │         │ Switch N │
    └──────────┘         └──────────┘         └──────────┘
```

### 2.2. Cấu trúc module:

- **controller.py**: Main Ryu application, xử lý OpenFlow events
- **idps/detection.py**: Logic phát hiện tấn công bằng ML model
- **idps/mitigation.py**: Logic ngăn chặn (rate limit, block)
- **idps/topology.py**: Quản lý topology mạng
- **idps/model_loader.py**: Load và quản lý ML model
- **web/app.py**: Flask application và SocketIO server
- **web/routes.py**: REST API endpoints
- **web/events.py**: WebSocket event handlers

---

## 3. LUỒNG HOẠT ĐỘNG CHI TIẾT

### 3.1. KHỞI ĐỘNG HỆ THỐNG

```
1. Controller khởi động (controller.py)
   ├─ Load ML model từ file LSTM_FL.h5
   ├─ Khởi tạo các cấu trúc dữ liệu:
   │   ├─ flows: Dictionary lưu thông tin các flow
   │   ├─ blocked_flows: Set các flow đã bị chặn
   │   ├─ rate_limited_flows: Dict các flow đang bị rate limit
   │   ├─ attacker_ips: Dict các IP attacker đã biết
   │   └─ victim_ips: Dict các IP victim với TTL
   ├─ Khởi động monitor thread (thu thập stats mỗi 7 giây)
   └─ Khởi động Web Dashboard (port 5000)
```

### 3.2. KẾT NỐI SWITCH

```
Switch kết nối → Controller
   │
   ├─ Event: EventOFPStateChange (MAIN_DISPATCHER)
   │   └─ Lưu datapath vào self.datapaths[dpid]
   │
   ├─ Event: EventOFPSwitchFeatures (CONFIG_DISPATCHER)
   │   └─ Cài đặt table-miss flow entry (priority=0)
   │       └─ Gửi packet không match về controller
   │
   └─ Event: EventSwitchEnter (Topology)
       └─ Cập nhật topology_switches
```

### 3.3. XỬ LÝ PACKET-IN (Luồng chính)

```
Packet đến switch → Không có flow rule match
   │
   ▼
Switch gửi Packet-In về Controller
   │
   ├─ Event: EventOFPPacketIn
   │   │
   │   ├─ 1. Parse packet
   │   │   ├─ Extract: src_mac, dst_mac, src_ip, dst_ip, protocol
   │   │   └─ Bỏ qua LLDP packets
   │   │
   │   ├─ 2. Cập nhật MAC-to-Port mapping
   │   │   └─ self.mac_to_port[dpid][src_mac] = in_port
   │   │
   │   ├─ 3. Xử lý IPv4 packets (TCP/UDP/ICMP)
   │   │   ├─ Tạo flow_key = (src_ip, dst_ip, protocol)
   │   │   ├─ Cập nhật flow statistics:
   │   │   │   ├─ packet_count++
   │   │   │   ├─ total_bytes += packet_length
   │   │   │   ├─ packet_times.append(now)
   │   │   │   ├─ packet_lengths.append(packet_length)
   │   │   │   └─ last_packet_time = now
   │   │   │
   │   │   └─ Tạo flow rule trên switch:
   │   │       ├─ Priority: DEFAULT_FLOW_PRIORITY (1)
   │   │       ├─ Match: src_ip, dst_ip, protocol
   │   │       ├─ Actions: Forward to out_port
   │   │       ├─ Idle timeout: 2 giây
   │   │       └─ Flags: OFPFF_SEND_FLOW_REM (gửi FlowRemoved khi hết hạn)
   │   │
   │   └─ 4. Gửi Packet-Out
   │       └─ Forward packet đến out_port (hoặc FLOOD nếu chưa biết)
```

### 3.4. THU THẬP THỐNG KÊ (Monitor Thread)

```
Monitor Thread (chạy mỗi 7 giây)
   │
   ├─ 1. Request Flow Stats từ tất cả switches
   │   └─ Event: EventOFPFlowStatsReply
   │       └─ Log thống kê flows (packets, bytes, ports)
   │
   ├─ 2. Request Port Stats
   │   └─ Event: EventOFPPortStatsReply
   │       └─ Log thống kê ports (rx/tx packets, bytes)
   │
   ├─ 3. Request Meter Stats (cho rate-limited flows)
   │   └─ Event: EventOFPMeterStatsReply
   │       └─ Kiểm tra flows vượt rate limit
   │           └─ Nếu có traffic bị drop → Block hoàn toàn
   │
   ├─ 4. Phân tích flows đang hoạt động
   │   └─ _analyze_active_flows()
   │       └─ Xem chi tiết ở mục 3.5
   │
   └─ 5. Cập nhật control-plane metrics
       ├─ messages_per_second
       ├─ CPU, Memory usage
       └─ Detection/Response times
```

### 3.5. PHÁT HIỆN TẤN CÔNG (Detection Process)

```
_analyze_active_flows() được gọi mỗi 7 giây
   │
   ├─ Lọc flows cần phân tích:
   │   └─ _should_analyze_flow_early()
   │       ├─ Flow không bị blocked
   │       ├─ packet_count >= DETECTION_MIN_PACKETS (10)
   │       ├─ duration >= DETECTION_MIN_DURATION (1.0s)
   │       ├─ Đã qua DETECTION_INTERVAL (5.0s) kể từ lần phân tích trước
   │       └─ is_blocked = False
   │
   └─ Với mỗi flow đủ điều kiện:
       │
       └─ _analyze_single_flow_early()
           │
           ├─ 1. Kiểm tra victim whitelist
           │   └─ Nếu src_ip là victim (TTL còn hiệu lực)
           │       └─ Bỏ qua phân tích (tránh false positive)
           │
           ├─ 2. Trích xuất features từ flow
           │   └─ extract_features()
           │       ├─ Tính toán: duration, pkt_rate, byte_rate
           │       ├─ Tính: tx_bytes, rx_bytes, tx_kbps, rx_kbps
           │       ├─ Tính: pktperflow, byteperflow, pairflow
           │       └─ Tạo DataFrame với 25 features
           │
           ├─ 3. Preprocessing
           │   └─ _prepare_model_input()
           │       ├─ process_col(): Xử lý missing values, tính duration_sec
           │       ├─ normalization(): 
           │       │   ├─ Encode protocol (TCP=1, UDP=2, ICMP=0)
           │       │   ├─ Feature engineering: pkt_per_sec, byte_per_pkt, rx_tx_ratio
           │       │   ├─ Log-scale cho skewed features
           │       │   └─ Outlier capping
           │       └─ Chọn đúng 25 features theo MODEL_FEATURE_COLUMNS
           │
           ├─ 4. Dự đoán bằng ML Model
           │   └─ model.predict()
           │       ├─ Input: (1, 25, 1) - LSTM input shape
           │       └─ Output: [prob_benign, prob_malicious]
           │
           ├─ 5. Đánh giá kết quả
           │   ├─ predicted_class_idx = argmax(probabilities)
           │   ├─ confidence_score = prob_malicious * 100
           │   └─ Nếu predicted_class_idx == 1 (MALICIOUS) 
           │       VÀ confidence_score > confidence_threshold (70%)
           │       └─ → Phát hiện tấn công!
           │
           └─ 6. Xử lý khi phát hiện tấn công
               └─ _handle_attack_detection()
                   └─ Xem chi tiết ở mục 3.6
```

### 3.6. XỬ LÝ KHI PHÁT HIỆN TẤN CÔNG

```
_handle_attack_detection(flow_key, flow_data, confidence_score)
   │
   ├─ 1. Tính Detection Time
   │   └─ detection_time_ms = (current_time - flow_start_time) * 1000
   │
   ├─ 2. Cập nhật attacker blacklist
   │   └─ self.attacker_ips[src_ip] = current_time
   │       └─ Flow mới từ IP này sẽ được xử lý đặc biệt
   │
   ├─ 3. Thêm victim vào whitelist (nếu cần)
   │   ├─ Kiểm tra: dst_ip có phải attacker đã biết không?
   │   ├─ Nếu KHÔNG phải attacker:
   │   │   ├─ Thêm vào victim_ips với TTL = 300 giây
   │   │   └─ Xóa rate limit của victim (nếu có)
   │   └─ Nếu là attacker: Bỏ qua (không thêm vào victim list)
   │
   ├─ 4. Đánh dấu flow
   │   └─ flow_data['is_blocked'] = True
   │
   ├─ 5. Áp dụng Rate Limit
   │   └─ _rate_limit_flow()
   │       └─ Xem chi tiết ở mục 3.7
   │
   ├─ 6. Ghi nhận vào lịch sử
   │   ├─ Thêm vào attack_history
   │   └─ Emit WebSocket event: 'attack_detected'
   │
   └─ 7. Cập nhật statistics
       └─ early_detection_stats['detected']++, 'rate_limited'++
```

### 3.7. RATE LIMIT FLOW

```
_rate_limit_flow(flow_key, flow_data, confidence_score)
   │
   ├─ 1. Tạo Meter ID
   │   └─ meter_id = self.meter_id_counter++
   │
   ├─ 2. Tạo Meter trên tất cả switches
   │   └─ _add_meter(datapath, meter_id, rate_limit_kbps)
   │       ├─ Rate: RATE_LIMIT_KBPS (100 kbps)
   │       ├─ Burst: rate * 10
   │       └─ Action: DROP khi vượt ngưỡng
   │
   ├─ 3. Tạo Flow Rule với Meter trên tất cả switches
   │   └─ _add_flow_with_meter()
   │       ├─ Priority: ATTACK_BLOCK_PRIORITY (10)
   │       ├─ Match: src_ip, dst_ip, protocol
   │       ├─ Instructions:
   │       │   ├─ OFPInstructionMeter(meter_id)
   │       │   └─ OFPInstructionActions(forward)
   │       └─ Hard timeout: 3600 giây
   │
   ├─ 4. Lưu thông tin rate-limited flow
   │   └─ self.rate_limited_flows[meter_id] = {
   │       ├─ flow_key, datapath, dpid, match_fields
   │       ├─ confidence, detected_at
   │       └─ bytes_at_start, meter_id
   │   }
   │
   └─ 5. Log và return True
```

### 3.8. BLOCK HOÀN TOÀN (Khi vượt rate limit)

```
Monitor Thread nhận Meter Stats Reply
   │
   ├─ Kiểm tra meter_stats.band_stats
   │   └─ Nếu byte_band_count > 0 (có traffic bị drop)
   │       │
   │       └─ _block_flow_completely()
   │           │
   │           ├─ 1. Tính Response Time
   │           │   └─ response_time_ms = (current_time - detected_at) * 1000
   │           │
   │           ├─ 2. Tạo Flow Rule DROP trên TẤT CẢ switches
   │           │   ├─ Priority: ATTACK_BLOCK_PRIORITY + 1 (11)
   │           │   ├─ Match: src_ip, dst_ip, protocol
   │           │   ├─ Actions: [] (rỗng = DROP)
   │           │   └─ Hard timeout: 3600 giây
   │           │
   │           ├─ 3. Thêm vào blocked_flows
   │           │   ├─ self.blocked_flows.add(flow_key)
   │           │   └─ self.blocked_flows_info[flow_key] = {
   │           │       ├─ blocked_at, reason, confidence
   │           │       └─ src_ip, dst_ip, protocol
   │           │   }
   │           │
   │           ├─ 4. Cleanup rate limit rules
   │           │   └─ _cleanup_rate_limit_after_block()
   │           │       ├─ Xóa meter trên tất cả switches
   │           │       └─ Xóa flow rule rate limit (priority=10)
   │           │
   │           ├─ 5. Xóa khỏi rate_limited_flows
   │           │   └─ del self.rate_limited_flows[meter_id]
   │           │
   │           ├─ 6. Ghi nhận vào lịch sử
   │           │   ├─ Thêm vào attack_history với action='blocked'
   │           │   └─ Emit WebSocket event
   │           │
   │           └─ 7. Cập nhật statistics
   │               └─ early_detection_stats['blocked']++
```

### 3.9. QUẢN LÝ TOPOLOGY

```
Topology Discovery (Ryu topology app)
   │
   ├─ Event: EventSwitchEnter
   │   └─ handle_switch_enter()
   │       ├─ Lưu switch info vào topology_switches
   │       └─ Emit 'topology_update' WebSocket event
   │
   ├─ Event: EventLinkAdd
   │   └─ handle_link_add()
   │       ├─ Lưu link info vào topology_links
   │       └─ Emit 'topology_update'
   │
   ├─ Event: EventHostAdd
   │   └─ handle_host_add()
   │       ├─ Lưu host info vào topology_hosts
   │       └─ Emit 'topology_update'
   │
   └─ Event: EventSwitchLeave / EventLinkDelete
       └─ Cleanup và emit update
```

### 3.10. WEB DASHBOARD

```
Web Dashboard (Flask + SocketIO)
   │
   ├─ REST API Endpoints (/api/*)
   │   ├─ GET /api/stats: Thống kê tổng quan
   │   ├─ GET /api/flows: Danh sách flows đang hoạt động
   │   ├─ GET /api/alerts: Lịch sử tấn công
   │   ├─ GET /api/blocked: Danh sách flows bị chặn
   │   ├─ GET /api/ratelimit: Danh sách flows bị rate limit
   │   ├─ GET /api/topology: Dữ liệu topology
   │   ├─ GET /api/victim: Danh sách victim IPs
   │   ├─ GET /api/blacklist: Danh sách attacker IPs
   │   ├─ GET /api/config: Cấu hình hiện tại
   │   ├─ PUT /api/config: Cập nhật cấu hình
   │   ├─ POST /api/blocked: Block flow thủ công
   │   ├─ POST /api/blocked/remove: Unblock flow
   │   └─ GET /api/metrics: Control-plane metrics
   │
   ├─ WebSocket Events
   │   ├─ 'connect': Client kết nối
   │   ├─ 'stats_update': Broadcast stats mỗi 5 giây
   │   ├─ 'flows_update': Cập nhật flows
   │   ├─ 'alerts_update': Cập nhật alerts
   │   ├─ 'metrics_update': Cập nhật metrics
   │   ├─ 'topology_update': Cập nhật topology
   │   └─ 'attack_detected': Real-time attack notification
   │
   └─ Web Pages
       ├─ /dashboard: Trang chủ với stats
       ├─ /flows: Danh sách flows
       ├─ /alerts: Lịch sử tấn công
       ├─ /blocked: Flows bị chặn
       ├─ /ratelimit: Flows bị rate limit
       ├─ /topology: Sơ đồ mạng
       ├─ /config: Cấu hình hệ thống
       └─ /ip-lists: Danh sách IP (victim/attacker)
```

### 3.11. XỬ LÝ FLOW REMOVED

```
Flow rule hết hạn trên switch
   │
   └─ Event: EventOFPFlowRemoved
       │
       ├─ Extract: src_ip, dst_ip, protocol từ match fields
       │
       ├─ Tạo flow_key = (src_ip, dst_ip, protocol)
       │
       └─ Cleanup:
           ├─ Xóa flow khỏi self.flows
           └─ Giảm active_flows_per_switch[dpid]
```

---

## 4. CÁC THAM SỐ CẤU HÌNH

### 4.1. Detection Parameters:
- **DETECTION_MIN_PACKETS**: 10 (số packet tối thiểu để phân tích)
- **DETECTION_MIN_DURATION**: 1.0 giây (thời gian tối thiểu)
- **DETECTION_INTERVAL**: 5.0 giây (khoảng thời gian giữa các lần phân tích)
- **confidence_threshold**: 70% (ngưỡng tin cậy để coi là tấn công)

### 4.2. Mitigation Parameters:
- **RATE_LIMIT_KBPS**: 100 kbps (giới hạn băng thông)
- **ATTACK_BLOCK_PRIORITY**: 10 (priority cho rate limit rule)
- **ATTACK_BLOCK_PRIORITY + 1**: 11 (priority cho block rule)
- **VICTIM_WHITELIST_TTL**: 300 giây (5 phút)

### 4.3. Flow Management:
- **IDLE_TIMEOUT_FOR_STATS**: 2 giây (idle timeout cho flow rule)
- **DEFAULT_FLOW_PRIORITY**: 1 (priority cho flow rule thông thường)

---

## 5. CÁC TRẠNG THÁI CỦA FLOW

```
1. ACTIVE: Flow đang hoạt động bình thường
   └─ is_blocked = False, không có rate limit

2. RATE_LIMITED: Flow bị phát hiện tấn công, đang bị rate limit
   └─ Có meter rule trên switch, traffic bị giới hạn 100 kbps

3. BLOCKED: Flow vượt rate limit, bị block hoàn toàn
   └─ Có flow rule DROP (priority=11) trên switch
   └─ Trong blocked_flows set

4. EXPIRED: Flow rule hết hạn trên switch
   └─ Được xóa khỏi self.flows
```

---

## 6. TIMING METRICS

### 6.1. Detection Time:
- **Định nghĩa**: Thời gian từ khi flow bắt đầu đến khi phát hiện tấn công
- **Công thức**: `detection_time_ms = (detection_time - flow_start_time) * 1000`
- **Được ghi nhận**: Khi `_handle_attack_detection()` được gọi

### 6.2. Response Time:
- **Định nghĩa**: Thời gian từ khi phát hiện (rate limit) đến khi block hoàn toàn
- **Công thức**: `response_time_ms = (block_time - detected_at) * 1000`
- **Được ghi nhận**: Khi `_block_flow_completely()` được gọi

---

## 7. VICTIM VÀ ATTACKER MANAGEMENT

### 7.1. Victim Whitelist:
- **Mục đích**: Tránh false positive khi IP bị tấn công
- **Cơ chế**: 
  - Khi phát hiện tấn công, dst_ip được thêm vào victim_ips
  - TTL = 300 giây
  - Flows từ victim IP được bỏ qua trong phân tích
  - Rate limits của victim được xóa tự động

### 7.2. Attacker Blacklist:
- **Mục đích**: Tracking các IP đã từng tấn công
- **Cơ chế**:
  - Khi phát hiện tấn công, src_ip được thêm vào attacker_ips
  - Lưu timestamp phát hiện lần đầu
  - Dùng để kiểm tra khi thêm victim (không thêm attacker vào victim list)

---

## 8. LUỒNG DỮ LIỆU TỔNG QUAN

```
┌─────────────┐
│   Switch    │
│  (OpenFlow) │
└──────┬──────┘
       │ Packet-In
       ▼
┌─────────────────────────────────────┐
│      SDN IDPS Controller             │
│                                      │
│  1. Parse Packet                     │
│  2. Update Flow Stats                │
│  3. Install Flow Rule                │
│  4. Send Packet-Out                  │
└──────┬──────────────────────────────┘
       │
       │ Monitor Thread (7s)
       ▼
┌─────────────────────────────────────┐
│   Analyze Active Flows              │
│                                      │
│  1. Extract Features                │
│  2. Preprocess                      │
│  3. ML Model Prediction             │
│  4. If Attack Detected:             │
│     ├─ Rate Limit                   │
│     └─ Monitor for Exceed           │
└──────┬──────────────────────────────┘
       │
       │ If Rate Limit Exceeded
       ▼
┌─────────────────────────────────────┐
│   Block Flow Completely            │
│                                      │
│  1. Install DROP Rule              │
│  2. Cleanup Rate Limit Rules       │
│  3. Update Blocked Flows            │
└──────┬──────────────────────────────┘
       │
       │ WebSocket Events
       ▼
┌─────────────────────────────────────┐
│      Web Dashboard                 │
│                                      │
│  - Real-time Updates               │
│  - Statistics                      │
│  - Attack Alerts                   │
└─────────────────────────────────────┘
```

---

## 9. XỬ LÝ LỖI VÀ EDGE CASES

### 9.1. Model chưa load:
- Nếu model = None, bỏ qua xử lý PacketIn
- Log warning và tiếp tục hoạt động

### 9.2. Switch ngắt kết nối:
- Xóa datapath khỏi self.datapaths
- Cleanup topology data liên quan
- Xóa flows liên quan đến switch đó

### 9.3. Flow không đủ điều kiện phân tích:
- Chờ đủ DETECTION_MIN_PACKETS và DETECTION_MIN_DURATION
- Kiểm tra DETECTION_INTERVAL trước khi phân tích lại

### 9.4. Victim TTL hết hạn:
- Tự động xóa khỏi victim_ips
- Flow từ IP này có thể được phân tích lại

---

## 10. TỐI ƯU HÓA VÀ HIỆU SUẤT

### 10.1. Flow Rule Caching:
- Tạo flow rule ngay khi packet đầu tiên đến
- Giảm số lượng Packet-In events

### 10.2. Batch Analysis:
- Phân tích nhiều flows cùng lúc trong monitor thread
- Giảm overhead của ML model

### 10.3. Rate Limiting Strategy:
- Bắt đầu với rate limit (không block ngay)
- Chỉ block khi vượt ngưỡng
- Giảm false positive

### 10.4. Topology Caching:
- Lưu topology data trong memory
- Chỉ update khi có thay đổi

---

## KẾT LUẬN

Hệ thống SDN IDPS hoạt động theo mô hình reactive-proactive:
- **Reactive**: Xử lý Packet-In events từ switches
- **Proactive**: Phân tích flows định kỳ bằng ML model
- **Adaptive**: Tự động điều chỉnh (rate limit → block) dựa trên hành vi

Luồng hoạt động được thiết kế để:
1. Phát hiện tấn công sớm (early detection)
2. Giảm thiểu false positive (victim whitelist)
3. Ngăn chặn hiệu quả (rate limit → block)
4. Giám sát real-time (Web Dashboard)
5. Quản lý topology tự động

