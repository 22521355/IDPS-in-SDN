"""
Configuration constants for SDN IDPS
====================================
Chứa các hằng số và cấu hình cho hệ thống.
"""

# OpenFlow timeouts and priorities
IDLE_TIMEOUT_FOR_STATS = 2
DEFAULT_FLOW_PRIORITY = 1
ATTACK_BLOCK_PRIORITY = 10

# Model path
MODEL_PATH = r'model/LSTM_FL.h5'

# Rate limit settings (kbps)
RATE_LIMIT_KBPS = 100  # Giới hạn 100 kbps cho traffic nghi ngờ tấn công

# Detection parameters
DETECTION_MIN_PACKETS = 10
DETECTION_MIN_DURATION = 1.0
DETECTION_INTERVAL = 5.0

# Model feature columns - thứ tự phải khớp với model đã train
MODEL_FEATURE_COLUMNS = [
    'pktcount', 'bytecount', 'dur', 'dur_nsec', 'tot_dur', 'flows', 'packetins',
    'pktperflow', 'byteperflow', 'pktrate', 'tx_bytes', 'rx_bytes', 'tx_kbps',
    'rx_kbps', 'tot_kbps', 'protocol', 'port_no', 'duration_sec',
    'pkt_per_sec', 'byte_per_pkt', 'rx_tx_ratio', 'byte_rate', 'pairflow'
]

# Class labels for model prediction
CLASS_LABELS = ['BENIGN', 'MALICIOUS']

# Victim TTL (seconds) - thời gian IP được đánh dấu là victim
VICTIM_WHITELIST_TTL = 300  # 5 phút (giữ tên constant để tương thích)

# Attack history limit
MAX_ATTACK_HISTORY = 1000
