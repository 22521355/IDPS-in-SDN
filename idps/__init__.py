"""
IDPS (Intrusion Detection and Prevention System) Module
========================================================
Module chứa các thành phần chính của hệ thống phát hiện và ngăn chặn xâm nhập.

Các submodule:
- config: Các hằng số và cấu hình
- model_loader: Load TensorFlow model
- detection: Logic phát hiện tấn công (DetectionMixin)
- mitigation: Logic xử lý tấn công (MitigationMixin)  
- topology: Quản lý topology mạng (TopologyMixin)
"""

# Không import tất cả ở đây để tránh circular import và dependency issues
# Các module sẽ được import trực tiếp khi cần

__all__ = [
    'config',
    'model_loader', 
    'detection',
    'mitigation',
    'topology',
]
