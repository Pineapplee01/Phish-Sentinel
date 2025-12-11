"""
Phishing Sentinel - 全局设置配置

应用级别的配置参数
"""

from typing import Literal


# ═══════════════════════════════════════════════════════════════
# 服务配置
# ═══════════════════════════════════════════════════════════════

# API 服务
API_HOST = "127.0.0.1"
API_PORT = 8000
API_VERSION = "1.2.0"

# 前端服务
FRONTEND_HOST = "127.0.0.1"
FRONTEND_PORT = 8501


# ═══════════════════════════════════════════════════════════════
# 检测配置
# ═══════════════════════════════════════════════════════════════

# 默认检测模式
DEFAULT_DETECTION_MODE: Literal["rule", "ml", "hybrid"] = "rule"

# 风险等级阈值
RISK_THRESHOLDS = {
    "safe": (0, 30),           # 0-29: 安全
    "suspicious": (30, 60),    # 30-59: 可疑
    "malicious": (60, 100),    # 60-100: 恶意
}

# 混合检测权重
HYBRID_WEIGHTS = {
    "rule": 0.4,    # 规则检测权重
    "ml": 0.6,      # ML 检测权重
}


# ═══════════════════════════════════════════════════════════════
# 模型配置
# ═══════════════════════════════════════════════════════════════

# DistilBERT 配置
MODEL_CONFIG = {
    "model_name": "distilbert-base-uncased",
    "max_length": 512,
    "batch_size": 16,
    "num_labels": 2,
    "learning_rate": 2e-5,
    "epochs": 3,
}

# 快速检测器配置
QUICK_ML_CONFIG = {
    "similarity_threshold": 0.7,
    "keyword_weight": 0.3,
    "embedding_weight": 0.7,
}


# ═══════════════════════════════════════════════════════════════
# 隐私配置
# ═══════════════════════════════════════════════════════════════

# 敏感信息模式
SENSITIVE_PATTERNS = {
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "phone": r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b",
}


# ═══════════════════════════════════════════════════════════════
# 日志配置
# ═══════════════════════════════════════════════════════════════

LOG_CONFIG = {
    "level": "INFO",
    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    "file_enabled": False,
}


# 导出配置
__all__ = [
    "API_HOST",
    "API_PORT", 
    "API_VERSION",
    "FRONTEND_HOST",
    "FRONTEND_PORT",
    "DEFAULT_DETECTION_MODE",
    "RISK_THRESHOLDS",
    "HYBRID_WEIGHTS",
    "MODEL_CONFIG",
    "QUICK_ML_CONFIG",
    "SENSITIVE_PATTERNS",
    "LOG_CONFIG",
]
