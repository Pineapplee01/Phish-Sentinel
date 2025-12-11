"""
Phishing Sentinel - Pydantic 数据模型定义

按照 v1 设计文档，定义 API 输入/输出的数据结构。
"""

from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Any


# ═══════════════════════════════════════════════════════════════
# 解析结果模型
# ═══════════════════════════════════════════════════════════════

class UrlInfo(BaseModel):
    """URL 信息"""
    url: str
    anchor_text: str = ""
    domain: str = ""


class EmailHeaders(BaseModel):
    """邮件头信息"""
    from_addr: str = Field(default="", alias="from")
    reply_to: str = ""

    class Config:
        populate_by_name = True


class EmailMeta(BaseModel):
    """邮件元信息"""
    file_type: str = ""
    content_type: str = ""
    num_urls: int = 0
    num_parts: int = 0


class ParsedEmail(BaseModel):
    """解析后的邮件结构"""
    subject: str = ""
    body_text: str = ""
    full_text: str = ""
    urls: List[UrlInfo] = []
    headers: Dict[str, str] = {}
    meta: EmailMeta = EmailMeta()


# ═══════════════════════════════════════════════════════════════
# 检测结果模型
# ═══════════════════════════════════════════════════════════════

class DetectionSignals(BaseModel):
    """检测信号"""
    text: Dict[str, Any] = {}
    url: Dict[str, Any] = {}
    header: Dict[str, Any] = {}


class DetectionResult(BaseModel):
    """风险检测结果"""
    risk_score: int = Field(ge=0, le=100, description="风险分数 0-100")
    risk_level: str = Field(description="风险等级: safe/suspicious/malicious")
    signals: DetectionSignals = DetectionSignals()
    explanation: List[str] = []


# ═══════════════════════════════════════════════════════════════
# 隐私评估模型
# ═══════════════════════════════════════════════════════════════

class PrivacySignals(BaseModel):
    """隐私信号"""
    sensitive_keywords: List[str] = []
    brand_mentions: List[str] = []
    pii_types: List[str] = []
    request_actions: int = 0


class PrivacyResult(BaseModel):
    """隐私评估结果"""
    privacy_score: int = Field(ge=0, le=100, description="隐私风险分数 0-100")
    privacy_level: str = Field(description="隐私级别: low/medium/high")
    allow_cloud_api: bool = Field(description="是否允许使用云端 API")
    detected_pii: List[str] = []
    signals: PrivacySignals = PrivacySignals()
    explanation: List[str] = []


# ═══════════════════════════════════════════════════════════════
# API 响应模型
# ═══════════════════════════════════════════════════════════════

class AnalysisResponse(BaseModel):
    """完整分析响应"""
    success: bool = True
    filename: str = ""
    parsed: Dict[str, Any] = {}
    privacy: Dict[str, Any] = {}
    detection: Dict[str, Any] = {}


class HealthResponse(BaseModel):
    """健康检查响应"""
    status: str = "healthy"
    version: str = "1.0.0"
    modules: Dict[str, str] = {}


class TextAnalysisRequest(BaseModel):
    """文本分析请求"""
    text: str = Field(..., description="要分析的邮件文本")
    subject: Optional[str] = Field(default=None, description="邮件主题")


class ErrorResponse(BaseModel):
    """错误响应"""
    success: bool = False
    error: str
    detail: Optional[str] = None


__all__ = [
    "UrlInfo", "EmailHeaders", "EmailMeta", "ParsedEmail",
    "DetectionSignals", "DetectionResult",
    "PrivacySignals", "PrivacyResult",
    "AnalysisResponse", "HealthResponse", "TextAnalysisRequest", "ErrorResponse",
]
