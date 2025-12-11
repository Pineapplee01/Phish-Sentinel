"""
Phishing Sentinel - 规则检测器 (rule_detector.py)

基于规则引擎的钓鱼邮件检测
文件名: rule_detector.py
类名: RuleDetector
快捷函数: rule_detect()
"""

from __future__ import annotations
import re
from typing import Dict, List, Any
from urllib.parse import urlparse


class RuleDetector:
    """
    基于规则的钓鱼邮件检测器
    
    检测维度：
    - 文本关键词
    - URL 特征
    - 邮件头异常
    """
    
    TEXT_SUSPICIOUS_KEYWORDS = [
        "verify", "password", "urgent", "suspend", "confirm", "account",
        "click here", "immediately", "expire", "update", "validate",
        "unauthorized", "security alert", "action required"
    ]
    
    SUSPICIOUS_DOMAINS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly"]
    
    WEIGHTS = {
        "text_keywords": 15,
        "url_anchor_mismatch": 20,
        "suspicious_domain": 15,
        "header_mismatch": 20,
        "many_urls": 10,
        "ip_url": 20,
    }
    
    THRESHOLDS = {
        "suspicious": 30,
        "malicious": 60,
    }

    def __init__(self):
        self.name = "RuleDetector v1.0"

    def get_name(self) -> str:
        return self.name

    def detect(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """
        执行规则检测
        
        Args:
            parsed_email: 解析后的邮件数据
            
        Returns:
            检测结果
        """
        signals = []
        signals.extend(self._check_text(parsed_email))
        signals.extend(self._check_urls(parsed_email))
        signals.extend(self._check_headers(parsed_email))
        
        risk_score = min(100, sum(s["weight"] for s in signals))
        
        if risk_score >= self.THRESHOLDS["malicious"]:
            risk_level = "malicious"
        elif risk_score >= self.THRESHOLDS["suspicious"]:
            risk_level = "suspicious"
        else:
            risk_level = "safe"
            
        explanation = self._explain(signals, risk_level)
        
        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "signals": signals,
            "explanation": explanation,
        }

    def _check_text(self, parsed: Dict) -> List[Dict]:
        """检查文本中的可疑关键词"""
        signals = []
        full_text = parsed.get("full_text", "").lower()
        
        found = [kw for kw in self.TEXT_SUSPICIOUS_KEYWORDS if kw.lower() in full_text]
        if found:
            signals.append({
                "name": "suspicious_keywords",
                "weight": self.WEIGHTS["text_keywords"],
                "description": f"Suspicious keywords: {', '.join(found[:5])}",
            })
        return signals

    def _check_urls(self, parsed: Dict) -> List[Dict]:
        """检查 URL 特征"""
        signals = []
        urls = parsed.get("urls", [])
        
        if len(urls) > 5:
            signals.append({
                "name": "many_urls",
                "weight": self.WEIGHTS["many_urls"],
                "description": f"Too many URLs ({len(urls)})",
            })
        
        for url_info in urls:
            url = url_info.get("url", "") if isinstance(url_info, dict) else str(url_info)
            anchor = url_info.get("anchor_text", "") if isinstance(url_info, dict) else ""
            
            try:
                domain = urlparse(url).netloc.lower()
                
                # 检查锚文本与实际链接是否匹配
                if anchor and anchor.startswith(("http://", "https://")):
                    anchor_domain = urlparse(anchor).netloc.lower()
                    if anchor_domain and anchor_domain != domain:
                        signals.append({
                            "name": "url_anchor_mismatch",
                            "weight": self.WEIGHTS["url_anchor_mismatch"],
                            "description": f"Anchor shows {anchor_domain}, links to {domain}",
                        })
                
                # 检查短链接服务
                for sd in self.SUSPICIOUS_DOMAINS:
                    if domain == sd or domain.endswith("." + sd):
                        signals.append({
                            "name": "suspicious_domain",
                            "weight": self.WEIGHTS["suspicious_domain"],
                            "description": f"Short URL service: {domain}",
                        })
                        break
                
                # 检查 IP 地址 URL
                if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain.split(":")[0]):
                    signals.append({
                        "name": "ip_url",
                        "weight": self.WEIGHTS["ip_url"],
                        "description": f"IP address URL: {domain}",
                    })
            except:
                pass
                
        return signals

    def _check_headers(self, parsed: Dict) -> List[Dict]:
        """检查邮件头异常"""
        signals = []
        headers = parsed.get("headers", {})
        
        from_addr = headers.get("from", "").lower()
        reply_to = headers.get("reply_to", "").lower()
        
        if from_addr and reply_to and from_addr != reply_to:
            from_d = re.search(r"@([\w\.-]+)", from_addr)
            reply_d = re.search(r"@([\w\.-]+)", reply_to)
            if from_d and reply_d and from_d.group(1) != reply_d.group(1):
                signals.append({
                    "name": "header_mismatch",
                    "weight": self.WEIGHTS["header_mismatch"],
                    "description": "From/Reply-To domain mismatch",
                })
        return signals

    def _explain(self, signals: List[Dict], risk_level: str) -> str:
        """生成可读解释"""
        if not signals:
            return "No suspicious features detected."
        
        level_text = {
            "safe": "Low risk",
            "suspicious": "Medium risk",
            "malicious": "High risk",
        }
        return f"{level_text.get(risk_level, 'Unknown')} - {len(signals)} signals detected"


def rule_detect(parsed_email: Dict[str, Any]) -> Dict[str, Any]:
    """快捷函数：规则检测"""
    return RuleDetector().detect(parsed_email)


# 兼容旧接口（别名）
RuleBasedDetector = RuleDetector
detect_risk = rule_detect
