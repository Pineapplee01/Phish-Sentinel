"""
Phishing Sentinel - DistilBERT 检测器 (distil_bert_detector.py)

支持两种模式：
1. 微调模型推理（如果存在 distilbert-phishing）
2. 基于嵌入相似度的检测（使用预训练模型）

文件名: distil_bert_detector.py
类名: DistilBertDetector
快捷函数: distil_bert_detect(), get_distil_bert_detector()
"""

from __future__ import annotations
import sys
import re
from pathlib import Path
from typing import Dict, Any, Optional, List
import logging

logger = logging.getLogger(__name__)

# 尝试导入全局路径配置
try:
    sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))
    from config.paths import MODELS_DIR, DISTILBERT_FINETUNED_DIR, DISTILBERT_BASE_DIR
    from config.settings import QUICK_ML_CONFIG
except ImportError:
    MODELS_DIR = Path(__file__).parent.parent.parent.parent / "models"
    DISTILBERT_FINETUNED_DIR = MODELS_DIR / "distilbert-phishing"
    DISTILBERT_BASE_DIR = MODELS_DIR / "distilbert-base-uncased"
    QUICK_ML_CONFIG = {"similarity_threshold": 0.7, "keyword_weight": 0.3, "embedding_weight": 0.7}


class DistilBertDetector:
    """
    DistilBERT 检测器
    
    自动选择最佳检测方式：
    - 如果有微调模型 → 使用分类模型
    - 否则 → 使用嵌入相似度 + 规则增强
    """
    
    # 钓鱼邮件典型特征短语
    PHISHING_INDICATORS = [
        "verify your account immediately",
        "your account has been suspended",
        "click here to confirm your identity",
        "urgent action required",
        "password will expire",
        "unusual sign-in activity",
        "your account will be closed",
        "confirm your payment information",
        "you have won a prize",
        "update your billing information",
        "security alert notification",
        "unauthorized access detected",
    ]
    
    # 正常邮件特征短语
    LEGITIMATE_INDICATORS = [
        "meeting scheduled for tomorrow",
        "please find attached the report",
        "thank you for your email",
        "looking forward to hearing from you",
        "as discussed in our meeting",
        "here is the document you requested",
        "please review and let me know",
        "hope this email finds you well",
    ]
    
    def __init__(self, device: str = "cpu", fast_mode: bool = True):
        self.device = device
        self.model = None
        self.tokenizer = None
        self._loaded = False
        self._use_finetuned = False
        self.torch = None
        self.fast_mode = fast_mode  # 快速模式，仅使用关键词检测
        
        # 检查是否有微调模型
        if DISTILBERT_FINETUNED_DIR.exists() and (DISTILBERT_FINETUNED_DIR / "config.json").exists():
            self.model_path = DISTILBERT_FINETUNED_DIR
            self._use_finetuned = True
            logger.info("Using fine-tuned model")
        else:
            self.model_path = DISTILBERT_BASE_DIR
            self._use_finetuned = False
            logger.info("Using pre-trained model with embedding similarity")
    
    def load(self) -> bool:
        """加载模型"""
        if self._loaded:
            return True
        
        try:
            from transformers import AutoTokenizer, DistilBertModel, DistilBertForSequenceClassification
            import torch
            
            self.torch = torch
            logger.info(f"Loading model from {self.model_path}")
            
            # 加载 tokenizer（使用 AutoTokenizer 支持 Fast tokenizer）
            self.tokenizer = AutoTokenizer.from_pretrained(
                str(self.model_path),
                local_files_only=True,
            )
            
            if self._use_finetuned:
                self.model = DistilBertForSequenceClassification.from_pretrained(
                    str(self.model_path),
                    local_files_only=True,
                )
            else:
                self.model = DistilBertModel.from_pretrained(
                    str(self.model_path),
                    local_files_only=True,
                )
                self._compute_indicator_embeddings()
            
            self.model.to(self.device)
            self.model.eval()
            self._loaded = True
            
            logger.info(f"Model loaded on {self.device}")
            return True
            
        except ImportError as e:
            logger.error(f"Missing dependencies: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    def _compute_indicator_embeddings(self):
        """预计算指示器短语的嵌入"""
        self.phishing_embeddings = []
        self.legitimate_embeddings = []
        
        with self.torch.no_grad():
            for phrase in self.PHISHING_INDICATORS:
                emb = self._get_embedding(phrase)
                if emb is not None:
                    self.phishing_embeddings.append(emb)
            
            for phrase in self.LEGITIMATE_INDICATORS:
                emb = self._get_embedding(phrase)
                if emb is not None:
                    self.legitimate_embeddings.append(emb)
        
        if self.phishing_embeddings:
            self.phishing_embeddings = self.torch.stack(self.phishing_embeddings)
        if self.legitimate_embeddings:
            self.legitimate_embeddings = self.torch.stack(self.legitimate_embeddings)
    
    def _get_embedding(self, text: str):
        """获取文本嵌入"""
        inputs = self.tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True,
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        
        with self.torch.no_grad():
            outputs = self.model(**inputs)
            embedding = outputs.last_hidden_state[:, 0, :]
        
        return embedding.squeeze(0)
    
    def _cosine_similarity(self, a, b):
        """计算余弦相似度"""
        return self.torch.nn.functional.cosine_similarity(a.unsqueeze(0), b, dim=1)
    
    def _fast_keyword_detection(self, text: str) -> Dict[str, Any]:
        """快速关键词检测，无需加载BERT模型"""
        text_lower = text.lower()
        
        # 检测钓鱼指示器
        phishing_matches = []
        for phrase in self.PHISHING_INDICATORS:
            if phrase.lower() in text_lower:
                phishing_matches.append(phrase)
        
        # 检测正常邮件指示器
        legitimate_matches = []
        for phrase in self.LEGITIMATE_INDICATORS:
            if phrase.lower() in text_lower:
                legitimate_matches.append(phrase)
        
        # 计算分数 - 调整权重让差异更明显
        phishing_score = len(phishing_matches) * 0.4  # 增加钓鱼短语权重
        legitimate_score = len(legitimate_matches) * 0.3  # 增加合法短语权重
        
        # 额外关键词检测
        suspicious_keywords = [
            "urgent", "verify", "suspend", "confirm", "click", "immediately", 
            "expire", "password", "account", "security", "alert", "winner"
        ]
        
        keyword_count = sum(1 for kw in suspicious_keywords if kw in text_lower)
        keyword_score = min(keyword_count * 0.15, 0.6)  # 增加关键词权重
        
        # URL 相关的额外检测
        url_suspicious_score = 0
        if any(word in text_lower for word in ["http", "https", "click here", "link"]):
            url_suspicious_score = 0.2
        
        # 紧急性检测
        urgency_score = 0
        urgency_words = ["urgent", "immediately", "expire", "suspend", "asap"]
        urgency_count = sum(1 for word in urgency_words if word in text_lower)
        if urgency_count > 0:
            urgency_score = min(urgency_count * 0.2, 0.4)
        
        # 综合评分
        final_score = phishing_score + keyword_score + url_suspicious_score + urgency_score - legitimate_score
        final_score = max(0, min(1, final_score))
        
        label = "phishing" if final_score > 0.5 else "legitimate"
        
        return {
            "label": label,
            "confidence": final_score if label == "phishing" else (1 - final_score),
            "probabilities": {
                "phishing": final_score,
                "legitimate": 1 - final_score
            },
            "method": "fast_keyword",
            "details": {
                "phishing_matches": phishing_matches,
                "legitimate_matches": legitimate_matches,
                "keyword_count": keyword_count,
                "urgency_count": urgency_count,
                "url_suspicious": url_suspicious_score > 0,
                "rule_boost": keyword_score + urgency_score + url_suspicious_score,
                "score_breakdown": {
                    "phishing_phrases": phishing_score,
                    "keywords": keyword_score,
                    "urgency": urgency_score,
                    "url_suspicious": url_suspicious_score,
                    "legitimate_penalty": -legitimate_score
                }
            }
        }

    def predict(self, text: str) -> Dict[str, Any]:
        """预测文本是否为钓鱼邮件"""
        # 快速模式：仅使用关键词检测
        if self.fast_mode:
            return self._fast_keyword_detection(text)
            
        # 完整模式：尝试加载BERT模型
        if not self._loaded and not self.load():
            logger.warning("BERT模型加载失败，回退到快速关键词检测")
            return self._fast_keyword_detection(text)
        
        try:
            if self._use_finetuned:
                return self._predict_finetuned(text)
            else:
                return self._predict_similarity(text)
                
        except Exception as e:
            logger.error(f"BERT预测失败: {e}，回退到快速关键词检测")
            return self._fast_keyword_detection(text)
    
    def detect(self, text: str) -> Dict[str, Any]:
        """
        检测接口（与其他检测器保持一致）
        
        Args:
            text: 邮件文本
            
        Returns:
            检测结果，包含 risk_score, risk_level, signals, explanation
        """
        result = self.predict(text)
        
        if "error" in result:
            return {
                "risk_score": 0,
                "risk_level": "unknown",
                "signals": [],
                "explanation": f"检测失败: {result.get('error', 'Unknown error')}",
            }
        
        # 转换为统一格式
        phishing_prob = result.get("probabilities", {}).get("phishing", 0)
        risk_score = int(phishing_prob * 100)
        
        if risk_score >= 60:
            risk_level = "malicious"
        elif risk_score >= 30:
            risk_level = "suspicious"
        else:
            risk_level = "safe"
        
        signals = []
        details = result.get("details", {})
        
        if details.get("rule_boost", 0) > 0:
            signals.append({
                "name": "keyword_match",
                "weight": int(details["rule_boost"] * 100),
                "description": "检测到钓鱼关键词",
            })
        
        method = result.get("method", "unknown")
        confidence = result.get("confidence", 0)
        
        explanation = f"AI 模型判定: {result.get('label', 'unknown')} (置信度: {confidence:.1%}, 方法: {method})"
        
        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "signals": signals,
            "explanation": explanation,
            "ml_details": result,
        }
    
    def _predict_finetuned(self, text: str) -> Dict[str, Any]:
        """使用微调模型预测"""
        inputs = self.tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=512,
            padding=True,
        )
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        
        with self.torch.no_grad():
            outputs = self.model(**inputs)
            probs = self.torch.softmax(outputs.logits, dim=-1)
        
        pred_idx = self.torch.argmax(probs, dim=-1).item()
        confidence = probs[0][pred_idx].item()
        
        labels = {0: "legitimate", 1: "phishing"}
        
        return {
            "label": labels.get(pred_idx, "unknown"),
            "label_id": pred_idx,
            "confidence": round(confidence, 4),
            "probabilities": {
                "legitimate": round(probs[0][0].item(), 4),
                "phishing": round(probs[0][1].item(), 4),
            },
            "method": "finetuned_classification",
        }
    
    def _predict_similarity(self, text: str) -> Dict[str, Any]:
        """使用嵌入相似度预测"""
        text_embedding = self._get_embedding(text)
        
        # 计算与钓鱼指示器的相似度
        phishing_sims = self._cosine_similarity(text_embedding, self.phishing_embeddings)
        max_phishing_sim = phishing_sims.max().item()
        avg_phishing_sim = phishing_sims.mean().item()
        
        # 计算与正常邮件指示器的相似度
        legit_sims = self._cosine_similarity(text_embedding, self.legitimate_embeddings)
        max_legit_sim = legit_sims.max().item()
        avg_legit_sim = legit_sims.mean().item()
        
        # 加权计算
        phishing_score = 0.6 * max_phishing_sim + 0.4 * avg_phishing_sim
        legit_score = 0.6 * max_legit_sim + 0.4 * avg_legit_sim
        
        total = phishing_score + legit_score + 0.001
        phishing_prob = phishing_score / total
        legit_prob = legit_score / total
        
        # 规则增强
        rule_boost = self._rule_based_boost(text)
        phishing_prob = min(1.0, phishing_prob + rule_boost)
        legit_prob = max(0.0, 1.0 - phishing_prob)
        
        if phishing_prob > 0.5:
            label = "phishing"
            confidence = phishing_prob
        else:
            label = "legitimate"
            confidence = legit_prob
        
        return {
            "label": label,
            "label_id": 1 if label == "phishing" else 0,
            "confidence": round(confidence, 4),
            "probabilities": {
                "legitimate": round(legit_prob, 4),
                "phishing": round(phishing_prob, 4),
            },
            "method": "embedding_similarity",
            "details": {
                "max_phishing_similarity": round(max_phishing_sim, 4),
                "max_legitimate_similarity": round(max_legit_sim, 4),
                "rule_boost": round(rule_boost, 4),
            },
        }
    
    def _rule_based_boost(self, text: str) -> float:
        """基于规则的额外加权"""
        boost = 0.0
        text_lower = text.lower()
        
        high_risk_words = [
            "verify", "suspended", "urgent", "immediately", "expire",
            "click here", "confirm your", "update your", "security alert",
            "unauthorized", "action required", "account will be",
        ]
        
        for word in high_risk_words:
            if word in text_lower:
                boost += 0.05
        
        url_patterns = [
            r"bit\.ly", r"tinyurl", r"goo\.gl",
            r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        ]
        for pattern in url_patterns:
            if re.search(pattern, text_lower):
                boost += 0.1
        
        return min(0.3, boost)
    
    def is_loaded(self) -> bool:
        return self._loaded
    
    def get_model_info(self) -> Dict[str, Any]:
        return {
            "model_path": str(self.model_path),
            "device": self.device,
            "loaded": self._loaded,
            "method": "finetuned" if self._use_finetuned else "embedding_similarity",
        }


# 全局单例
_distil_bert_detector: Optional[DistilBertDetector] = None


def get_distil_bert_detector(device: str = "cpu") -> DistilBertDetector:
    """获取 DistilBERT 检测器单例"""
    global _distil_bert_detector
    if _distil_bert_detector is None:
        _distil_bert_detector = DistilBertDetector(device=device)
    return _distil_bert_detector


def distil_bert_detect(text: str) -> Dict[str, Any]:
    """快捷函数：使用 DistilBERT 检测"""
    detector = get_distil_bert_detector()
    return detector.predict(text)


# 兼容旧接口（别名）
QuickMLDetector = DistilBertDetector
get_quick_detector = get_distil_bert_detector
quick_predict = distil_bert_detect
