"""
Phishing Sentinel - 微调 BERT 检测器 (finetuned_bert_detector.py)

负责加载和使用微调后的 DistilBERT 模型进行钓鱼邮件分类
文件名: finetuned_bert_detector.py
类名: FinetunedBertDetector
快捷函数: finetuned_bert_detect(), get_finetuned_bert_detector()
"""

from __future__ import annotations
import sys
import os
from pathlib import Path
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

# 尝试导入全局路径配置
try:
    sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))
    from config.paths import MODELS_DIR, DISTILBERT_FINETUNED_DIR, DISTILBERT_BASE_DIR
except ImportError:
    # 回退到相对路径
    MODELS_DIR = Path(__file__).parent.parent.parent.parent / "models"
    DISTILBERT_FINETUNED_DIR = MODELS_DIR / "distilbert-phishing"
    DISTILBERT_BASE_DIR = MODELS_DIR / "distilbert-base-uncased"


class FinetunedBertDetector:
    """
    基于微调 DistilBERT 的钓鱼邮件检测器
    
    使用微调后的模型进行二分类：
    - 0: 正常邮件 (legitimate)
    - 1: 钓鱼邮件 (phishing)
    """
    
    def __init__(self, model_path: Optional[str] = None, device: str = "cpu"):
        """
        初始化微调 BERT 检测器
        
        Args:
            model_path: 模型路径，默认使用 models/distilbert-phishing
            device: 运行设备，"cpu" 或 "cuda"
        """
        self.model_path = Path(model_path) if model_path else DISTILBERT_FINETUNED_DIR
        self.device = device
        self.model = None
        self.tokenizer = None
        self._loaded = False
        
        # 分类标签
        self.labels = {0: "legitimate", 1: "phishing"}
        
    def load(self) -> bool:
        """
        延迟加载模型（节省启动时间）
        
        Returns:
            是否加载成功
        """
        if self._loaded:
            return True
            
        try:
            from transformers import (
                DistilBertForSequenceClassification,
                DistilBertTokenizer,
            )
            import torch
            
            logger.info(f"Loading model from {self.model_path}")
            
            # 检查模型是否存在
            if not self.model_path.exists():
                logger.warning(f"Model not found at {self.model_path}, using pretrained base")
                if DISTILBERT_BASE_DIR.exists():
                    self.model_path = DISTILBERT_BASE_DIR
                else:
                    logger.error("No model available!")
                    return False
            
            # 加载 tokenizer
            self.tokenizer = DistilBertTokenizer.from_pretrained(
                str(self.model_path),
                local_files_only=True,
            )
            
            # 加载模型
            self.model = DistilBertForSequenceClassification.from_pretrained(
                str(self.model_path),
                num_labels=2,
                local_files_only=True,
            )
            
            self.model.to(self.device)
            self.model.eval()
            
            self._loaded = True
            logger.info(f"Model loaded successfully on {self.device}")
            return True
            
        except ImportError as e:
            logger.error(f"Missing dependencies: {e}")
            logger.info("Install with: pip install transformers torch")
            return False
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False
    
    def predict(self, text: str) -> Dict[str, Any]:
        """
        预测单条文本
        
        Args:
            text: 邮件文本内容
            
        Returns:
            预测结果
        """
        if not self._loaded and not self.load():
            return {
                "error": "Model not loaded",
                "label": "unknown",
                "confidence": 0.0,
            }
        
        import torch
        
        try:
            inputs = self.tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=512,
                padding=True,
            )
            
            inputs = {k: v.to(self.device) for k, v in inputs.items()}
            
            with torch.no_grad():
                outputs = self.model(**inputs)
                logits = outputs.logits
                probabilities = torch.softmax(logits, dim=-1)
                
            pred_idx = torch.argmax(probabilities, dim=-1).item()
            confidence = probabilities[0][pred_idx].item()
            
            return {
                "label": self.labels[pred_idx],
                "label_id": pred_idx,
                "confidence": round(confidence, 4),
                "probabilities": {
                    "legitimate": round(probabilities[0][0].item(), 4),
                    "phishing": round(probabilities[0][1].item(), 4),
                },
            }
            
        except Exception as e:
            logger.error(f"Prediction failed: {e}")
            return {
                "error": str(e),
                "label": "unknown",
                "confidence": 0.0,
            }
    
    def predict_batch(self, texts: list[str], batch_size: int = 8) -> list[Dict[str, Any]]:
        """批量预测"""
        results = []
        for i in range(0, len(texts), batch_size):
            batch = texts[i:i + batch_size]
            for text in batch:
                results.append(self.predict(text))
        return results
    
    def is_loaded(self) -> bool:
        return self._loaded
    
    def get_model_info(self) -> Dict[str, Any]:
        return {
            "model_path": str(self.model_path),
            "device": self.device,
            "loaded": self._loaded,
            "labels": self.labels,
        }


# 全局单例
_finetuned_bert_detector: Optional[FinetunedBertDetector] = None


def get_finetuned_bert_detector(device: str = "cpu") -> FinetunedBertDetector:
    """获取微调 BERT 检测器单例"""
    global _finetuned_bert_detector
    if _finetuned_bert_detector is None:
        _finetuned_bert_detector = FinetunedBertDetector(device=device)
    return _finetuned_bert_detector


def finetuned_bert_detect(text: str, device: str = "cpu") -> Dict[str, Any]:
    """快捷函数：使用微调模型预测钓鱼邮件"""
    detector = get_finetuned_bert_detector(device)
    return detector.predict(text)


# 兼容旧接口（别名）
MLDetector = FinetunedBertDetector
get_ml_detector = get_finetuned_bert_detector
predict_phishing = finetuned_bert_detect
