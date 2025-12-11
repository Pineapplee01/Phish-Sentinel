"""
Phishing Sentinel - Core Module

核心模块导出：
- parser: 邮件解析
- privacy: 隐私分析
- detectors: 所有检测器（规则、ML、混合）

检测器文件与接口对应关系：
| 文件名                      | 类名                  | 快捷函数                      |
|-----------------------------|-----------------------|-------------------------------|
| rule_detector.py            | RuleDetector          | rule_detect()                 |
| finetuned_bert_detector.py  | FinetunedBertDetector | finetuned_bert_detect()       |
| distil_bert_detector.py     | DistilBertDetector    | distil_bert_detect()          |
| hybrid_detector.py          | HybridDetector        | hybrid_detect()               |
"""

from .parser import parse_email
from .privacy import PrivacyAnalyzer, analyze_privacy

# 从 detectors 目录导入检测器
try:
    from .detectors import (
        # 规则检测器 (rule_detector.py)
        RuleDetector,
        rule_detect,
        RuleBasedDetector,  # 兼容旧接口
        detect_risk,        # 兼容旧接口
        
        # 微调 BERT 检测器 (finetuned_bert_detector.py)
        FinetunedBertDetector,
        get_finetuned_bert_detector,
        finetuned_bert_detect,
        MLDetector,         # 兼容旧接口
        get_ml_detector,    # 兼容旧接口
        predict_phishing,   # 兼容旧接口
        
        # DistilBERT 检测器 (distil_bert_detector.py)
        DistilBertDetector,
        get_distil_bert_detector,
        distil_bert_detect,
        QuickMLDetector,    # 兼容旧接口
        get_quick_detector, # 兼容旧接口
        quick_predict,      # 兼容旧接口
        
        # 混合检测器 (hybrid_detector.py)
        HybridDetector,
        hybrid_detect,
        detect_hybrid,      # 兼容旧接口
    )
    DETECTORS_AVAILABLE = True
except ImportError as e:
    DETECTORS_AVAILABLE = False
    RuleDetector = None
    rule_detect = None
    RuleBasedDetector = None
    detect_risk = None
    FinetunedBertDetector = None
    get_finetuned_bert_detector = None
    finetuned_bert_detect = None
    MLDetector = None
    get_ml_detector = None
    predict_phishing = None
    DistilBertDetector = None
    get_distil_bert_detector = None
    distil_bert_detect = None
    QuickMLDetector = None
    get_quick_detector = None
    quick_predict = None
    HybridDetector = None
    hybrid_detect = None
    detect_hybrid = None


__all__ = [
    # Parser
    "parse_email",
    
    # Privacy
    "PrivacyAnalyzer",
    "analyze_privacy",
    
    # 规则检测器 (rule_detector.py)
    "RuleDetector",
    "rule_detect",
    "RuleBasedDetector",
    "detect_risk",
    
    # 微调 BERT 检测器 (finetuned_bert_detector.py)
    "FinetunedBertDetector",
    "get_finetuned_bert_detector",
    "finetuned_bert_detect",
    "MLDetector",
    "get_ml_detector",
    "predict_phishing",
    
    # DistilBERT 检测器 (distil_bert_detector.py)
    "DistilBertDetector",
    "get_distil_bert_detector",
    "distil_bert_detect",
    "QuickMLDetector",
    "get_quick_detector",
    "quick_predict",
    
    # 混合检测器 (hybrid_detector.py)
    "HybridDetector",
    "hybrid_detect",
    "detect_hybrid",
    
    # Flags
    "DETECTORS_AVAILABLE",
]
