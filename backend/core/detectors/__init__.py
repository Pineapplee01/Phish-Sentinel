"""
Phishing Sentinel - 检测器模块

所有检测器的统一入口

文件与接口对应关系：
| 文件名                      | 类名                  | 快捷函数                      |
|-----------------------------|-----------------------|-------------------------------|
| rule_detector.py            | RuleDetector          | rule_detect()                 |
| finetuned_bert_detector.py  | FinetunedBertDetector | finetuned_bert_detect()       |
| distil_bert_detector.py     | DistilBertDetector    | distil_bert_detect()          |
| hybrid_detector.py          | HybridDetector        | hybrid_detect()               |
"""

# rule_detector.py - 规则检测器
from .rule_detector import (
    RuleDetector,
    rule_detect,
    # 兼容旧接口
    RuleBasedDetector,
    detect_risk,
)

# finetuned_bert_detector.py - 微调 BERT 检测器
from .finetuned_bert_detector import (
    FinetunedBertDetector,
    get_finetuned_bert_detector,
    finetuned_bert_detect,
    # 兼容旧接口
    MLDetector,
    get_ml_detector,
    predict_phishing,
)

# distil_bert_detector.py - DistilBERT 检测器
from .distil_bert_detector import (
    DistilBertDetector,
    get_distil_bert_detector,
    distil_bert_detect,
    # 兼容旧接口
    QuickMLDetector,
    get_quick_detector,
    quick_predict,
)

# hybrid_detector.py - 混合检测器 (暂未实现)
# 注意：HybridDetector 暂时未实现，使用 app.py 中的 _perform_detection 函数代替

__all__ = [
    # ===== 新接口（推荐使用）=====
    # 规则检测器 (rule_detector.py)
    "RuleDetector",
    "rule_detect",
    
    # 微调 BERT 检测器 (finetuned_bert_detector.py)
    "FinetunedBertDetector",
    "get_finetuned_bert_detector",
    "finetuned_bert_detect",
    
    # DistilBERT 检测器 (distil_bert_detector.py)
    "DistilBertDetector",
    "get_distil_bert_detector",
    "distil_bert_detect",
    
    # ===== 兼容旧接口 =====
    "RuleBasedDetector",
    "detect_risk",
    "MLDetector",
    "get_ml_detector",
    "predict_phishing",
    "QuickMLDetector",
    "get_quick_detector",
    "quick_predict",
]
