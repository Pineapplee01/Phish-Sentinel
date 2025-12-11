"""调试路径问题"""
import sys
from pathlib import Path

# 模拟从 quick_detector.py 的位置计算路径
file_path = Path("d:/SCU/2025Fall/CT/phishing_sentinel/backend/core/detectors/quick_detector.py")
project_root = file_path.parent.parent.parent.parent

print(f"File path: {file_path}")
print(f"Project root: {project_root}")
print(f"Project root exists: {project_root.exists()}")

# 添加到 sys.path
sys.path.insert(0, str(project_root))

# 测试导入
try:
    from config.paths import MODELS_DIR, DISTILBERT_BASE_DIR
    print(f"\nMODELS_DIR: {MODELS_DIR}")
    print(f"MODELS_DIR exists: {MODELS_DIR.exists()}")
    print(f"DISTILBERT_BASE_DIR: {DISTILBERT_BASE_DIR}")
    print(f"DISTILBERT_BASE_DIR exists: {DISTILBERT_BASE_DIR.exists()}")
except ImportError as e:
    print(f"Import error: {e}")
    
    # 回退路径
    MODELS_DIR = project_root / "models"
    DISTILBERT_BASE_DIR = MODELS_DIR / "distilbert-base-uncased"
    print(f"\nFallback MODELS_DIR: {MODELS_DIR}")
    print(f"Fallback MODELS_DIR exists: {MODELS_DIR.exists()}")
    print(f"Fallback DISTILBERT_BASE_DIR: {DISTILBERT_BASE_DIR}")
    print(f"Fallback DISTILBERT_BASE_DIR exists: {DISTILBERT_BASE_DIR.exists()}")

# 列出模型目录内容
if DISTILBERT_BASE_DIR.exists():
    print(f"\nModel files:")
    for f in DISTILBERT_BASE_DIR.iterdir():
        print(f"  {f.name}")
