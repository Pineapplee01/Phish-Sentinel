"""
Phishing Sentinel - 全局路径配置

所有项目路径在此统一定义，避免硬编码路径散落各处
"""

from pathlib import Path
import os

# ═══════════════════════════════════════════════════════════════
# 项目根目录（自动检测）
# ═══════════════════════════════════════════════════════════════

def _find_project_root() -> Path:
    """
    查找项目根目录（包含 config/ 或 backend/ 的目录）
    支持从任意子目录运行
    """
    current = Path(__file__).resolve().parent
    
    # 向上查找，直到找到项目根目录标志
    for parent in [current] + list(current.parents):
        # 检查是否包含关键目录/文件
        if (parent / "backend").exists() or (parent / "config").exists():
            if (parent / "requirements.txt").exists() or (parent / "readme.md").exists():
                return parent
    
    # 如果找不到，返回 config 的父目录
    return current.parent


# 项目根目录
ROOT_DIR = _find_project_root()


# ═══════════════════════════════════════════════════════════════
# 主要目录
# ═══════════════════════════════════════════════════════════════

# 后端代码
BACKEND_DIR = ROOT_DIR / "backend"
CORE_DIR = BACKEND_DIR / "core"
DETECTORS_DIR = CORE_DIR / "detectors"

# 前端代码
FRONTEND_DIR = ROOT_DIR / "frontend"

# 模型目录
MODELS_DIR = ROOT_DIR / "models"
DISTILBERT_BASE_DIR = MODELS_DIR / "distilbert-base-uncased"
DISTILBERT_FINETUNED_DIR = MODELS_DIR / "distilbert-phishing"

# 数据集目录
DATASET_DIR = ROOT_DIR / "dataset"
PHISHING_DATASET_DIR = DATASET_DIR / "Phishing-Email-Dataset"

# 脚本目录
SCRIPTS_DIR = ROOT_DIR / "scripts"

# 测试目录
TESTS_DIR = ROOT_DIR / "tests"

# 文档目录
DOCS_DIR = ROOT_DIR / "docs"

# 配置目录
CONFIG_DIR = ROOT_DIR / "config"

# 日志目录
LOGS_DIR = ROOT_DIR / "logs"

# 缓存目录
CACHE_DIR = ROOT_DIR / ".cache"


# ═══════════════════════════════════════════════════════════════
# 模型文件路径
# ═══════════════════════════════════════════════════════════════

# 预训练模型
DISTILBERT_MODEL_NAME = "distilbert-base-uncased"

# 微调模型检查点
def get_checkpoint_path(name: str = "best") -> Path:
    """获取模型检查点路径"""
    return DISTILBERT_FINETUNED_DIR / f"checkpoint-{name}"

# 模型配置文件
FINETUNED_CONFIG_PATH = DISTILBERT_FINETUNED_DIR / "config.json"


# ═══════════════════════════════════════════════════════════════
# 数据集文件路径
# ═══════════════════════════════════════════════════════════════

DATASET_FILES = {
    "nazario": PHISHING_DATASET_DIR / "Nazario.csv",
    "ceas_08": PHISHING_DATASET_DIR / "CEAS_08.csv",
    "enron": PHISHING_DATASET_DIR / "Enron.csv",
    "ling": PHISHING_DATASET_DIR / "Ling.csv",
    "nigerian_fraud": PHISHING_DATASET_DIR / "Nigerian_Fraud.csv",
    "spamassasin": PHISHING_DATASET_DIR / "SpamAssasin.csv",
}


# ═══════════════════════════════════════════════════════════════
# 辅助函数
# ═══════════════════════════════════════════════════════════════

def ensure_dir(path: Path) -> Path:
    """确保目录存在，不存在则创建"""
    path.mkdir(parents=True, exist_ok=True)
    return path


def is_model_available(model_dir: Path = DISTILBERT_FINETUNED_DIR) -> bool:
    """检查微调模型是否可用"""
    config_file = model_dir / "config.json"
    return config_file.exists()


def get_relative_path(path: Path, base: Path = ROOT_DIR) -> str:
    """获取相对于项目根目录的路径"""
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


# ═══════════════════════════════════════════════════════════════
# 路径验证（启动时检查）
# ═══════════════════════════════════════════════════════════════

def validate_paths() -> dict:
    """验证关键路径是否存在"""
    paths_status = {
        "root": ROOT_DIR.exists(),
        "backend": BACKEND_DIR.exists(),
        "core": CORE_DIR.exists(),
        "models": MODELS_DIR.exists(),
        "dataset": DATASET_DIR.exists(),
        "finetuned_model": is_model_available(),
    }
    return paths_status


def print_paths():
    """打印所有配置路径（调试用）"""
    print("=" * 60)
    print("Phishing Sentinel - 路径配置")
    print("=" * 60)
    print(f"项目根目录:      {ROOT_DIR}")
    print(f"后端目录:        {BACKEND_DIR}")
    print(f"核心模块:        {CORE_DIR}")
    print(f"检测器目录:      {DETECTORS_DIR}")
    print(f"模型目录:        {MODELS_DIR}")
    print(f"数据集目录:      {DATASET_DIR}")
    print(f"微调模型可用:    {is_model_available()}")
    print("=" * 60)


# 导出所有路径常量
__all__ = [
    # 目录
    "ROOT_DIR",
    "BACKEND_DIR", 
    "CORE_DIR",
    "DETECTORS_DIR",
    "FRONTEND_DIR",
    "MODELS_DIR",
    "DISTILBERT_BASE_DIR",
    "DISTILBERT_FINETUNED_DIR",
    "DATASET_DIR",
    "PHISHING_DATASET_DIR",
    "SCRIPTS_DIR",
    "TESTS_DIR",
    "DOCS_DIR",
    "CONFIG_DIR",
    "LOGS_DIR",
    "CACHE_DIR",
    # 常量
    "DISTILBERT_MODEL_NAME",
    "DATASET_FILES",
    # 函数
    "ensure_dir",
    "is_model_available",
    "get_relative_path",
    "get_checkpoint_path",
    "validate_paths",
    "print_paths",
]


if __name__ == "__main__":
    print_paths()
    print("\n路径验证结果:")
    for name, exists in validate_paths().items():
        status = "✓" if exists else "✗"
        print(f"  {status} {name}")
