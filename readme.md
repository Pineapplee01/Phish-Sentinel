# 🛡️ Phishing Sentinel

> 钓鱼邮件智能检测系统 - 基于规则引擎 + AI 模型的邮件安全分析

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-green.svg)](https://fastapi.tiangolo.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.30-red.svg)](https://streamlit.io)

## 📋 功能特性

| 功能 | 说明 |
|------|------|
| 📧 邮件解析 | 支持 .eml / .html / .txt 格式 |
| 🔒 隐私评估 | 检测敏感信息 (PII)，决定处理方式 |
| ⚠️ 规则检测 | 基于规则的钓鱼特征识别（快速） |
| 🤖 AI 检测 | 基于 DistilBERT 的智能分析（可选） |
| 🔀 混合检测 | 规则 + AI 双引擎（最准确） |

## 🏗️ 项目结构

```
phishing_sentinel/
├── backend/                    # 后端服务
│   ├── main.py                 # FastAPI 入口
│   ├── schemas.py              # Pydantic 数据模型
│   └── core/                   # 核心模块
│       ├── parser.py           # 邮件解析器
│       ├── detector.py         # 规则检测器
│       ├── ml_detector.py      # ML 模型检测器
│       ├── hybrid_detector.py  # 混合检测器
│       ├── privacy.py          # 隐私分析器
│       └── __init__.py         # 模块导出
│
├── frontend/                   # 前端界面
│   └── app.py                  # Streamlit 应用
│
├── models/                     # ML 模型
│   ├── distilbert-base-uncased/  # 预训练模型
│   └── distilbert-phishing/      # 微调后模型（训练后生成）
│
├── dataset/                    # 训练数据
│   ├── phishing/               # 钓鱼邮件样本
│   ├── legitimate/             # 正常邮件样本
│   └── README.md               # 数据集说明
│
├── scripts/                    # 工具脚本
│   └── train_model.py          # 模型训练脚本
│
├── extension/                  # Chrome 扩展（开发中）
│
├── 启动服务.bat                # 一键启动
├── 停止服务.bat                # 一键停止
├── start.ps1                   # PowerShell 启动脚本
├── stop.ps1                    # PowerShell 停止脚本
└── requirements.txt            # Python 依赖
```

## 🚀 快速开始

### 1. 环境准备

```bash
# 创建 Conda 环境
conda create -n phish-sentinel python=3.10 -y
conda activate phish-sentinel

# 安装依赖
pip install -r requirements.txt
```

### 2. 启动服务

**方式 A：一键启动（推荐）**

双击 `启动服务.bat` 即可同时启动后端和前端。

**方式 B：手动启动**

```bash
# 终端 1：启动后端
cd backend
python main.py

# 终端 2：启动前端
streamlit run frontend/app.py
```

### 3. 访问服务

| 服务 | 地址 |
|------|------|
| 🌐 前端界面 | http://localhost:8501 |
| 🔧 后端 API | http://localhost:8000 |
| 📚 API 文档 | http://localhost:8000/docs |

## 🤖 启用 AI 检测（可选）

### 1. 安装 ML 依赖

```bash
# CPU 版本
pip install torch transformers

# GPU 版本 (CUDA 11.8)
pip install torch --index-url https://download.pytorch.org/whl/cu118
pip install transformers
```

### 2. 准备训练数据

将邮件样本放入 `dataset/` 目录：
- `dataset/phishing/` - 钓鱼邮件 (.txt)
- `dataset/legitimate/` - 正常邮件 (.txt)

### 3. 训练模型

```bash
python scripts/train_model.py --epochs 3 --batch-size 16
```

训练完成后，模型保存至 `models/distilbert-phishing/`。

### 4. 使用 AI 检测

在 API 调用时添加 `mode` 参数：

```bash
# 规则检测（默认）
curl -X POST "http://localhost:8000/analyze?mode=rule" -F "file=@email.txt"

# AI 检测
curl -X POST "http://localhost:8000/analyze?mode=ml" -F "file=@email.txt"

# 混合检测（推荐）
curl -X POST "http://localhost:8000/analyze?mode=hybrid" -F "file=@email.txt"
```

## 📊 API 接口

### POST /analyze

上传邮件文件进行检测。

**参数：**
- `file`: 邮件文件 (.eml / .txt / .html)
- `mode`: 检测模式 (rule / ml / hybrid)

**返回示例：**

```json
{
  "success": true,
  "filename": "suspicious_email.eml",
  "parsed": {
    "subject": "Urgent: Verify Your Account",
    "body_text": "...",
    "urls": [{"url": "http://bit.ly/xxx", "anchor_text": "Click here"}],
    "headers": {"from": "support@bank-secure.com", "reply_to": "scam@evil.com"}
  },
  "privacy": {
    "privacy_score": 25,
    "privacy_level": "medium",
    "allow_cloud_api": true,
    "detected_pii": [{"type": "email", "count": 2}]
  },
  "detection": {
    "risk_score": 75,
    "risk_level": "malicious",
    "signals": [
      {"name": "suspicious_keywords", "weight": 15, "description": "Found: urgent, verify, account"},
      {"name": "suspicious_domain", "weight": 15, "description": "Short URL service: bit.ly"},
      {"name": "header_mismatch", "weight": 20, "description": "From/Reply-To domain mismatch"}
    ],
    "explanation": "High risk - 3 signals detected"
  }
}
```

### POST /analyze/text

直接分析文本内容（无需上传文件）。

### GET /health

服务健康检查。

### GET /ml/status

查看 ML 模型状态。

## 🔧 配置说明

### 后端端口

修改 `backend/main.py` 最后一行：

```python
uvicorn.run("main:app", host="0.0.0.0", port=8000)
```

### 前端端口

修改启动命令：

```bash
streamlit run frontend/app.py --server.port 8501
```

### Python 环境路径

修改 `start.ps1` 中的 `$PYTHON_PATH` 变量。

## 📝 开发说明

### 添加新的检测规则

编辑 `backend/core/detector.py`：

```python
class RuleBasedDetector:
    TEXT_SUSPICIOUS_KEYWORDS = [
        # 添加新关键词
        "your_new_keyword",
    ]
```

### 自定义隐私检测

编辑 `backend/core/privacy.py`：

```python
class PrivacyAnalyzer:
    PII_PATTERNS = {
        # 添加新的 PII 模式
        "custom_pattern": r"your_regex_pattern",
    }
```

## 📄 License

MIT License

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！
