# Phish-Detection-LLM
基于微型本地LLM的钓鱼邮件检测与隐私风险评估系统

本项目用于课程任务与工程实践，结合 NLP / LLM 与 Web 技术，对上传邮件进行自动化分析，包括：

- 钓鱼邮件检测
- URL 风险分析
- 本地 LLM 推理
- 邮件隐私性评估
- API 使用安全建议

支持 GPU 推理，未来可拓展为完整安全产品原型。

---

## 一、功能概览（对应课程需求）

✅ 邮件上传功能  
✅ 特征提取功能（文本 / URL / 风险词）  
✅ 恶意检测功能（本地 LLM + 辅助规则）  
✅ 结果可视化展示  

✅ 额外创新模块：

- 🛡 隐私敏感度检测
- 🚨 API 使用安全建议
- 🤖 本地微型LLM推理

---

## 二、技术栈（已对齐 AI 实习标准）

### 后端
- Python 3.10
- FastAPI
- PyTorch + CUDA
- Transformers (Huggingface)
- BeautifulSoup4
- Scikit-learn

### 前端
- HTML + CSS + JavaScript
- fetch API
- 可随时升级到 React + Tailwind

### 模型可选
| 模块 | 模型 |
|------|------|
| 钓鱼检测 | DistilBERT / TinyBERT |
| 隐私评估 | MiniLM / 自定义规则 |
| 本地 LLM | Phi-2 / TinyLlama / DistilGPT |

---

## 三、项目结构

```text
Phish-Detection-LLM/
│
├── backend/
│   ├── main.py                 # FastAPI主入口
│   │
│   ├── api/
│   │   └── routes.py            # 路由分离
│   │
│   ├── core/
│   │   ├── parser/
│   │   │   └── eml_parser.py
│   │   │
│   │   ├── llm/
│   │   │   ├── local_llm.py       # 本地推理
│   │   │   └── bert_detector.py
│   │   │
│   │   ├── privacy/
│   │   │   └── privacy_guard.py    # 隐私模块
│   │   │
│   │   ├── url_extractor.py
│   │   └── pipeline/
│   │       └── fusion.py         # 融合逻辑
│   │
│   └── requirements.txt
│
├── frontend/
│   ├── index.html
│   ├── main.js
│   └── style.css
│
├── environment.yml
├── README.md
└── demo_samples/
