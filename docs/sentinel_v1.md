# Phishing Sentinel v1.0 - 系统架构与设计文档

## 1. 项目概述 (Project Overview)
Phishing Sentinel 是一个基于 AI 与启发式规则的钓鱼邮件检测系统。本项目旨在构建一个模块化、可扩展的安全检测平台，通过对邮件内容的深度解析、特征提取与风险评估，为用户提供实时的安全反馈。

## 2. 系统架构 (System Architecture)
本系统采用经典的 **B/S (Browser/Server)** 架构，遵循 **关注点分离 (Separation of Concerns)** 原则。

*   **前端 (Frontend)**：作为纯粹的展示层 (Presentation Layer)，负责用户交互与数据可视化，保持无状态 (Stateless)。
*   **后端 (Backend)**：作为业务逻辑层 (Business Logic Layer)，负责请求路由、数据处理与核心算法调度。

## 3. 模块详细设计 (Module Design)

### 3.1 前端模块 (Frontend)
*   **定位**：用户交互界面，作为系统的“哑终端”。
*   **核心职责**：
    1.  **文件上传**：提供直观的界面供用户选择并上传邮件文件（.eml, .txt）。
    2.  **数据传输**：将用户输入封装为标准 HTTP POST 请求发送至后端 API。
    3.  **结果展示**：接收后端返回的 JSON 数据，并将其渲染为可视化的风险报告（如风险等级、高亮关键词）。
*   **设计约束**：前端不包含任何业务逻辑、风险判断规则或模型代码。

### 3.2 后端入口 (Entry Point - `main.py`)
*   **定位**：API 网关与请求路由器 (Router)。
*   **核心职责**：
    1.  **请求分发**：接收前端请求，验证数据格式 (Schema Validation)。
    2.  **流程编排**：按顺序调用 Parser -> Privacy -> Detector 模块。
    3.  **响应封装**：将各模块的处理结果汇总为统一的响应格式返回给前端。
*   **设计原则**：保持轻量级，不包含具体算法逻辑，仅负责模块间的“胶水”工作。

### 3.3 核心业务模块 (Core Domain)

#### A. 解析器 (`core/parser.py`)
*   **定位**：数据标准化与特征提取层。
*   **核心职责**：
    *   **输入**：原始邮件文件流。
    *   **处理**：清洗数据，提取正文文本、发件人信息、URL 链接等关键特征。
    *   **输出**：标准化的结构化数据对象 (Normalized Data Object)。
*   **工程目标**：**稳定性**。无论后端模型如何迭代，解析器的输出格式应保持向后兼容，确保系统健壮性。

#### B. 检测引擎 (`core/detector.py`)
*   **定位**：风险评估核心，AI 价值载体。
*   **核心职责**：
    *   **输入**：标准化文本与特征列表。
    *   **处理**：执行检测算法，计算风险分数 (Risk Score)。
    *   **输出**：风险等级 (Safe/Suspicious/Malicious) 及置信度。
*   **演进路线**：
    1.  **v1.0**：基于关键词匹配与 URL 黑名单的启发式规则。
    2.  **v2.0**：引入轻量级 NLP 模型 (如 DistilBERT) 进行语义分析。
    3.  **v3.0**：多模型融合 (Ensemble) 与本地 LLM 推理。

#### C. 隐私卫士 (`core/privacy.py`)
*   **定位**：合规性与数据路由控制。
*   **核心职责**：
    *   **输入**：邮件文本内容。
    *   **处理**：检测敏感信息（PII，如身份证号、手机号、密码等）。
    *   **输出**：隐私评分 (Privacy Score, 0-100) 及处理建议。
*   **决策逻辑**：
    *   **高隐私风险**：强制使用本地模型推理，禁止数据出网。
    *   **低隐私风险**：允许调用云端高级 API 进行辅助检测。

## 4. 数据流向 (Data Flow)

```mermaid
graph LR
    User[用户] -->|上传文件| Frontend[前端 UI]
    Frontend -->|POST /analyze| Main[后端 API (main.py)]
    
    subgraph Backend Processing
        Main -->|原始数据| Parser[解析器]
        Parser -->|结构化文本| Privacy[隐私评估]
        
        Privacy -->|通过/本地模式| Detector[检测引擎]
        
        Detector -->|风险报告| Main
    end
    
    Main -->|JSON 结果| Frontend
    Frontend -->|可视化渲染| User
```

## 5. 项目目录结构 (Directory Structure)

```text
phishing_sentinel/
│
├── frontend/               # 前端资源
│   ├── index.html          # 入口页面
│   ├── css/                # 样式文件
│   └── js/                 # 交互逻辑
│
├── backend/                # 后端服务
│   ├── main.py             # FastAPI 应用入口
│   ├── schemas.py          # Pydantic 数据模型定义
│   │
│   └── core/               # 核心逻辑包
│       ├── __init__.py
│       ├── parser.py       # 邮件解析模块
│       ├── detector.py     # 风险检测模块
│       └── privacy.py      # 隐私评估模块
│
├── models/                 # 模型仓库
│   └── distilbert/         # 本地预训练模型权重
│
├── docs/                   # 项目文档
│   
├── dataset/                # 测试数据集
├── requirements.txt        # 项目依赖清单

```


