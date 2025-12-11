"""
Phishing Sentinel - Streamlit 前端界面 v1.1

优化特性：
- 现代化 UI 设计，动态风险仪表盘
- 实时检测状态反馈
- 历史记录功能
- 深色/浅色主题支持
"""

import io
import time
from datetime import datetime
from typing import Optional

import requests
import streamlit as st

# ═══════════════════════════════════════════════════════════════
# 页面配置
# ═══════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="🛡️ Phishing Sentinel",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ═══════════════════════════════════════════════════════════════
# 初始化 Session State
# ═══════════════════════════════════════════════════════════════

if "history" not in st.session_state:
    st.session_state.history = []
if "result" not in st.session_state:
    st.session_state.result = None
if "theme" not in st.session_state:
    st.session_state.theme = "light"

# ═══════════════════════════════════════════════════════════════
# 自定义样式
# ═══════════════════════════════════════════════════════════════

st.markdown(
    """
    <style>
    /* 主题色 */
    :root {
        --safe-color: #10b981;
        --safe-bg: #d1fae5;
        --suspicious-color: #f59e0b;
        --suspicious-bg: #fef3c7;
        --malicious-color: #ef4444;
        --malicious-bg: #fee2e2;
        --card-bg: #ffffff;
        --card-shadow: 0 4px 20px rgba(0,0,0,0.08);
        --border-radius: 16px;
    }
    
    /* 顶部标题区 */
    .header-container {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 2rem;
        border-radius: var(--border-radius);
        margin-bottom: 2rem;
        text-align: center;
        color: white;
    }
    .header-container h1 {
        margin: 0;
        font-size: 2.5rem;
        font-weight: 700;
    }
    .header-container p {
        margin: 0.5rem 0 0 0;
        opacity: 0.9;
    }
    
    /* 主卡片样式 */
    .main-card {
        background: var(--card-bg);
        padding: 1.5rem;
        border-radius: var(--border-radius);
        box-shadow: var(--card-shadow);
        margin-bottom: 1rem;
        transition: transform 0.2s ease, box-shadow 0.2s ease;
    }
    .main-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 30px rgba(0,0,0,0.12);
    }
    
    /* 风险仪表盘 */
    .risk-gauge {
        position: relative;
        width: 200px;
        height: 100px;
        margin: 0 auto;
        overflow: hidden;
    }
    .gauge-bg {
        position: absolute;
        width: 200px;
        height: 200px;
        border-radius: 50%;
        background: conic-gradient(
            var(--safe-color) 0deg 60deg,
            var(--suspicious-color) 60deg 120deg,
            var(--malicious-color) 120deg 180deg,
            #e5e7eb 180deg 360deg
        );
        top: 0;
    }
    .gauge-mask {
        position: absolute;
        width: 140px;
        height: 140px;
        background: white;
        border-radius: 50%;
        top: 30px;
        left: 30px;
    }
    
    /* 风险等级颜色 */
    .risk-safe { 
        color: var(--safe-color); 
        background: var(--safe-bg);
        border-left: 4px solid var(--safe-color); 
    }
    .risk-suspicious { 
        color: var(--suspicious-color); 
        background: var(--suspicious-bg);
        border-left: 4px solid var(--suspicious-color); 
    }
    .risk-malicious { 
        color: var(--malicious-color); 
        background: var(--malicious-bg);
        border-left: 4px solid var(--malicious-color); 
    }
    
    /* 分数显示 */
    .score-display {
        text-align: center;
        padding: 1rem;
    }
    .score-number {
        font-size: 64px;
        font-weight: 800;
        line-height: 1;
        margin: 0;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
    }
    .score-number.safe { background: linear-gradient(135deg, #10b981 0%, #059669 100%); -webkit-background-clip: text; background-clip: text; }
    .score-number.suspicious { background: linear-gradient(135deg, #f59e0b 0%, #d97706 100%); -webkit-background-clip: text; background-clip: text; }
    .score-number.malicious { background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); -webkit-background-clip: text; background-clip: text; }
    
    /* 状态标签 */
    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 8px 16px;
        border-radius: 20px;
        font-weight: 600;
        font-size: 14px;
    }
    .status-badge.safe { background: var(--safe-bg); color: #065f46; }
    .status-badge.suspicious { background: var(--suspicious-bg); color: #92400e; }
    .status-badge.malicious { background: var(--malicious-bg); color: #991b1b; }
    
    /* 信号卡片 */
    .signal-card {
        background: #fffbeb;
        border: 1px solid #fcd34d;
        padding: 12px 16px;
        border-radius: 12px;
        margin-bottom: 8px;
    }
    .signal-card .signal-name {
        font-weight: 600;
        color: #92400e;
        margin-bottom: 4px;
    }
    .signal-card .signal-desc {
        color: #78350f;
        font-size: 13px;
        margin: 0;
    }
    .signal-weight {
        background: #fcd34d;
        color: #78350f;
        padding: 2px 8px;
        border-radius: 10px;
        font-size: 12px;
        font-weight: 600;
    }
    
    /* 统计卡片 */
    .stat-card {
        background: linear-gradient(135deg, #f8fafc 0%, #f1f5f9 100%);
        padding: 1rem;
        border-radius: 12px;
        text-align: center;
    }
    .stat-value {
        font-size: 28px;
        font-weight: 700;
        color: #1e293b;
        margin: 0;
    }
    .stat-label {
        font-size: 12px;
        color: #64748b;
        margin: 4px 0 0 0;
    }
    
    /* 历史记录项 */
    .history-item {
        background: #f8fafc;
        padding: 12px;
        border-radius: 10px;
        margin-bottom: 8px;
        border-left: 3px solid #cbd5e1;
        cursor: pointer;
        transition: all 0.2s ease;
    }
    .history-item:hover {
        background: #f1f5f9;
        border-left-color: #667eea;
    }
    .history-item.safe { border-left-color: var(--safe-color); }
    .history-item.suspicious { border-left-color: var(--suspicious-color); }
    .history-item.malicious { border-left-color: var(--malicious-color); }
    
    /* 上传区域美化 */
    .upload-zone {
        border: 2px dashed #cbd5e1;
        border-radius: var(--border-radius);
        padding: 2rem;
        text-align: center;
        background: #f8fafc;
        transition: all 0.3s ease;
    }
    .upload-zone:hover {
        border-color: #667eea;
        background: #f5f3ff;
    }
    
    /* 动画 */
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    .analyzing {
        animation: pulse 1.5s ease-in-out infinite;
    }
    
    /* 隐藏 Streamlit 默认元素 */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    .stDeployButton {display: none;}
    </style>
    """,
    unsafe_allow_html=True,
)


# ═══════════════════════════════════════════════════════════════
# 页面标题
# ═══════════════════════════════════════════════════════════════

st.markdown(
    """
    <div class="header-container">
        <h1>🛡️ Phishing Sentinel</h1>
        <p>智能钓鱼邮件检测系统 v1.1</p>
    </div>
    """,
    unsafe_allow_html=True,
)


# ═══════════════════════════════════════════════════════════════
# 侧边栏 - 历史记录和设置
# ═══════════════════════════════════════════════════════════════

with st.sidebar:
    st.markdown("### ⚙️ 设置")
    
    api_endpoint = st.text_input(
        "后端地址",
        value="http://localhost:8000/analyze",
        help="FastAPI 后端的分析接口地址",
    )
    
    # 检测模式选择
    st.markdown("#### 🔍 检测模式")
    mode_labels = {
        "rule": "📋 规则检测（快速）",
        "ml": "🤖 DistilBERT AI 检测",
        "hybrid": "⚡ 混合检测（推荐）",
    }
    detection_mode = st.selectbox(
        "选择检测方式",
        options=["rule", "ml", "hybrid"],
        format_func=lambda x: mode_labels[x],
        index=0,
        help="rule=规则引擎, ml=DistilBERT模型, hybrid=规则+AI混合",
    )
    
    # 模式说明
    mode_info = {
        "rule": "使用规则引擎快速检测，无需 GPU",
        "ml": "使用 DistilBERT 深度学习模型分析",
        "hybrid": "结合规则 + AI 模型，准确率最高",
    }
    st.caption(f"💡 {mode_info.get(detection_mode, '')}")
    
    st.markdown("---")
    
    # 连接状态检测
    health_url = api_endpoint.rsplit("/", 1)[0] + "/health"
    ml_available = False
    try:
        health_resp = requests.get(health_url, timeout=2)
        if health_resp.status_code == 200:
            health_data = health_resp.json()
            ml_available = health_data.get("ml_available", False)
            st.success("🟢 后端服务已连接")
            if ml_available:
                st.caption("✅ AI 模型可用")
            else:
                st.caption("⚠️ AI 模型未加载")
        else:
            st.warning("🟡 后端响应异常")
    except Exception:
        st.error("🔴 后端服务未连接")
    
    st.markdown("---")
    
    # 历史记录
    st.markdown("### 📜 分析历史")
    
    if st.session_state.history:
        for i, item in enumerate(reversed(st.session_state.history[-10:])):  # 最近10条
            level = item.get("risk_level", "safe")
            emoji_map = {"safe": "✅", "suspicious": "⚠️", "malicious": "🚨"}
            emoji = emoji_map.get(level, "📧")
            
            col1, col2 = st.columns([4, 1])
            with col1:
                if st.button(
                    f"{emoji} {item['filename'][:20]}...",
                    key=f"hist_{i}",
                    use_container_width=True,
                ):
                    st.session_state.result = item["full_result"]
            with col2:
                st.caption(item.get("time", ""))
        
        if st.button("🗑️ 清空历史", use_container_width=True):
            st.session_state.history = []
            st.rerun()
    else:
        st.info("暂无分析记录")
    
    st.markdown("---")
    st.markdown("### 📖 使用说明")
    st.markdown(
        """
        1. **确保后端运行**
        2. **上传邮件文件**
        3. **查看检测结果**
        
        支持格式: `.eml` `.html` `.txt`
        """
    )


# ═══════════════════════════════════════════════════════════════
# 主区域布局
# ═══════════════════════════════════════════════════════════════

col_upload, col_result = st.columns([1, 2], gap="large")


# ───────────────────────────────────────────────────────────────
# 左侧：文件上传区
# ───────────────────────────────────────────────────────────────

with col_upload:
    st.markdown("### 📤 上传邮件文件")
    
    uploaded_file = st.file_uploader(
        "拖拽文件到此处或点击上传",
        type=["eml", "html", "htm", "txt"],
        help="支持 .eml / .html / .txt 格式",
        label_visibility="collapsed",
    )
    
    if uploaded_file:
        st.markdown(
            f"""
            <div style="background:#f0fdf4; border:1px solid #86efac; border-radius:10px; padding:12px; margin:10px 0;">
                <p style="margin:0; color:#166534;">📎 已选择: <strong>{uploaded_file.name}</strong></p>
                <p style="margin:4px 0 0 0; color:#15803d; font-size:12px;">大小: {len(uploaded_file.getvalue()) / 1024:.1f} KB</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    
    # 分析按钮
    analyze_btn = st.button(
        "🔍 开始智能分析",
        type="primary",
        use_container_width=True,
        disabled=not uploaded_file,
    )
    
    # 执行分析
    if analyze_btn and uploaded_file:
        progress_placeholder = st.empty()
        status_placeholder = st.empty()
        
        with progress_placeholder.container():
            progress_bar = st.progress(0)
            
        with status_placeholder.container():
            status_text = st.empty()
        
        try:
            # 阶段 1: 准备数据
            status_text.markdown("⏳ **正在准备数据...**")
            progress_bar.progress(20)
            time.sleep(0.3)
            
            buffer = io.BytesIO(uploaded_file.getvalue())
            files = {"file": (uploaded_file.name, buffer, "application/octet-stream")}
            
            # 阶段 2: 发送请求（包含检测模式）
            mode_name = {"rule": "规则", "ml": "AI 模型", "hybrid": "混合"}
            status_text.markdown(f"🔄 **正在使用{mode_name.get(detection_mode, '')}分析邮件...**")
            progress_bar.progress(50)
            
            # 添加 mode 查询参数
            request_url = f"{api_endpoint}?mode={detection_mode}"
            response = requests.post(request_url, files=files, timeout=60)
            response.raise_for_status()
            result = response.json()
            
            # 阶段 3: 处理结果
            status_text.markdown("✨ **正在生成报告...**")
            progress_bar.progress(80)
            time.sleep(0.2)
            
            st.session_state.result = result
            
            # 添加到历史记录
            history_item = {
                "filename": uploaded_file.name,
                "risk_level": result.get("detection", {}).get("risk_level", "safe"),
                "risk_score": result.get("detection", {}).get("risk_score", 0),
                "time": datetime.now().strftime("%H:%M"),
                "full_result": result,
            }
            st.session_state.history.append(history_item)
            
            progress_bar.progress(100)
            status_text.markdown("✅ **分析完成！**")
            time.sleep(0.5)
            
            # 清除进度显示
            progress_placeholder.empty()
            status_placeholder.empty()
            
            st.success("🎉 分析完成！请查看右侧结果")
            
        except requests.exceptions.ConnectionError:
            progress_placeholder.empty()
            status_placeholder.empty()
            st.error("❌ 无法连接后端服务")
            st.info("💡 请在终端运行: `cd backend && python main.py`")
        except requests.exceptions.Timeout:
            progress_placeholder.empty()
            status_placeholder.empty()
            st.error("❌ 请求超时，请稍后重试")
        except Exception as e:
            progress_placeholder.empty()
            status_placeholder.empty()
            st.error(f"❌ 分析失败：{e}")
    
    # 快速测试区
    st.markdown("---")
    st.markdown("### 🧪 快速测试")
    
    test_text = st.text_area(
        "输入可疑文本进行快速检测",
        placeholder="粘贴邮件正文或可疑链接...",
        height=100,
    )
    
    if st.button("⚡ 快速检测", use_container_width=True, disabled=not test_text):
        try:
            text_api = api_endpoint.rsplit("/", 1)[0] + f"/analyze/text?mode={detection_mode}"
            resp = requests.post(text_api, json={"text": test_text}, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            
            risk_score = result.get("detection", {}).get("risk_score", 0)
            risk_level = result.get("detection", {}).get("risk_level", "safe")
            model_type = result.get("detection", {}).get("model_type", "rule")
            
            emoji_map = {"safe": "✅", "suspicious": "⚠️", "malicious": "🚨"}
            color_map = {"safe": "#10b981", "suspicious": "#f59e0b", "malicious": "#ef4444"}
            
            # 显示使用的检测模式
            model_label = {"fine-tuned": "微调模型", "quick-ml": "DistilBERT", "rule-fallback": "规则(回退)"}.get(model_type, detection_mode)
            
            st.markdown(
                f"""
                <div style="background:#f8fafc; padding:1rem; border-radius:10px; border-left:4px solid {color_map.get(risk_level, '#6b7280')};">
                    <p style="margin:0; font-size:24px;">{emoji_map.get(risk_level, '📧')} 风险分数: <strong>{risk_score}</strong></p>
                    <p style="margin:4px 0 0 0; font-size:12px; color:#64748b;">检测方式: {model_label}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        except Exception as e:
            st.error(f"检测失败: {e}")


# ───────────────────────────────────────────────────────────────
# 右侧：分析结果展示
# ───────────────────────────────────────────────────────────────

with col_result:
    result = st.session_state.get("result")
    
    if not result:
        # 无结果时的占位提示
        st.markdown(
            """
            <div style="text-align:center; padding:5rem 2rem; background:linear-gradient(135deg, #f8fafc 0%, #f1f5f9 100%); border-radius:16px; border:2px dashed #cbd5e1;">
                <p style="font-size:64px; margin:0;">📧</p>
                <h3 style="color:#475569; margin:1rem 0 0.5rem 0;">等待分析</h3>
                <p style="color:#94a3b8; margin:0;">上传邮件文件后，检测结果将显示在这里</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        # ═══════════════════════════════════════════════════════════
        # 解析返回数据
        # ═══════════════════════════════════════════════════════════
        
        detection = result.get("detection", {})
        privacy = result.get("privacy", {})
        parsed = result.get("parsed", {})
        filename = result.get("filename", "未知文件")
        
        risk_score = detection.get("risk_score", 0)
        risk_level = detection.get("risk_level", "safe")
        signals = detection.get("signals", [])
        explanation = detection.get("explanation", "")
        
        privacy_score = privacy.get("privacy_score", 0)
        privacy_level = privacy.get("privacy_level", "low")
        allow_cloud = privacy.get("allow_cloud_api", True)
        detected_pii = privacy.get("detected_pii", [])
        
        # 风险等级映射
        level_config = {
            "safe": {"class": "safe", "label": "安全", "emoji": "✅", "color": "#10b981", "bg": "#d1fae5"},
            "suspicious": {"class": "suspicious", "label": "可疑", "emoji": "⚠️", "color": "#f59e0b", "bg": "#fef3c7"},
            "malicious": {"class": "malicious", "label": "危险", "emoji": "🚨", "color": "#ef4444", "bg": "#fee2e2"},
        }
        cfg = level_config.get(risk_level, level_config["safe"])
        
        # ═══════════════════════════════════════════════════════════
        # 风险评分主卡片
        # ═══════════════════════════════════════════════════════════
        
        st.markdown(
            f"""
            <div class="main-card" style="background:linear-gradient(135deg, {cfg['bg']} 0%, white 100%); border-left:5px solid {cfg['color']};">
                <div style="display:flex; align-items:center; gap:2rem; flex-wrap:wrap;">
                    <div class="score-display">
                        <p class="score-number {cfg['class']}">{risk_score}</p>
                        <p style="margin:8px 0 0 0; font-size:14px; color:#6b7280;">风险评分</p>
                    </div>
                    <div style="flex:1; min-width:200px;">
                        <span class="status-badge {cfg['class']}">{cfg['emoji']} {cfg['label']}</span>
                        <p style="color:#475569; margin:12px 0 0 0; font-size:15px;">{explanation}</p>
                        <p style="color:#94a3b8; margin:8px 0 0 0; font-size:13px;">📁 {filename}</p>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        
        # ═══════════════════════════════════════════════════════════
        # 统计指标卡片行
        # ═══════════════════════════════════════════════════════════
        
        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
        
        m1, m2, m3, m4 = st.columns(4)
        
        with m1:
            st.markdown(
                f"""
                <div class="stat-card">
                    <p class="stat-value">🔒 {privacy_score}</p>
                    <p class="stat-label">隐私风险分</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        
        with m2:
            num_urls = parsed.get("meta", {}).get("num_urls", 0)
            st.markdown(
                f"""
                <div class="stat-card">
                    <p class="stat-value">🔗 {num_urls}</p>
                    <p class="stat-label">提取的 URL</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        
        with m3:
            st.markdown(
                f"""
                <div class="stat-card">
                    <p class="stat-value">⚡ {len(signals)}</p>
                    <p class="stat-label">触发的信号</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        
        with m4:
            cloud_status = "✅ 允许" if allow_cloud else "❌ 禁止"
            st.markdown(
                f"""
                <div class="stat-card">
                    <p class="stat-value" style="font-size:20px;">☁️ {cloud_status}</p>
                    <p class="stat-label">云端分析</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
        
        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
        # ═══════════════════════════════════════════════════════════
        # 检测信号详情（Tab 布局）
        # ═══════════════════════════════════════════════════════════
        
        tab1, tab2, tab3, tab4 = st.tabs(["🎯 检测信号", "📧 邮件内容", "🔗 URL 分析", "🔒 隐私详情"])
        
        with tab1:
            if signals:
                for sig in signals:
                    sig_name = sig.get("name", "未知")
                    sig_weight = sig.get("weight", 0)
                    sig_desc = sig.get("description", "")
                    
                    st.markdown(
                        f"""
                        <div class="signal-card">
                            <div style="display:flex; justify-content:space-between; align-items:center;">
                                <span class="signal-name">{sig_name}</span>
                                <span class="signal-weight">+{sig_weight} 分</span>
                            </div>
                            <p class="signal-desc">{sig_desc}</p>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown(
                    """
                    <div style="text-align:center; padding:3rem; background:#f0fdf4; border-radius:12px;">
                        <p style="font-size:48px; margin:0;">✨</p>
                        <p style="color:#166534; margin:1rem 0 0 0;">未检测到可疑信号</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        
        with tab2:
            headers = parsed.get("headers", {})
            
            # 邮件头信息
            st.markdown("#### 📋 邮件头信息")
            
            info_cols = st.columns(2)
            with info_cols[0]:
                st.markdown(f"**📁 文件名：** `{filename}`")
                st.markdown(f"**📝 主题：** {parsed.get('subject', '无')}")
            with info_cols[1]:
                st.markdown(f"**👤 发件人：** {headers.get('from', '未知')}")
                st.markdown(f"**↩️ 回复地址：** {headers.get('reply_to', headers.get('from', '未知'))}")
            
            st.markdown("---")
            
            # 正文预览
            st.markdown("#### 📄 正文内容")
            body_text = parsed.get("body_text", "")
            if body_text:
                preview_text = body_text[:3000] + ("..." if len(body_text) > 3000 else "")
                st.text_area(
                    "邮件正文",
                    preview_text,
                    height=250,
                    label_visibility="collapsed",
                )
            else:
                st.info("📭 无正文内容")
        
        with tab3:
            urls = parsed.get("urls", [])
            
            if urls:
                st.markdown(f"#### 🔗 共检测到 {len(urls)} 个 URL")
                
                for i, url_info in enumerate(urls, 1):
                    url = url_info.get("url", "") if isinstance(url_info, dict) else str(url_info)
                    anchor = url_info.get("anchor_text", "") if isinstance(url_info, dict) else ""
                    
                    # 判断 URL 风险
                    is_suspicious = any(kw in url.lower() for kw in ["bit.ly", "tinyurl", "login", "verify", "secure"])
                    bg_color = "#fef3c7" if is_suspicious else "#f8fafc"
                    border_color = "#f59e0b" if is_suspicious else "#e2e8f0"
                    
                    st.markdown(
                        f"""
                        <div style="background:{bg_color}; border:1px solid {border_color}; border-radius:8px; padding:10px 14px; margin-bottom:8px;">
                            <div style="display:flex; gap:8px; align-items:flex-start;">
                                <span style="color:#6b7280; font-weight:600;">{i}.</span>
                                <div style="flex:1; word-break:break-all;">
                                    <code style="font-size:13px; color:#1e40af;">{url}</code>
                                    {f'<p style="margin:4px 0 0 0; color:#64748b; font-size:12px;">🏷️ 锚文本: {anchor}</p>' if anchor else ''}
                                </div>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown(
                    """
                    <div style="text-align:center; padding:3rem; background:#f8fafc; border-radius:12px;">
                        <p style="font-size:48px; margin:0;">�</p>
                        <p style="color:#64748b; margin:1rem 0 0 0;">未检测到 URL</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        
        with tab4:
            privacy_cfg = {
                "low": {"color": "#10b981", "bg": "#d1fae5", "label": "低风险", "emoji": "🟢"},
                "medium": {"color": "#f59e0b", "bg": "#fef3c7", "label": "中等风险", "emoji": "🟡"},
                "high": {"color": "#ef4444", "bg": "#fee2e2", "label": "高风险", "emoji": "🔴"},
            }
            p_cfg = privacy_cfg.get(privacy_level, privacy_cfg["low"])
            
            st.markdown(
                f"""
                <div style="background:{p_cfg['bg']}; padding:1rem; border-radius:12px; margin-bottom:1rem;">
                    <p style="margin:0; font-size:18px; color:{p_cfg['color']}; font-weight:600;">
                        {p_cfg['emoji']} 隐私等级: {p_cfg['label']}
                    </p>
                    <p style="margin:8px 0 0 0; color:#475569;">
                        隐私评分: <strong>{privacy_score}</strong> | 
                        云端 API: <strong>{'✅ 允许' if allow_cloud else '❌ 禁止'}</strong>
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            
            if detected_pii:
                st.markdown("#### 🔍 检测到的敏感信息")
                
                for pii in detected_pii:
                    pii_type = pii.get("type", "未知")
                    pii_count = pii.get("count", 0)
                    
                    type_icons = {
                        "email": "📧",
                        "phone": "📱",
                        "id_card": "🪪",
                        "bank_card": "💳",
                        "address": "🏠",
                    }
                    icon = type_icons.get(pii_type, "📋")
                    
                    st.markdown(
                        f"""
                        <div style="background:#f8fafc; padding:10px 14px; border-radius:8px; margin-bottom:6px; display:flex; justify-content:space-between;">
                            <span>{icon} {pii_type}</span>
                            <span style="color:#6b7280;">{pii_count} 处</span>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info("✨ 未检测到敏感个人信息")
        
        # ═══════════════════════════════════════════════════════════
        # 原始 JSON（调试用，折叠）
        # ═══════════════════════════════════════════════════════════
        
        with st.expander("🔧 原始响应数据（开发调试）", expanded=False):
            st.json(result)
