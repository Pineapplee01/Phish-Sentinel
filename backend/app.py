from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from core.privacy import PrivacyAnalyzer
from core.parser import parse_email
from schemas import ParsedEmail, AnalysisResponse, UrlInfo, EmailMeta, TextAnalysisRequest
from typing import Literal
from fastapi import UploadFile, File, HTTPException, Query
import re
import logging

logger = logging.getLogger(__name__)

# 检测器相关导入
try:
    from core.detectors import RuleBasedDetector, QuickMLDetector
    DETECTORS_AVAILABLE = True
except ImportError:
    DETECTORS_AVAILABLE = False
    RuleBasedDetector = None
    QuickMLDetector = None

_privacy_analyzer = PrivacyAnalyzer()
_detector = RuleBasedDetector() if RuleBasedDetector else None
_quick_ml_detector = None

def get_quick_ml_detector():
    """获取DistilBERT快速检测器实例"""
    global _quick_ml_detector
    if _quick_ml_detector is None and DETECTORS_AVAILABLE and QuickMLDetector:
        try:
            _quick_ml_detector = QuickMLDetector(fast_mode=True)
            logger.info("DistilBERT检测器初始化成功 (快速模式)")
        except Exception as e:
            logger.error(f"DistilBERT检测器初始化失败: {e}")
            _quick_ml_detector = None
    return _quick_ml_detector

def _perform_detection(parsed_data, mode, text):
    """
    执行检测逻辑
    
    支持两种模式：
    - rule: 基于规则的检测
    - ml: 基于DistilBERT的AI检测
    """
    try:
        if mode == "ml":
            # ML检测模式：使用DistilBERT快速检测器
            if DETECTORS_AVAILABLE and QuickMLDetector:
                quick_ml = get_quick_ml_detector()
                if quick_ml:
                    try:
                        import concurrent.futures
                        
                        with concurrent.futures.ThreadPoolExecutor() as executor:
                            future = executor.submit(quick_ml.detect, text)
                            try:
                                # 设置5秒超时
                                ml_result = future.result(timeout=5.0)
                                
                                if isinstance(ml_result, dict) and "risk_score" in ml_result:
                                    ml_result["model_type"] = "distilbert"
                                    return ml_result
                            except concurrent.futures.TimeoutError:
                                logger.warning("DistilBERT检测超时，回退到规则检测")
                    except Exception as e:
                        logger.error(f"DistilBERT检测失败: {e}")
            
            # ML检测失败，回退到规则检测
            detection_result = _detector.detect(parsed_data) if _detector else {
                "risk_score": 0, 
                "risk_level": "unknown", 
                "signals": [], 
                "explanation": "检测器不可用"
            }
            detection_result["model_type"] = "rule-fallback"
            detection_result["note"] = "DistilBERT不可用，使用规则检测"
            return detection_result
            
        else:  # mode == "rule"
            # 规则检测模式
            result = _detector.detect(parsed_data) if _detector else {
                "risk_score": 0, 
                "risk_level": "unknown", 
                "signals": [], 
                "explanation": "检测器不可用"
            }
            result["model_type"] = "rule"
            return result
            
    except Exception as e:
        logger.error(f"检测过程中发生错误: {e}")
        return {
            "risk_score": 0, 
            "risk_level": "unknown", 
            "signals": [], 
            "explanation": f"检测过程中发生错误: {str(e)}",
            "model_type": "error"
        }

def create_app():
    app = FastAPI(
        title="🛡️ Phishing Sentinel",
        description="钓鱼邮件检测系统 - 支持规则检测和AI检测",
        version="2.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
    )
    
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/", include_in_schema=False)
    async def root():
        return RedirectResponse(url="/docs")

    @app.get("/health")
    async def health_check():
        """健康检查端点"""
        return {
            "status": "healthy",
            "detectors_available": DETECTORS_AVAILABLE,
            "rule_detector": RuleBasedDetector is not None,
            "ml_detector": QuickMLDetector is not None,
        }

    @app.post("/analyze", response_model=AnalysisResponse)
    async def analyze_email_endpoint(
        file: UploadFile = File(...),
        mode: Literal["rule", "ml"] = Query(default="rule", description="检测模式: rule=规则检测, ml=AI检测"),
    ):
        """
        分析上传的邮件文件
        
        支持格式：.eml, .txt, .html
        """
        try:
            filename = file.filename or "unknown.txt"
            allowed_extensions = (".eml", ".txt", ".html", ".htm")
            if not filename.lower().endswith(allowed_extensions):
                raise HTTPException(
                    status_code=400, 
                    detail=f"不支持的文件格式。支持: {', '.join(allowed_extensions)}"
                )
            
            file_bytes = await file.read()
            
            # 解析文件
            try:
                parsed_obj = parse_email(file_bytes, filename)
            except Exception as e:
                raise HTTPException(status_code=500, detail=f"文件解析失败: {str(e)}")
            
            parsed = parsed_obj.dict()
            
            # 隐私分析
            try:
                privacy_result = _privacy_analyzer.analyze(parsed)
            except Exception as e:
                raise HTTPException(status_code=500, detail=f"隐私分析失败: {str(e)}")
            
            # 执行检测
            try:
                detection_result = _perform_detection(
                    parsed, 
                    mode, 
                    parsed_obj.full_text if hasattr(parsed_obj, "full_text") else parsed.get("full_text", "")
                )
            except Exception as e:
                raise HTTPException(status_code=500, detail=f"检测分析失败: {str(e)}")
            
            return {
                "success": True,
                "filename": filename,
                "parsed": parsed,
                "privacy": privacy_result,
                "detection": detection_result,
            }
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"服务器内部错误: {str(e)}")

    @app.post("/analyze/text")
    async def analyze_text_endpoint(
        request: TextAnalysisRequest, 
        mode: Literal["rule", "ml"] = Query(default="rule", description="检测模式: rule=规则检测, ml=AI检测")
    ):
        """
        分析文本内容
        
        直接提交文本进行检测
        """
        try:
            text = request.text
            subject = request.subject
            
            # 提取URL
            url_pattern = re.compile(r"https?://[\w\-\./?%&=+#~:,;@\(\)\[\]\$\\]+", re.IGNORECASE)
            urls = list({m.group(0).rstrip('.,)"') for m in url_pattern.finditer(text)})
            
            # 构建ParsedEmail对象
            parsed_obj = ParsedEmail(
                subject=subject or "",
                body_text=text,
                full_text=f"{subject or ''} {text}".strip(),
                urls=[UrlInfo(url=u, anchor_text="", domain="") for u in urls],
                headers={"from": "", "reply_to": ""},
                meta=EmailMeta(
                    file_type="text", 
                    content_type="text/plain", 
                    num_urls=len(urls), 
                    num_parts=1
                ),
            )
            
            parsed = parsed_obj.dict()
            
            # 隐私分析
            privacy_result = _privacy_analyzer.analyze(parsed)
            
            # 执行检测
            detection_result = _perform_detection(parsed, mode, text)
            
            return {
                "success": True,
                "parsed": parsed,
                "privacy": privacy_result,
                "detection": detection_result,
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"文本分析失败: {str(e)}")

    return app
# ����Ӧ��ʵ��
app = create_app()
