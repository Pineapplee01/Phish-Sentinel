from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from backend.core.privacy import PrivacyAnalyzer
from backend.core.parser import parse_email
from backend.schemas import ParsedEmail, AnalysisResponse, UrlInfo, EmailMeta, TextAnalysisRequest
from typing import Literal
from fastapi import UploadFile, File, HTTPException, Query
import re
import logging

logger = logging.getLogger(__name__)

# 检测器相关导入
try:
    from backend.core.detectors import (
        RuleBasedDetector,
        QuickMLDetector,
        get_quick_detector,
        get_ml_detector,
    )
    DETECTORS_AVAILABLE = True
    FINETUNED_MODEL_AVAILABLE = True  # 可根据实际情况动态判断
except ImportError:
    DETECTORS_AVAILABLE = False
    FINETUNED_MODEL_AVAILABLE = False
    RuleBasedDetector = None
    QuickMLDetector = None
    get_quick_detector = None
    get_ml_detector = None

_privacy_analyzer = PrivacyAnalyzer()
_detector = RuleBasedDetector() if RuleBasedDetector else None
_quick_ml_detector = None

def get_quick_ml_detector():
    global _quick_ml_detector
    if _quick_ml_detector is None and DETECTORS_AVAILABLE and QuickMLDetector:
        try:
            # 使用快速模式，避免加载重量级BERT模型
            _quick_ml_detector = QuickMLDetector(fast_mode=True)
            logger.info("QuickMLDetector 初始化成功 (快速模式)")
        except Exception as e:
            logger.error(f"QuickMLDetector 初始化失败: {e}")
            _quick_ml_detector = None
    return _quick_ml_detector

def _perform_detection(parsed_data, mode, text):
    """执行检测逻辑"""
    try:
        if mode == "hybrid":
            # 混合模式：结合规则检测和ML检测
            rule_result = _detector.detect(parsed_data) if _detector else {
                "risk_score": 0, 
                "risk_level": "unknown", 
                "signals": [], 
                "explanation": "检测器不可用"
            }
            
            # 尝试ML检测
            ml_result = None
            
            if FINETUNED_MODEL_AVAILABLE:
                ml_detector = get_ml_detector() if (DETECTORS_AVAILABLE and callable(get_ml_detector)) else None
                if ml_detector:
                    try:
                        ml_result = ml_detector.predict(text)
                    except Exception as e:
                        ml_result = {"error": f"ML检测失败: {str(e)}"}
            elif DETECTORS_AVAILABLE and QuickMLDetector:
                quick_ml = get_quick_ml_detector()
                if quick_ml:
                    try:
                        # 添加超时机制
                        import concurrent.futures
                        
                        with concurrent.futures.ThreadPoolExecutor() as executor:
                            future = executor.submit(quick_ml.detect, text)
                            try:
                                ml_result = future.result(timeout=3.0)  # 混合模式使用更短超时
                            except concurrent.futures.TimeoutError:
                                ml_result = {"error": "ML检测超时"}
                    except Exception as e:
                        ml_result = {"error": f"Quick ML检测失败: {str(e)}"}
            
            # 合并结果 - 混合模式应该综合规则和ML的结果
            detection_result = rule_result.copy()
            
            if ml_result and isinstance(ml_result, dict) and "error" not in ml_result:
                # ML检测成功，合并结果
                ml_risk_score = int(ml_result.get("risk_score", 0))
                rule_risk_score = int(rule_result.get("risk_score", 0))
                
                # 使用加权平均：规则检测60%，ML检测40%
                combined_score = int(rule_risk_score * 0.6 + ml_risk_score * 0.4)
                
                # 更新风险等级
                if combined_score >= 60:
                    risk_level = "malicious"
                elif combined_score >= 30:
                    risk_level = "suspicious"
                else:
                    risk_level = "safe"
                
                detection_result.update({
                    "risk_score": combined_score,
                    "risk_level": risk_level,
                    "ml_result": ml_result,
                    "rule_result": rule_result,
                    "model_type": "hybrid",
                    "explanation": f"混合检测: 规则={rule_risk_score}分, AI={ml_risk_score}分"
                })
            else:
                detection_result["model_type"] = "rule-only"
                if ml_result and "error" in ml_result:
                    detection_result["ml_error"] = ml_result["error"]
            
            return detection_result
            
        elif mode == "ml":
            # 优先使用快速ML检测器
            if DETECTORS_AVAILABLE and QuickMLDetector:
                quick_ml = get_quick_ml_detector()
                if quick_ml:
                    try:
                        # 添加超时机制，避免ML检测过慢
                        import concurrent.futures
                        
                        with concurrent.futures.ThreadPoolExecutor() as executor:
                            future = executor.submit(quick_ml.detect, text)
                            try:
                                # 设置5秒超时
                                ml_result = future.result(timeout=5.0)
                                
                                # 使用ML检测结果作为主要结果
                                if isinstance(ml_result, dict) and "risk_score" in ml_result:
                                    detection_result = ml_result.copy()
                                    detection_result["model_type"] = "quick-ml-primary"
                                    return detection_result
                                else:
                                    # ML检测器返回的格式不符合预期，回退到规则检测
                                    detection_result = _detector.detect(parsed_data) if _detector else {
                                        "risk_score": 0, 
                                        "risk_level": "unknown", 
                                        "signals": [], 
                                        "explanation": "检测器不可用"
                                    }
                                    detection_result["ml_result"] = ml_result
                                    detection_result["model_type"] = "quick-ml-fallback"
                                    return detection_result
                            except concurrent.futures.TimeoutError:
                                logger.warning("快速ML检测超时")
                                pass
                    except Exception as e:
                        logger.error(f"快速ML检测失败: {e}")
                        pass
            
            # 备用：尝试微调模型
            ml_detector = get_ml_detector() if (DETECTORS_AVAILABLE and callable(get_ml_detector)) else None
            if FINETUNED_MODEL_AVAILABLE and ml_detector:
                try:
                    ml_result = ml_detector.predict(text)
                    detection_result = _detector.detect(parsed_data) if _detector else {
                        "risk_score": 0, 
                        "risk_level": "unknown", 
                        "signals": [], 
                        "explanation": "检测器不可用"
                    }
                    detection_result["ml_result"] = ml_result
                    detection_result["model_type"] = "fine-tuned"
                    return detection_result
                except Exception as e:
                    pass  # 继续尝试其他方法

            
            # ML检测失败，回退到规则检测
            detection_result = _detector.detect(parsed_data) if _detector else {
                "risk_score": 0, 
                "risk_level": "unknown", 
                "signals": [], 
                "explanation": "检测器不可用"
            }
            detection_result["model_type"] = "rule-fallback"
            return detection_result
            
        else:  # mode == "rule"
            return _detector.detect(parsed_data) if _detector else {
                "risk_score": 0, 
                "risk_level": "unknown", 
                "signals": [], 
                "explanation": "检测器不可用"
            }
    except Exception as e:
        # 发生任何异常时返回安全的默认结果
        return {
            "risk_score": 0, 
            "risk_level": "unknown", 
            "signals": [], 
            "explanation": f"检测过程中发生错误: {str(e)}"
        }

def create_app():
    app = FastAPI(
        title="🛡️ Phishing Sentinel",
        description="...",
        version="1.1.0",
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

    @app.post("/analyze", response_model=AnalysisResponse)
    async def analyze_email_endpoint(
        file: UploadFile = File(...),
        mode: Literal["rule", "ml", "hybrid"] = Query(default="rule"),
    ):
        try:
            filename = file.filename or "unknown.txt"
            allowed_extensions = (".eml", ".txt", ".html", ".htm")
            if not filename.lower().endswith(allowed_extensions):
                raise HTTPException(status_code=400, detail=f"不支持的文件格式。支持: {', '.join(allowed_extensions)}")
            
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
                detection_result = _perform_detection(parsed, mode, parsed_obj.full_text if hasattr(parsed_obj, "full_text") else parsed.get("full_text", ""))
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
    async def analyze_text_endpoint(request: TextAnalysisRequest, mode: Literal["rule", "ml", "hybrid"] = Query(default="rule")):
        text = request.text
        subject = request.subject
        url_pattern = re.compile(r"https?://[\w\-\./?%&=+#~:,;@\(\)\[\]\$\\]+", re.IGNORECASE)
        urls = list({m.group(0).rstrip('.,)"') for m in url_pattern.finditer(text)})
        parsed_obj = ParsedEmail(
            subject=subject or "",
            body_text=text,
            full_text=f"{subject or ''} {text}".strip(),
            urls=[UrlInfo(url=u, anchor_text="", domain="") for u in urls],
            headers={"from": "", "reply_to": ""},
            meta=EmailMeta(file_type="text", content_type="text/plain", num_urls=len(urls), num_parts=1),
        )
        parsed = parsed_obj.dict()
        privacy_result = _privacy_analyzer.analyze(parsed)
        
        # 执行检测
        detection_result = _perform_detection(parsed, mode, text)
        return {
            "success": True,
            "parsed": parsed,
            "privacy": privacy_result,
            "detection": detection_result,
        }

    return app
