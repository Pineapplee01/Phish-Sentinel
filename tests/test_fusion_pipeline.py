import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(PROJECT_ROOT))

os.environ["DISABLE_BERT_WEIGHTS"] = "true"
os.environ["ENABLE_CLOUD_LLM"] = "false"

from core.fusion_pipeline import FusionPipeline  # noqa: E402


def test_pipeline_outputs_fields():
    pipeline = FusionPipeline()
    result = pipeline.detect("Please verify your bank account immediately", ["http://example.xyz/login"])

    assert set(result.keys()) == {"total_score", "risk_level", "weights", "details"}
    assert 0.0 <= result["total_score"] <= 1.0
    assert result["risk_level"] in {"Low", "Medium", "High"}
    details = result["details"]
    for key in ["bert_score", "local_score", "privacy_score", "cloud_score"]:
        assert 0.0 <= details[key] <= 1.0
