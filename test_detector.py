"""测试快速 ML 检测器"""
import sys
sys.path.insert(0, 'd:/SCU/2025Fall/CT/phishing_sentinel')

from backend.core.detectors import QuickMLDetector

# 初始化检测器
q = QuickMLDetector()
print(f"Model info: {q.get_model_info()}")

# 测试钓鱼邮件
test_text = """
URGENT: Your account has been suspended! 
Click here to verify your identity immediately: http://fake-bank.com/login
Your account will be closed within 24 hours if you don't respond.
"""

print("\n测试文本:")
print(test_text)
print("\n正在检测...")

result = q.detect(test_text)

print("\n检测结果:")
print(f"  风险分数: {result['risk_score']}")
print(f"  风险等级: {result['risk_level']}")
print(f"  解释: {result['explanation']}")

if 'ml_details' in result:
    details = result['ml_details']
    print(f"\n详细信息:")
    print(f"  方法: {details.get('method', 'unknown')}")
    print(f"  置信度: {details.get('confidence', 0):.2%}")
