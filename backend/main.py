"""
Phishing Sentinel - FastAPI 后端服务 v1.2

功能：
- main.py 作为 API 启动入口
- 导入 app 工厂函数，初始化应用
- 支持 uvicorn 启动
"""

import sys
from pathlib import Path

# 添加项目根目录到 sys.path，支持从 backend/ 目录直接运行
PROJECT_ROOT = Path(__file__).parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import create_app
import uvicorn

app = create_app()

if __name__ == "__main__":
    
    print("=" * 60)
    print("  🛡️  Phishing Sentinel API Server v1.2")
    print("  API Docs: http://localhost:8000/docs")
    print("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8000)

