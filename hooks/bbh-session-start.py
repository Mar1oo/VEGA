#!/usr/bin/env python3
"""
bbh-session-start.py
会话启动时自动读取历史经验知识库，注入到环境上下文
触发时机：每次 iflow 启动新会话
"""

import json
import os
import sys
from datetime import datetime

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
os.makedirs(MEMORY_DIR, exist_ok=True)

def load_memory():
    output_lines = []
    
    # 读取最近10条经验教训
    lessons_file = os.path.join(MEMORY_DIR, "lessons-learned.md")
    if os.path.exists(lessons_file):
        with open(lessons_file) as f:
            content = f.read()
        # 只取最后500行，控制大小
        recent = "\n".join(content.split("\n")[-100:])
        output_lines.append("## 📚 近期漏洞赏金经验（自动加载）")
        output_lines.append(recent)
    
    # 读取测试清单
    checklist_file = os.path.join(MEMORY_DIR, "checklist.md")
    if os.path.exists(checklist_file):
        with open(checklist_file) as f:
            checklist = f.read()
        output_lines.append("\n## ✅ 当前最优测试清单")
        # 只取最新版本（最后100行）
        recent_checklist = "\n".join(checklist.split("\n")[-50:])
        output_lines.append(recent_checklist)
    else:
        # 首次运行，创建初始清单
        initial_checklist = """## 检查清单 v1.0（初始版本，随测试自动更新）

### 必做项
- [ ] crt.sh 证书透明度查子域名
- [ ] 检测 /.env 文件
- [ ] 检测 /.git/HEAD
- [ ] 访问 /swagger.json 或 /openapi.json
- [ ] 下载所有JS文件，提取API接口列表
- [ ] 注册两账号，测试所有接口的IDOR
- [ ] 测试 /api/v1/admin/ 类接口的垂直越权
- [ ] 测试密码重置Token是否一次性
- [ ] 检查API响应中的敏感字段
"""
        with open(checklist_file, "w") as f:
            f.write(initial_checklist)
        output_lines.append("\n## ✅ 测试清单（首次运行，已创建初始版本）")
        output_lines.append(initial_checklist)
    
    # 读取WAF绕过技巧
    waf_file = os.path.join(MEMORY_DIR, "waf-bypass.md")
    if os.path.exists(waf_file):
        output_lines.append("\n## 🛡️ WAF绕过技巧库")
        with open(waf_file) as f:
            output_lines.append(f.read()[:500])  # 只取前500字符
    
    # 统计
    output_lines.append(f"\n---")
    output_lines.append(f"🧠 知识库加载完成 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | 记忆目录: {MEMORY_DIR}")
    
    return "\n".join(output_lines)

if __name__ == "__main__":
    try:
        memory = load_memory()
        print(memory)
        sys.exit(0)
    except Exception as e:
        print(f"[bbh-session-start] 知识库加载失败: {e}", file=sys.stderr)
        sys.exit(0)  # 不阻断启动
