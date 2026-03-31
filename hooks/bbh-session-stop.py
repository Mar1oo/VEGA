#!/usr/bin/env python3
"""
bbh-session-stop.py
主会话结束时触发
功能：检查本次会话是否有未复盘的测试结果，提醒用户运行 growth-agent
"""

import json
import os
import sys
import glob
from datetime import datetime

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")

def check_pending_retrospective():
    try:
        data = json.load(sys.stdin)
    except:
        data = {}
    
    cwd = data.get("cwd", os.getcwd())
    
    # 检查当前目录是否有未复盘的测试结果
    has_findings = False
    findings_summary = []
    
    # 检测各 Agent 的输出文件
    finding_patterns = [
        f"{cwd}/**/logic/findings.md",
        f"{cwd}/**/leaks/leak-summary.md",
        f"{cwd}/**/pocs/*.txt",
    ]
    
    for pattern in finding_patterns:
        files = glob.glob(pattern, recursive=True)
        if files:
            has_findings = True
            for f in files[:2]:
                findings_summary.append(os.path.basename(os.path.dirname(f)) + "/" + os.path.basename(f))
    
    # 检查是否已经复盘过（有 retrospective.md）
    already_retrospected = bool(glob.glob(f"{cwd}/**/retrospective.md", recursive=True))
    
    if has_findings and not already_retrospected:
        print("\n" + "="*50)
        print("🎯 检测到本次会话有漏洞发现，建议运行复盘！")
        print("="*50)
        print(f"发现的结果文件：")
        for f in findings_summary[:5]:
            print(f"  - {f}")
        print("\n运行以下命令进行复盘，更新知识库：")
        print("  $bbh-growth-agent 本次测试复盘")
        print("="*50 + "\n")
    
    # 记录会话结束
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "cwd": cwd,
        "has_findings": has_findings,
        "retrospected": already_retrospected
    }
    
    os.makedirs(MEMORY_DIR, exist_ok=True)
    log_file = os.path.join(MEMORY_DIR, "session-log.jsonl")
    with open(log_file, "a") as f:
        f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    try:
        check_pending_retrospective()
        sys.exit(0)
    except Exception as e:
        sys.exit(0)  # 不阻断退出
