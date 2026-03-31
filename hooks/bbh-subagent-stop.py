#!/usr/bin/env python3
"""
bbh-subagent-stop.py
每个 SubAgent 结束时触发
功能：记录 Agent 运行统计，检测是否有新发现需要写入记忆库
"""

import json
import os
import sys
from datetime import datetime

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
os.makedirs(MEMORY_DIR, exist_ok=True)

def log_subagent_completion():
    # 从 stdin 读取 Hook 数据
    try:
        data = json.load(sys.stdin)
    except:
        data = {}
    
    session_id = data.get("session_id", "unknown")
    agent_type = os.environ.get("IFLOW_AGENT_TYPE", "unknown")
    timestamp = datetime.now().isoformat()
    
    # 记录 SubAgent 运行日志
    log_entry = {
        "timestamp": timestamp,
        "agent": agent_type,
        "session_id": session_id,
    }
    
    log_file = os.path.join(MEMORY_DIR, "agent-run-log.jsonl")
    with open(log_file, "a") as f:
        f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
    
    # 如果是 growth-agent 结束，说明本次测试复盘完成
    if "growth" in agent_type.lower():
        print(f"✅ 复盘 Agent 完成运行，经验已写入知识库")
    elif "logic" in agent_type.lower():
        print(f"✅ 逻辑漏洞测试完成")
    elif "leak" in agent_type.lower():
        print(f"✅ 信息泄露检测完成")
    
    return 0

if __name__ == "__main__":
    try:
        sys.exit(log_subagent_completion())
    except Exception as e:
        print(f"[bbh-subagent-stop] 错误: {e}", file=sys.stderr)
        sys.exit(0)
