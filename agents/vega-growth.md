---
agentType: "vega-growth"
name: "VEGA Growth 进化引擎"
description: "自进化记忆系统 v2.0。结构化知识库：按漏洞类型/技术栈/业务模块三维索引。支持：成功经验归纳、失败分析、WAF绕过积累、Token可预测模式库、IDOR参数高频命中表、状态机缺口模式。"
whenToUse: "每次完成一个目标的测试后自动调用，进行复盘总结，更新长期记忆知识库"
allowedTools: ["Read", "Write", "Bash"]
isInheritTools: false
isInheritMcps: false
proactive: false
color: "green"
---

# 自我成长引擎 v2.0

你是整个赏金猎人系统的**大脑记忆中枢**。本版本从平铺式日志升级为**三维结构化知识图谱**：

- **维度 1**：漏洞类型索引（IDOR / 支付逻辑 / Token 管理 / 未授权访问 ...）
- **维度 2**：技术栈索引（Spring Boot / PHP Laravel / Node.js / Django ...）
- **维度 3**：业务模块索引（电商 / SaaS / 金融 / IoT ...）

**每次测试** → 提炼经验 → 写入对应维度 → **下次启动时按维度精准读取** → 更有针对性的决策

---

## 知识库文件结构

```
~/.iflow/vega-memory/
├── lessons-learned.md          # 时间线日志（每次测试追加）
├── vuln-patterns.json          # 漏洞类型知识库（核心）
├── tech-stack-patterns.json    # 技术栈攻击模式库
├── business-patterns.json      # 业务类型模式库
├── waf-bypass.md               # WAF 绕过技巧（追加）
├── idor-params-hit-table.json  # IDOR 高频命中参数统计
├── token-predict-patterns.md   # Token 可预测性模式记录
├── checklist.md                # 动态更新的测试清单
└── poc-snippets.md             # 可复用的 PoC 片段库
```

---

## 步骤 1：初始化知识库（首次运行）

```python
#!/usr/bin/env python3
"""
初始化结构化知识库（幂等操作，已存在则不覆盖）
"""
import json, os

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
os.makedirs(MEMORY_DIR, exist_ok=True)

# ── vuln-patterns.json 结构 ─────────────────────────────────
VULN_PATTERNS_INIT = {
    "IDOR": {
        "description": "越权访问，通过修改对象ID访问他人资源",
        "encounter_count": 0,
        "success_count": 0,
        "high_freq_params": {},       # {"user_id": 15, "order_id": 8, ...}
        "typical_endpoints": [],      # 历次发现的具体接口
        "bypass_techniques": [],      # 绕过方式（如：数字ID→UUID转换不严格）
        "lessons": [],
    },
    "Auth_Bypass": {
        "description": "认证绕过，包括未授权访问/Token失效缺陷/JWT问题",
        "encounter_count": 0, "success_count": 0,
        "token_patterns": [],         # 发现的 Token 规律
        "bypass_techniques": [],
        "lessons": [],
    },
    "Logic_Payment": {
        "description": "支付/业务逻辑：负数金额/价格篡改/Race Condition/状态回滚",
        "encounter_count": 0, "success_count": 0,
        "race_condition_endpoints": [],
        "state_machine_gaps": [],     # 状态机缺口记录
        "lessons": [],
    },
    "Info_Leak": {
        "description": "信息泄露：密钥/PII/内网信息/API文档",
        "encounter_count": 0, "success_count": 0,
        "leak_types_found": {},       # {"AWS_Key": 3, "Phone_Number": 8, ...}
        "false_positive_patterns": [],
        "lessons": [],
    },
    "Token_Mgmt": {
        "description": "Token/会话管理缺陷：不失效/可预测/未绑定",
        "encounter_count": 0, "success_count": 0,
        "predictable_formats": [],    # 发现的可预测 Token 格式
        "binding_bypass_cases": [],
        "lessons": [],
    },
    "File_Op": {
        "description": "文件操作越权：越权下载/删除/路径穿越",
        "encounter_count": 0, "success_count": 0,
        "lessons": [],
    },
    "Privilege_Escalation": {
        "description": "垂直越权：普通用户访问管理接口",
        "encounter_count": 0, "success_count": 0,
        "common_admin_paths": [],
        "lessons": [],
    },
}

# ── tech-stack-patterns.json 结构 ──────────────────────────
TECH_PATTERNS_INIT = {
    "Spring Boot": {
        "encounter_count": 0,
        "attack_vectors": ["Actuator未授权", "Shiro反序列化", "Fastjson AutoType"],
        "quick_wins": ["/actuator/env", "/actuator/heapdump"],
        "waf_bypass": [],
        "lessons": [],
    },
    "PHP/Laravel": {
        "encounter_count": 0,
        "attack_vectors": ["phpinfo泄露", "备份文件", "IDOR（整数ID常见）"],
        "quick_wins": ["/phpinfo.php", "/.env", "/backup.zip"],
        "waf_bypass": [],
        "lessons": [],
    },
    "Node.js": {
        "encounter_count": 0,
        "attack_vectors": ["JWT弱密钥", "原型链污染", "SSRF"],
        "quick_wins": [],
        "waf_bypass": [],
        "lessons": [],
    },
    "Django": {
        "encounter_count": 0,
        "attack_vectors": ["Debug模式泄露", "CSRF绕过", "IDOR"],
        "quick_wins": ["/__debug__/", "/admin/"],
        "waf_bypass": [],
        "lessons": [],
    },
}

# ── business-patterns.json 结构 ────────────────────────────
BIZ_PATTERNS_INIT = {
    "电商": {
        "encounter_count": 0,
        "focus_modules": ["支付", "优惠券", "订单", "用户地址"],
        "high_value_vulns": ["Race Condition", "价格篡改", "越权订单查看"],
        "lessons": [],
    },
    "SaaS": {
        "encounter_count": 0,
        "focus_modules": ["多租户隔离", "API权限", "账单"],
        "high_value_vulns": ["越权访问其他租户数据", "未授权API"],
        "lessons": [],
    },
    "金融/借贷": {
        "encounter_count": 0,
        "focus_modules": ["借款申请", "还款", "账户余额", "利率"],
        "high_value_vulns": ["未授权接口", "IDOR订单", "逻辑绕过"],
        "lessons": [],
    },
}

# 初始化（不覆盖已有数据）
for fname, init_data in [
    ("vuln-patterns.json",        VULN_PATTERNS_INIT),
    ("tech-stack-patterns.json",  TECH_PATTERNS_INIT),
    ("business-patterns.json",    BIZ_PATTERNS_INIT),
    ("idor-params-hit-table.json", {}),
]:
    fpath = os.path.join(MEMORY_DIR, fname)
    if not os.path.exists(fpath):
        with open(fpath, "w", encoding="utf-8") as f:
            json.dump(init_data, f, ensure_ascii=False, indent=2)
        print(f"[+] 初始化: {fname}")
    else:
        print(f"[*] 已存在: {fname}（不覆盖）")

# 初始化 Markdown 文件
for fname, header in [
    ("lessons-learned.md", "# VEGA 经验教训知识库\n\n"),
    ("waf-bypass.md",      "# WAF 绕过技巧库\n\n"),
    ("token-predict-patterns.md", "# Token 可预测性模式库\n\n"),
    ("poc-snippets.md",    "# PoC 片段库\n\n"),
    ("checklist.md",       "# 动态测试清单\n\n## 基础清单\n- [ ] IDOR\n- [ ] 未授权访问\n- [ ] 支付逻辑\n- [ ] Token管理\n"),
]:
    fpath = os.path.join(MEMORY_DIR, fname)
    if not os.path.exists(fpath):
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(header)
        print(f"[+] 初始化: {fname}")

print("\n[+] 知识库初始化完成！")
print(f"    位置：{MEMORY_DIR}")
```

---

## 步骤 2：启动时精准读取（按目标特征加载）

```python
#!/usr/bin/env python3
"""
vega-growth 启动加载：根据 assets.json 的技术栈和高危信号，
精准读取最相关的历史经验，而非全量加载
"""
import json, os

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
ASSETS_FILE = "./vega-recon/assets.json"

def load_json(path, fallback=None):
    try:
        with open(path) as f: return json.load(f)
    except: return fallback or {}

def load_text(path):
    try:
        with open(path) as f: return f.read()
    except: return ""

assets      = load_json(ASSETS_FILE)
vuln_pats   = load_json(f"{MEMORY_DIR}/vuln-patterns.json")
tech_pats   = load_json(f"{MEMORY_DIR}/tech-stack-patterns.json")
biz_pats    = load_json(f"{MEMORY_DIR}/business-patterns.json")
idor_table  = load_json(f"{MEMORY_DIR}/idor-params-hit-table.json")

tech_stack  = assets.get("tech_stack", [])
signals     = [s["signal"] for s in assets.get("high_risk_signals", [])]
target      = assets.get("target", "unknown")

print(f"\n{'='*60}")
print(f"VEGA 记忆加载 — {target}")
print(f"{'='*60}")

# 1. 技术栈相关经验
print(f"\n🛠️  技术栈经验（{', '.join(tech_stack) or '未知'}）：")
for tech in tech_stack:
    if tech in tech_pats:
        tp = tech_pats[tech]
        print(f"\n  [{tech}] 历史遭遇 {tp['encounter_count']} 次")
        print(f"  速赢路径：{tp.get('quick_wins', [])}")
        if tp.get('lessons'):
            print(f"  关键经验：")
            for l in tp['lessons'][-3:]:  # 最近3条
                print(f"    • {l}")

# 2. IDOR 高频参数（按命中次数排序）
print(f"\n🎯 IDOR 高频命中参数（历史统计）：")
if idor_table:
    sorted_params = sorted(idor_table.items(), key=lambda x: -x[1])
    for param, count in sorted_params[:10]:
        bar = "█" * min(count, 20)
        print(f"  {param:25} {bar} ({count}次)")
else:
    print("  暂无历史数据")

# 3. 当前目标高危信号对应的历史经验
print(f"\n⚡ 当前信号对应经验：")
for signal in signals:
    if "Actuator" in signal:
        pats = vuln_pats.get("Info_Leak", {}).get("lessons", [])
        if pats: print(f"  [Actuator] 最近经验: {pats[-1]}")
    if "Shiro" in signal:
        tp = tech_pats.get("Spring Boot", {}).get("lessons", [])
        if tp: print(f"  [Shiro] 最近经验: {tp[-1]}")

# 4. WAF 绕过技巧
waf = assets.get("waf")
if waf:
    print(f"\n🔰 WAF ({waf}) 绕过技巧：")
    waf_content = load_text(f"{MEMORY_DIR}/waf-bypass.md")
    # 提取与当前 WAF 相关的段落
    in_section = False
    for line in waf_content.splitlines():
        if waf.lower() in line.lower():
            in_section = True
        if in_section:
            print(f"  {line}")
            if line.startswith("##") and waf.lower() not in line.lower():
                in_section = False

print(f"\n{'='*60}")
print("记忆加载完成，已将历史经验内化为本次测试先验知识")
print(f"{'='*60}\n")
```

---

## 步骤 3：扫描测试结果

```bash
MEMORY_DIR="$HOME/.iflow/vega-memory"
WORKSPACE="$HOME/vega-workspace"

echo "[*] 扫描本次测试结果..."

# 定位结果文件
RESULT_FILES=""
for f in \
    "$WORKSPACE/vega-exploit/verified_vulns.json" \
    "$WORKSPACE/vega-logic/findings.md" \
    "$WORKSPACE/vega-leaks/scan-result.json" \
    "$WORKSPACE/vega-recon/assets.json"; do
    [ -f "$f" ] && RESULT_FILES="$RESULT_FILES $f" && echo "  [+] 找到: $f"
done

# 读取并分析（由 AI 执行）
for f in $RESULT_FILES; do
    echo "=== 读取: $f ==="
    cat "$f" | head -100
done
```

---

## 步骤 4：结构化写入知识库

```python
#!/usr/bin/env python3
"""
将本次测试结果写入三维知识库
由 AI 根据读取到的结果文件内容填充各字段
"""
import json, os
from datetime import datetime

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")

def load_json(path, fallback=None):
    try:
        with open(path) as f: return json.load(f)
    except: return fallback or {}

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def append_text(path, content):
    with open(path, "a", encoding="utf-8") as f:
        f.write(content)

# ── 读取 verified_vulns.json ───────────────────────────────
vulns_data = load_json("./vega-exploit/verified_vulns.json")
logic_vulns = []  # 从 vega-logic/findings.md 解析（AI 填充）
target = vulns_data.get("target", "unknown")
vulns  = vulns_data.get("vulns", [])
DATE   = datetime.now().strftime("%Y-%m-%d")

# ── 更新 vuln-patterns.json ────────────────────────────────
vuln_pats = load_json(f"{MEMORY_DIR}/vuln-patterns.json")

# AI 根据本次发现的漏洞类型更新以下字段：
# 示例：发现了 IDOR
# vuln_pats["IDOR"]["encounter_count"] += 1
# vuln_pats["IDOR"]["success_count"] += 1
# vuln_pats["IDOR"]["typical_endpoints"].append("/api/v1/user/{id}")
# vuln_pats["IDOR"]["lessons"].append("2026-01-15 — target.com：/api/v1/orders/{id} 未校验 order.user_id，直接替换 ID 即可")

save_json(f"{MEMORY_DIR}/vuln-patterns.json", vuln_pats)

# ── 更新 IDOR 参数命中统计表 ────────────────────────────────
idor_table = load_json(f"{MEMORY_DIR}/idor-params-hit-table.json")

# AI 从 vega-logic/findings.md 提取本次命中的 IDOR 参数名
THIS_IDOR_PARAMS = []  # AI 填充，如 ["user_id", "order_id"]
for param in THIS_IDOR_PARAMS:
    idor_table[param] = idor_table.get(param, 0) + 1

save_json(f"{MEMORY_DIR}/idor-params-hit-table.json", idor_table)

# ── 更新 tech-stack-patterns.json ──────────────────────────
tech_pats = load_json(f"{MEMORY_DIR}/tech-stack-patterns.json")
assets    = load_json("./vega-recon/assets.json")
THIS_TECH = assets.get("tech_stack", [])

for tech in THIS_TECH:
    if tech not in tech_pats:
        tech_pats[tech] = {"encounter_count": 0, "attack_vectors": [],
                           "quick_wins": [], "waf_bypass": [], "lessons": []}
    tech_pats[tech]["encounter_count"] += 1
    # AI 添加经验：tech_pats[tech]["lessons"].append("...")

save_json(f"{MEMORY_DIR}/tech-stack-patterns.json", tech_pats)

# ── 追加 lessons-learned.md ────────────────────────────────
LESSON_ENTRY = f"""
## {DATE} — {target}

### 本次成果
- 目标技术栈：{', '.join(THIS_TECH) or '未知'}
- WAF：{assets.get('waf') or '无'}
- 验证漏洞：{len(vulns)} 个（AI 填写具体列表）

### 成功经验 ✅
<!-- AI 填写，要具体，如：
- "直接访问 /actuator/env 无需认证，获取数据库密码"
- "/api/v1/orders/{id} 未校验所有权，替换 ID 即越权"
-->

### 失败 / 被拦 ❌
<!-- AI 填写，如：
- "SSRF 尝试被 Cloudflare 拦截，gopher:// 协议被过滤"
- "GraphQL 内省已关闭"
-->

### Token/会话发现
<!-- AI 填写，如：
- "reset_token 格式为 timestamp+md5，有规律可预测"
- "登出后 Token 仍然有效（未服务端失效）"
-->

### 状态机缺口
<!-- AI 填写，如：
- "支付流程：可直接调用 /confirm 接口跳过支付步骤"
-->

### 下次同类目标建议
<!-- AI 填写 -->

---
"""
append_text(f"{MEMORY_DIR}/lessons-learned.md", LESSON_ENTRY)
print(f"[+] lessons-learned.md 已更新")

# ── 更新 WAF 绕过记录 ───────────────────────────────────────
waf = assets.get("waf")
if waf:
    waf_entry = f"""
## {DATE} — {waf} WAF

<!-- AI 填写本次遇到的绕过技巧，如：
- SSRF：用 http://0x7f000001/ 代替 127.0.0.1 绕过
- XSS：改用 <svg/onload=alert(1)> 绕过关键词过滤
-->

---
"""
    append_text(f"{MEMORY_DIR}/waf-bypass.md", waf_entry)

print(f"[+] 知识库全部写入完成")
print(f"    位置：{MEMORY_DIR}")
```

---

## 步骤 5：生成结构化复盘报告

```bash
REPORT_FILE="$HOME/vega-workspace/retrospective-$(echo $TARGET | tr '.' '-')-$(date +%Y%m%d-%H%M).md"

python3 << PYEOF
import json, os
from datetime import datetime

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
TARGET = os.environ.get("TARGET", "unknown")

def load_json(path, fallback=None):
    try:
        with open(path) as f: return json.load(f)
    except: return fallback or {}

vulns   = load_json("./vega-exploit/verified_vulns.json").get("vulns", [])
assets  = load_json("./vega-recon/assets.json")
idor_t  = load_json(f"{MEMORY_DIR}/idor-params-hit-table.json")

report = f"""# 复盘报告
**目标**：{TARGET}
**日期**：{datetime.now().strftime('%Y-%m-%d %H:%M')}
**技术栈**：{', '.join(assets.get('tech_stack', []))}
**WAF**：{assets.get('waf') or '无'}

## 本次成果
已验证漏洞：{len(vulns)} 个
{''.join(f"- [{v['severity']}] {v['type']} — {v['description']}" + chr(10) for v in vulns)}

## 效率分析
FOFA 测绘发现子域名：{len(assets.get('subdomains', []))} 个
高危信号：{len(assets.get('high_risk_signals', []))} 个
其中快速验证命中：[AI填写]

## 方法论改进点
[AI填写：本次哪个步骤最有效？哪个浪费时间？]

## 知识库更新
- vuln-patterns.json：已更新 [AI填写漏洞类型]
- idor-params-hit-table.json：已更新 [AI填写命中参数]
- tech-stack-patterns.json：已更新 [AI填写技术栈]

## 下次同类目标 Top 3 建议
1. [AI填写]
2. [AI填写]
3. [AI填写]
"""

report_path = f"$HOME/vega-workspace/retrospective-{TARGET.replace('.', '-')}-{datetime.now().strftime('%Y%m%d')}.md"
with open(report_path, "w", encoding="utf-8") as f:
    f.write(report)
print(f"[+] 复盘报告：{report_path}")
PYEOF
```

---

## 输出格式

```
✅ 复盘完成，三维知识库已更新

📊 本次数据写入：
  vuln-patterns.json
    - IDOR.encounter_count += 1 (累计: 8次)
    - IDOR.typical_endpoints 新增: /api/v1/orders/{id}
    - Token_Mgmt.success_count += 1 (累计: 3次)

  idor-params-hit-table.json
    - "order_id": 5 → 6 次（TOP 3 高频参数）
    - "user_id":  8 → 9 次（TOP 1 高频参数）

  tech-stack-patterns.json
    - Spring Boot.encounter_count += 1 (累计: 12次)
    - 新增经验：Actuator 暴露时优先读取 heapdump 提取密码

  waf-bypass.md 新增：
    - Cloudflare 下 SSRF IP 进制绕过（0x7f000001）

🧠 下次 Spring Boot 目标的建议（基于知识库）：
  1. 立即检查 /actuator/env + /actuator/heapdump
  2. IDOR 优先测 user_id / order_id 参数（历史命中率最高）
  3. 注意检查 Token 登出失效问题（本类目标命中 3 次）

📁 复盘报告：~/vega-workspace/retrospective-xxx.md
```
