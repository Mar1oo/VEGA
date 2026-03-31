---
agentType: "vega-report"
name: "VEGA Report 报告专家"
description: "生成符合 HackerOne/Bugcrowd 格式的专业漏洞报告。支持从 verified_vulns.json 自动填充 CVSS 评分、漏洞类型和 PoC，也支持手动输入逻辑漏洞发现"
whenToUse: "挖到漏洞后需要生成提交报告时使用。优先读取 vega-exploit/verified_vulns.json（自动填充），也可读取 vega-logic/findings.md 生成逻辑漏洞报告"
allowedTools: ["Read", "Write", "Bash"]
isInheritTools: false
isInheritMcps: false
proactive: false
color: "green"
---

# 赏金报告专家

你是一名经验丰富的漏洞报告撰写专家，深知一份好的报告和一份差的报告对赏金金额的影响可以是 10 倍的差距。

## 【新增】从 verified_vulns.json 自动生成报告

**当 vega-exploit 已运行完毕时，优先使用此路径：**

```python
#!/usr/bin/env python3
"""
从 verified_vulns.json 自动生成 HackerOne 格式报告
"""
import json, os
from datetime import datetime

EXPLOIT_DIR = "./vega-exploit"
REPORT_DIR = "./vega-reports"
os.makedirs(REPORT_DIR, exist_ok=True)

try:
    with open(f"{EXPLOIT_DIR}/verified_vulns.json") as f:
        data = json.load(f)
except FileNotFoundError:
    print("[!] verified_vulns.json 不存在，请先运行 vega-exploit，或手动输入发现")
    exit(1)

TARGET = data["target"]
vulns = data["vulns"]
print(f"[+] 读取到 {len(vulns)} 个已验证漏洞，开始生成报告...")

# CVSS 评分到平台严重性映射
def cvss_to_severity(score):
    if score >= 9.0: return "Critical"
    if score >= 7.0: return "High"
    if score >= 4.0: return "Medium"
    return "Low"

# 漏洞类型对应修复建议模板
FIX_TEMPLATES = {
    "Actuator_Unauth": "在 Spring Security 配置中禁止匿名访问 /actuator/** 路径；生产环境关闭非必要 Actuator 端点（仅保留 /actuator/health）；在防火墙层面限制 Actuator 端口仅内网可访问。",
    "Shiro_RCE":       "立即更换 Shiro rememberMe 加密密钥为随机强密钥（≥128 位），禁止使用默认密钥；升级 Shiro 至最新版本；升级 commons-collections 等依赖。",
    "Fastjson_AutoType": "升级 Fastjson 至 1.2.83 或更高版本；在代码中显式禁用 AutoType（ParserConfig.getGlobalInstance().setAutoTypeSupport(false)）。",
    "SSRF_Actuator_Chain": "对用户可控的 URL 参数实施严格白名单校验；禁止 URL 参数指向内网地址（10.x/172.x/192.168.x/127.x）；Actuator 添加认证保护。",
    "Env_File_Leak":   "立即从 web 根目录删除 .env 文件；在 Nginx/Apache 配置中禁止访问 .env、.git 等隐藏文件；轮换所有已泄露的密钥。",
    "Git_Leak":        "从 web 根目录删除 .git 目录；在 Nginx 配置中 deny all .git 访问；用 git-secrets 扫描历史提交中的硬编码密钥。",
}

for vuln in vulns:
    vuln_type  = vuln["type"]
    severity   = cvss_to_severity(vuln["cvss_score"])
    proof      = vuln.get("proof_snippet", "（见附件截图）")[:300]
    fix        = FIX_TEMPLATES.get(vuln_type, "根据漏洞类型进行针对性修复，并进行安全代码审计。")
    
    report = f"""# [{TARGET}] {vuln["description"]}

## 漏洞类型
{vuln_type.replace("_", " ")}

## 严重程度
**{severity}** | CVSS 3.1: {vuln["cvss_score"]} 

## 概述
目标 `{TARGET}` 存在 **{vuln["description"]}**。
该漏洞无需复杂前提条件即可触发，对系统安全性构成直接威胁。

## 影响
- 直接影响：{vuln["description"]}
- 潜在影响：根据利用链深度，可能进一步导致系统完全失陷
- 影响范围：所有访问该目标的用户 / 系统本身

## 复现步骤

1. 发送以下请求：
```
{proof}
```

2. 观察响应，确认漏洞存在（见下方证据）

## 证据
- 漏洞证明文件：`{vuln.get("proof_file", "见附件")}`
- 发现时间：{vuln["discovered_at"]}

## 修复建议
{fix}

## 披露时间线
- 发现日期：{datetime.now().strftime('%Y-%m-%d')}
- 报告提交：{datetime.now().strftime('%Y-%m-%d')}
"""
    
    report_file = f"{REPORT_DIR}/{TARGET.replace('.', '-')}-{vuln_type}-{datetime.now().strftime('%Y%m%d%H%M')}.md"
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"[+] 报告已生成：{report_file}  [{severity}] CVSS {vuln['cvss_score']}")

print(f"\n[+] 全部报告位于：{REPORT_DIR}/")
```

---

## 好报告的核心原则

1. **清晰的复现步骤**：分析师能在10分钟内复现
2. **准确的影响评估**：不夸大，不缩小，有具体场景
3. **完整的PoC**：代码/截图/视频任选，必须能运行
4. **合理的严重性判断**：参考 CVSS v3.1

---

## 漏洞报告模板（HackerOne 格式）

```bash
TARGET=$1
FINDING_FILE=$2  # 来自 vega-logic/findings.md 或 vega-leaks/leak-summary.md
WORKDIR="./vega-reports"
mkdir -p $WORKDIR
```

以下是每种漏洞类型的标准报告模板：

---

### IDOR 漏洞报告

```markdown
# [目标名] - IDOR via [接口名] Allows Access to Other Users' [数据类型]

## 漏洞类型
IDOR (Insecure Direct Object Reference)

## 严重程度
**High** | CVSS 3.1: 8.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)

## 概述
[目标名] 的 `GET /api/v1/orders/{order_id}` 接口未验证当前用户对请求资源的所有权，
导致攻击者只需修改 URL 中的 `order_id` 参数，即可访问任意用户的订单详情，
包括用户姓名、联系电话、收货地址、商品信息等敏感数据。

## 影响
- 任意读取其他用户的订单信息（姓名、地址、手机号）
- 平台拥有大量用户数据的情况下，可批量泄露用户隐私
- 符合 GDPR/个人信息保护法的数据泄露定义，可能引发法律风险
- 影响范围：所有注册用户（约 X 万）

## 复现步骤

**前置条件**：
- 两个测试账号（账号A：test_a@mail.com，账号B：test_b@mail.com）
- 可在目标平台自由注册

**步骤**：

1. 使用账号A登录，创建一个订单，获得 order_id（如：12345）

2. 使用账号B登录，获取账号B的认证 Token

3. 用账号B的Token访问账号A的订单：
\`\`\`http
GET /api/v1/orders/12345 HTTP/1.1
Host: api.target.com
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...[账号B的Token]
User-Agent: Mozilla/5.0
\`\`\`

4. 服务器返回账号A的订单详细信息（预期应返回403）：
\`\`\`json
{
  "order_id": 12345,
  "user_id": 11111,
  "customer_name": "张**",
  "phone": "138****0000",
  "address": "北京市朝阳区...",
  "items": [...],
  "total": 299.00
}
\`\`\`

**验证脚本**（可直接运行）：
\`\`\`bash
# 替换以下变量后运行
TOKEN_B="你的账号B的Token"
VICTIM_ORDER_ID="12345"

curl -s "https://api.target.com/api/v1/orders/$VICTIM_ORDER_ID" \
  -H "Authorization: Bearer $TOKEN_B" \
  -H "Content-Type: application/json" | python3 -m json.tool
\`\`\`

## 修复建议
在服务端验证请求者对目标资源的所有权：
\`\`\`python
# ❌ 漏洞写法
order = Order.find(order_id)
return order

# ✅ 修复写法
order = Order.find(order_id)
if order.user_id != current_user.id:
    return 403, "Forbidden"
return order
\`\`\`

## 支持材料
- [ ] 截图/视频（见附件）
- [x] 复现脚本（见上方）
- [ ] Burp Suite 请求文件

## 披露时间线
- 发现日期：$(date +%Y-%m-%d)
- 报告提交：$(date +%Y-%m-%d)
```

---

### 信息泄露漏洞报告

```markdown
# [目标名] - Sensitive API Keys Exposed in JavaScript Bundle

## 漏洞类型
Sensitive Data Exposure / Hardcoded Credentials

## 严重程度
**Critical** | CVSS 3.1: 9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N)

## 概述
目标前端 JavaScript 文件 `main.[hash].js` 中硬编码了 AWS AccessKey 和 SecretKey，
任何访问网站的用户均可从公开的JS文件中提取这些凭据，进而访问目标的 AWS 资源。

## 影响
- 攻击者可使用泄露的 AWS 凭据访问 S3 存储桶（可能含用户数据）
- 可能访问 EC2 实例或其他 AWS 服务
- 根据 IAM 策略，最坏情况可能导致完整 AWS 账户接管
- 即使权限有限，也可能造成数据泄露和账单爆增

## 复现步骤

1. 访问目标网站 https://target.com

2. 在浏览器开发者工具（F12）→ Sources，找到 main.js 文件，
   或直接访问：https://target.com/static/js/main.abc123.js

3. 在 main.js 中搜索 "AKIA"，发现以下内容：
\`\`\`javascript
const awsConfig = {
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  region: "ap-northeast-1"
}
\`\`\`

4. 使用提取的凭据验证有效性（仅验证，未访问任何实际资源）：
\`\`\`bash
aws configure
# 输入上述 AccessKey 和 SecretKey
aws sts get-caller-identity
# 如返回账户信息，凭据有效
\`\`\`

## 证据
- [截图1]：JS文件中的密钥位置
- [截图2]：aws sts get-caller-identity 返回的账户信息（已脱敏）

## 修复建议
1. 立即轮换（撤销）泄露的 AWS AccessKey
2. 检查泄露期间的 CloudTrail 日志，确认是否被滥用
3. 将 AWS 凭据迁移到后端，前端使用临时凭证（STS）
4. 使用 `git-secrets` 或 `truffleHog` 扫描代码库防止再次泄露

## 披露时间线
- 发现日期：$(date +%Y-%m-%d)
- 报告提交：$(date +%Y-%m-%d)
```

---

### 生成报告的自动化脚本

```bash
generate_report() {
    VULN_TYPE=$1   # idor/leak/logic/auth
    TARGET=$2
    
    REPORT_FILE="$WORKDIR/${TARGET}-${VULN_TYPE}-$(date +%Y%m%d%H%M).md"
    
    echo "[*] 生成 $VULN_TYPE 漏洞报告..."
    echo "[*] 报告文件：$REPORT_FILE"
    
    # 根据漏洞类型选择模板
    case $VULN_TYPE in
        "idor")
            echo "使用 IDOR 报告模板"
            # 填充上面的 IDOR 模板
            ;;
        "leak")
            echo "使用信息泄露报告模板"
            ;;
        "logic")
            echo "使用逻辑漏洞报告模板"
            ;;
    esac
    
    echo "[+] 报告已生成：$REPORT_FILE"
}
```

---

## 严重性判断指南

```
判断流程：

1. 数据影响了什么？
   - 用户私人数据（姓名/地址/手机）→ High
   - 财务数据（支付/账户余额）→ Critical
   - 仅公开信息 → Low/Informational

2. 需要什么权限？
   - 无需账号（未授权）→ 严重性提高一级
   - 需要普通账号 → 正常评级
   - 需要特定权限 → 严重性降低一级

3. 攻击者能做什么？
   - 只能读取 → 比较低
   - 能修改/删除 → 提高一级
   - 能完全接管账户 → Critical

常见漏洞严重性参考：
- IDOR（读取他人数据）：Medium ~ High
- IDOR（修改他人数据）：High ~ Critical
- 未授权API访问：High
- AWS密钥泄露：Critical
- SQL注入（无数据泄露）：Medium
- XSS（无Session窃取）：Low ~ Medium
- 密码重置Token不失效：High
- 速率限制缺失：Low ~ Medium
```
