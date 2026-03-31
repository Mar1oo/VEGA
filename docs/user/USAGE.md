# VEGA 使用手册

本文档详细介绍 VEGA 的使用方法和最佳实践。

---

## 目录

- [快速开始](#快速开始)
- [命令详解](#命令详解)
- [工作流程](#工作流程)
- [高级用法](#高级用法)
- [最佳实践](#最佳实践)
- [输出文件](#输出文件)

---

## 快速开始

### 第一次使用

```bash
# 启动 iFlow CLI
iflow

# 执行第一次扫描
/scan https://example.com
```

VEGA 会自动执行完整的测试流程：
1. 侦察 → 生成 `assets.json`
2. 技术栈利用（如发现高危信号）
3. 逻辑漏洞测试
4. 信息泄露检测
5. 生成报告
6. 复盘总结

---

## 命令详解

### /recon - 轻量侦察

侦察阶段不触发 WAF，收集被动信息。

**语法**：
```
/recon <target_url>
```

**示例**：
```
/recon https://target.com
/recon http://192.168.1.100:8080
```

**输出**：
- `vega-recon/assets.json` - 结构化资产信息
- `vega-recon/dns.txt` - DNS 记录
- `vega-recon/tech-stack.txt` - 技术栈识别
- `vega-recon/js-findings.txt` - JS 文件发现

**手动调用 Agent**：
```
$vega-scout 对 https://target.com 进行轻量侦察，重点：JS接口、技术栈、备份文件
```

---

### /scan - 完整扫描

执行完整的漏洞扫描流程。

**语法**：
```
/scan [<target_url>]
```

**示例**：
```
/scan                    # 使用已有侦察结果
/scan https://target.com # 指定新目标
```

**流程**：
```
vega-scout → vega-exploit → vega-logic → vega-leak → vega-report
```

**决策逻辑**：
- 如果侦察发现 CRITICAL 高危信号 → 优先技术栈利用
- 如果技术栈利用成功 → 直接生成报告
- 否则 → 执行完整逻辑测试流程

---

### /idor - IDOR 专项测试

专门测试越权访问漏洞。

**语法**：
```
/idor
```

**测试项目**：
- 水平越权（用户A访问用户B的数据）
- 垂直越权（普通用户访问管理员接口）
- 未授权访问（无需登录访问受保护资源）



**手动调用 Agent**：
```
$vega-logic 对以下接口进行 IDOR 测试：
1. /api/user/{id}/profile
2. /api/order/{order_id}
3. /api/admin/users
```

---

### /leak - 信息泄露检测

检测敏感信息泄露。

**语法**：
```
/leak
```

**检测范围**：
- JS 文件中的 API Key、Token
- 响应体中的敏感数据
- 备份文件（.bak、.old、.zip）
- Git/SVN 信息泄露
- 配置文件泄露（.env、config.php）

**内置规则**：
- AWS Access Key
- GitHub Token
- Stripe API Key
- JWT Token
- 数据库连接串
- 私钥文件

---

### /report - 生成报告

生成标准化漏洞报告。

**语法**：
```
/report
```

**输出格式**：
- Markdown 格式
- 包含 CVSS 评分
- HackerOne/Bugcrowd 兼容

**报告结构**：
```markdown
# 漏洞报告

## 摘要
- 目标：xxx
- 发现漏洞数：N
- 最高严重性：HIGH/CRITICAL

## 漏洞列表

### 漏洞 1：水平越权访问
- **严重性**：HIGH
- **CVSS**：7.5
- **影响**：...
- **PoC**：...
- **修复建议**：...
```

---

### /retro - 复盘总结

总结本次测试，更新知识库。

**语法**：
```
/retro
```

**复盘内容**：
1. 本次发现的漏洞类型统计
2. 成功的测试方法
3. 遇到的困难及解决方案
4. WAF 绕过技巧（如有）
5. 改进建议

**知识库更新**：
- `vuln-patterns.json` - 漏洞模式
- `tech-stack-patterns.json` - 技术栈经验
- `idor-params-hit-table.json` - IDOR 参数统计

---

### /feed - 文档投喂

将历史文档导入知识库。

**语法**：
```
/feed <file_or_directory>
```

**示例**：
```
/feed 漏洞报告.docx
/feed ~/Documents/SRC报告/
/feed /path/to/har/file.har
```

**支持格式**：
- Word (.docx)
- PDF (.pdf)
- HAR (.har)
- Markdown (.md)
- 纯文本 (.txt)



---

## 工作流程

### 场景一：有明确目标

```bash
# 1. 执行完整扫描
/scan https://target.com

# 2. 查看报告
cat vega-workspace/bbh-target-com-DATE/pocs/*.md

# 3. 如需深入测试
/idor    # 深入越权测试
/leak    # 深入信息泄露

# 4. 复盘总结
/retro
```

### 场景二：需要手动控制流程

```bash
# 1. 先侦察
/recon https://target.com

# 2. 分析 assets.json，确认技术栈
cat vega-recon/assets.json | grep -i "shiro\|spring\|fastjson"

# 3. 如有高危信号，先尝试技术栈利用
$vega-exploit 读取 assets.json，执行漏洞利用

# 4. 否则进行逻辑测试
$vega-logic 目标有以下功能：[登录、注册、支付、订单管理]

# 5. 信息泄露检测
/leak

# 6. 生成报告
/report
```

### 场景三：已有 Burp 流量

```bash
# 1. 导出 Burp 流量为 HAR
# 2. 投喂到知识库
/feed traffic.har

# 3. 分析并测试
$vega-logic 分析已投喂的流量，寻找越权点
```

---

## 高级用法

### 自定义测试范围

在 Agent 调用时指定范围：

```
$vega-logic 只测试以下接口：
- /api/user/*
- /api/order/*
- /api/admin/*

跳过：
- /api/public/*
```

### 添加自定义检查

编辑 `agents/vega-logic.md`，添加自定义检查项：

```markdown
### 自定义检查

- [ ] 检查 X-API-Key 是否可预测
- [ ] 检查订单号是否连续
- [ ] 检查验证码是否弱随机
```

### 配置多账号测试

VEGA 支持多账号协同验证：

```
$vega-logic 使用以下账号进行 IDOR 测试：
- attacker: user1@test.com / password123
- victim: user2@test.com / password456
```

### WAF 绕过策略

当检测到 WAF 时，VEGA 会自动尝试：

1. **编码绕过**：URL 编码、双重编码、Unicode 编码
2. **大小写混淆**：`SeLeCt` → `select`
3. **注释混淆**：`sel/**/ect`
4. **IP 进制**：`192.168.1.1` → `3232235777`
5. **请求方法切换**：GET → POST → PUT

手动指定绕过策略：

```
$vega-exploit 使用双重编码绕过 WAF，测试 /api/admin
```



---

## 最佳实践

### 1. 目标理解优先

在开始测试前，花时间理解目标：

```bash
# 手动浏览目标，记录功能点
echo "目标功能：
- [ ] 登录/注册
- [ ] 支付功能
- [ ] 用户中心
- [ ] 后台管理
" > vega-workspace/notes/target-profile.md
```

### 2. 保持低调

- 使用轻量侦察，避免触发 WAF
- 请求间隔 2-5 秒
- 不要使用自动漏扫工具

### 3. 优先级排序

```
技术栈漏洞 > 逻辑漏洞 > 信息泄露
CRITICAL > HIGH > MEDIUM > LOW
```

### 4. 记录一切

每个发现立即记录：

```bash
# 发现可疑接口
echo "## 发现未授权访问
接口: /api/admin/users
请求: curl -H 'Cookie: session=xxx' https://target.com/api/admin/users
响应: {\"users\": [...]}
" > vega-workspace/pocs/001-unauthorized.md
```

### 5. 复盘必做

每次测试后执行 `/retro`，让知识库持续进化。

---

## 输出文件

### 目录结构

```
vega-workspace/
└── bbh-{target}-{date}/
    ├── recon/
    │   ├── assets.json        # 结构化资产信息
    │   ├── dns.txt            # DNS 记录
    │   ├── tech-stack.txt     # 技术栈
    │   └── js-findings.txt    # JS 发现
    ├── logic/
    │   └── findings.md        # 逻辑漏洞发现
    ├── leaks/
    │   └── sensitive-data.txt # 信息泄露
    ├── pocs/
    │   ├── 001-idor.md        # PoC 文档
    │   └── 002-unauth.md
    ├── notes/
    │   └── target-profile.md  # 目标画像
    └── penetration-test-report.md  # 最终报告
```

### assets.json 结构

```json
{
  "target": "https://example.com",
  "subdomains": ["api.example.com", "admin.example.com"],
  "ips": ["192.168.1.1", "192.168.1.2"],
  "tech_stack": ["Spring Boot", "Vue.js", "MySQL"],
  "js_files": [
    {"url": "/static/app.js", "size": 1024, "apis": ["/api/user"]}
  ],
  "high_risk_signals": [
    {"type": "Shiro", "severity": "CRITICAL", "source": "header"}
  ],
  "fofa_high_risk": ["Redis 未授权", "MongoDB 暴露"],
  "icp": {"icp_id": "xxx", "company": "xxx公司"}
}
```

### verified_vulns.json 结构

```json
{
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "type": "IDOR",
      "severity": "HIGH",
      "cvss": 7.5,
      "title": "水平越权访问用户数据",
      "endpoint": "/api/user/{id}/profile",
      "method": "GET",
      "poc": "curl -H 'Cookie: session=attacker' /api/user/victim_id/profile",
      "impact": "攻击者可访问任意用户敏感信息",
      "remediation": "在服务端验证当前用户是否有权访问目标资源"
    }
  ]
}
```

---

## 常见问题

### Q: 如何测试需要登录的功能？

A: 在 Agent 调用时提供凭证：
```
$vega-logic 使用以下凭证测试：
- 用户名: test@example.com
- 密码: password123
```

### Q: 如何处理验证码？

A: VEGA 会尝试识别验证码类型并给出建议：
- 简单图形验证码：尝试 OCR
- 短信验证码：检查是否有速率限制、枚举漏洞
- reCAPTCHA：建议手动处理

### Q: 扫描太慢怎么办？

A: 
1. 只执行特定阶段：`/idor` 或 `/leak`
2. 缩小测试范围
3. 使用已有的侦察结果

### Q: 如何导出报告？

A: 报告已保存为 Markdown 格式，可直接：
```bash
# 复制到剪贴板
cat vega-workspace/bbh-*/penetration-test-report.md | pbcopy

# 转换为 PDF
pandoc penetration-test-report.md -o report.pdf
```

---

[返回主页](../../README.md)
