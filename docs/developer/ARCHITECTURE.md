# VEGA 技术架构

本文档详细介绍 VEGA 的系统架构、设计理念和技术实现。

---

## 目录

- [架构概览](#架构概览)
- [核心组件](#核心组件)
- [Agent 系统](#agent-系统)
- [知识库系统](#知识库系统)
- [数据流](#数据流)
- [扩展机制](#扩展机制)

---

## 架构概览

VEGA 采用**多 Agent 协同架构**，基于 iFlow CLI 框架构建。

```
┌─────────────────────────────────────────────────────────────────┐
│                         iFlow CLI 框架                          │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                    VEGA 总指挥 Agent                     │   │
│  │                    (vega.md)                            │   │
│  └─────────────────────────────────────────────────────────┘   │
│                              │                                  │
│                              ▼                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                   Agent 调度层                          │   │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐       │   │
│  │  │  Scout  │ │ Exploit │ │  Logic  │ │  Leak   │       │   │
│  │  └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘       │   │
│  │       │          │          │          │               │   │
│  │       └──────────┴──────────┴──────────┘               │   │
│  └─────────────────────────────────────────────────────────┘   │
│                              │                                  │
│                              ▼                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                   支撑系统                               │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐     │   │
│  │  │  知识库     │  │  钩子系统   │  │  外部API    │     │   │
│  │  │  (Memory)   │  │  (Hooks)    │  │  (FOFA等)   │     │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 核心组件

### 1. Agent 系统

Agent 是 VEGA 的核心执行单元，每个 Agent 负责特定的测试任务。

**Agent 配置结构**：

```yaml
---
agentType: "vega-scout"        # Agent 类型标识
name: "VEGA Scout"              # 显示名称
description: "侦察 Agent..."    # 描述
whenToUse: "需要轻量侦察时"     # 使用场景
allowedTools: ["Read", "Write", "Bash", "web_search"]  # 允许的工具
isInheritTools: true            # 是否继承父 Agent 工具
isInheritMcps: true             # 是否继承 MCP 工具
proactive: false                # 是否主动触发
color: "blue"                   # 显示颜色
---

# Agent Prompt 内容
...
```

### 2. 命令系统

命令是用户交互的快捷方式，映射到 Agent 调用。



**命令配置结构**：

```yaml
---
name: scan
description: 执行完整漏洞扫描
prompt: |
  调用 VEGA 主 Agent 执行完整扫描流程
  ...
---

# 命令详细说明
...
```

### 3. 钩子系统

钩子在特定生命周期事件触发，实现自动化。

**钩子类型**：

| 钩子 | 触发时机 | 用途 |
|------|---------|------|
| `session-start` | 会话开始 | 初始化环境、加载知识库 |
| `session-stop` | 会话结束 | 清理临时文件、保存状态 |
| `subagent-stop` | 子 Agent 结束 | 收集结果、触发后续流程 |

**钩子配置** (`settings-hooks.json`)：

```json
{
  "hooks": {
    "session-start": {
      "command": "python3 hooks/bbh-session-start.py",
      "enabled": true
    },
    "session-stop": {
      "command": "python3 hooks/bbh-session-stop.py",
      "enabled": true
    },
    "subagent-stop": {
      "command": "python3 hooks/bbh-subagent-stop.py",
      "enabled": true
    }
  }
}
```

### 4. 知识库系统

知识库实现经验积累和智能推荐。

**三维索引结构**：

```
~/.iflow/vega-memory/
├── vuln-patterns.json         # 漏洞维度
├── tech-stack-patterns.json   # 技术栈维度
├── business-patterns.json     # 业务维度
├── idor-params-hit-table.json # IDOR 参数统计
├── lessons-learned.md         # 经验总结
├── target-patterns.md         # 目标模式
└── waf-bypass.md              # WAF 绕过技巧
```

---

## Agent 系统

### Agent 生命周期

```
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  创建    │ -> │  执行    │ -> │  输出    │ -> │  结束    │
│  Context │    │  Tasks   │    │  Results │    │  Hook    │
└──────────┘    └──────────┘    └──────────┘    └──────────┘
```

### Agent 通信

Agent 之间通过**结构化文件**通信，而非直接消息传递：

```
vega-scout                    vega-exploit                   vega-logic
    │                              │                              │
    │  写入 assets.json            │                              │
    ├─────────────────────────────>│                              │
    │                              │  读取 assets.json            │
    │                              │  写入 verified_vulns.json    │
    │                              ├─────────────────────────────>│
    │                              │                              │
    │                              │                    读取 verified_vulns.json
    │                              │                    写入 findings.md
```

### Agent 决策树

每个 Agent 内部实现决策逻辑：

```python
# 伪代码示例
def vega_main():
    assets = scout(target)
    
    if has_critical_signals(assets):
        vulns = exploit(assets)
        if vulns:
            return report(vulns)
    
    logic_vulns = logic_test(assets)
    leak_vulns = leak_test(assets)
    
    return report(logic_vulns + leak_vulns)
```



---

## 知识库系统

### 数据结构

#### vuln-patterns.json

```json
{
  "IDOR": {
    "count": 15,
    "success_count": 12,
    "typical_endpoints": [
      "/api/user/{id}",
      "/api/order/{order_id}",
      "/api/file/{file_id}"
    ],
    "bypass_techniques": [
      "修改 ID 参数为其他用户 ID",
      "修改请求方法 GET -> POST",
      "添加 X-User-ID 头"
    ],
    "lessons": [
      "优先测试数字型 ID，比 UUID 更容易枚举",
      "注意检查响应长度差异"
    ]
  },
  "支付绕过": {
    "count": 5,
    "success_count": 3,
    "typical_endpoints": [
      "/api/pay",
      "/api/order/create"
    ],
    "bypass_techniques": [
      "修改 amount 参数为负数",
      "并发请求绕过余额检查",
      "修改商品 ID 为低价商品"
    ]
  }
}
```

#### tech-stack-patterns.json

```json
{
  "Spring Boot": {
    "quick_wins": [
      "Actuator 未授权访问",
      "SnakeYAML 反序列化",
      "SpEL 注入"
    ],
    "waf_bypass": [
      "使用 /actuator;path 绕过",
      "X-Forwarded-For 伪造"
    ],
    "experience": [
      "Spring Boot 1.x 默认暴露更多端点",
      "检查 /actuator/env 端点"
    ]
  },
  "Shiro": {
    "quick_wins": [
      "默认密钥利用",
      "RememberMe 反序列化"
    ],
    "known_keys": [
      "kPH+bIxk5D2deZiIxcaaaA==",
      "4AvVhmFLUs0KTA3Kprsdag=="
    ],
    "experience": [
      "使用 ysoserial 生成 payload",
      "注意 CC 链依赖版本"
    ]
  }
}
```

#### idor-params-hit-table.json

```json
{
  "params": {
    "user_id": {"hits": 25, "success": 20},
    "id": {"hits": 18, "success": 12},
    "order_id": {"hits": 15, "success": 10},
    "file_id": {"hits": 10, "success": 8},
    "uid": {"hits": 8, "success": 6},
    "account_id": {"hits": 7, "success": 5}
  }
}
```

### 知识检索

VEGA 使用**精准加载**策略，而非全量读取：

```python
# 伪代码
def load_relevant_knowledge(assets):
    tech_stack = assets.get("tech_stack", [])
    
    # 只加载相关技术栈的经验
    knowledge = {}
    for tech in tech_stack:
        knowledge[tech] = load_tech_patterns(tech)
    
    # 加载 IDOR 高频参数
    knowledge["idor_params"] = load_idor_params_table()
    
    return knowledge
```

---

## 数据流

### 完整测试流程数据流

```
用户输入
    │
    ▼
┌─────────────┐
│  vega.md    │ ─── 解析目标，创建工作目录
└─────────────┘
    │
    ▼
┌─────────────┐
│ vega-scout  │ ─── 输出 assets.json
└─────────────┘
    │
    ├── 有高危信号 ──▶ ┌──────────────┐ ─── 输出 verified_vulns.json
    │                 │ vega-exploit │
    │                 └──────────────┘
    │                        │
    ├── 无高危信号 ──────────┤
    │                        │
    ▼                        ▼
┌─────────────┐        ┌─────────────┐
│ vega-logic  │        │ vega-leak   │
└─────────────┘        └─────────────┘
    │                        │
    │    输出 findings.md    │  输出 sensitive-data.txt
    │                        │
    └───────────┬────────────┘
                │
                ▼
        ┌─────────────┐
        │ vega-report │ ─── 输出 penetration-test-report.md
        └─────────────┘
                │
                ▼
        ┌─────────────┐
        │ vega-growth │ ─── 更新知识库
        └─────────────┘
```



---

## 扩展机制

### 添加新 Agent

1. 创建 Agent 配置文件：

```bash
# 在 agents/ 目录下创建新文件
touch agents/vega-custom.md
```

2. 编写 Agent 配置：

```yaml
---
agentType: "vega-custom"
name: "VEGA Custom"
description: "自定义测试 Agent"
whenToUse: "需要执行自定义测试时"
allowedTools: ["Read", "Write", "Bash"]
isInheritTools: true
isInheritMcps: true
proactive: false
color: "purple"
---

# 自定义测试逻辑
你是一个专门测试 XXX 漏洞的 Agent...

## 测试流程
1. ...
2. ...
```

3. 在主 Agent 中调用：

```markdown
## 测试流程

### 阶段 X：自定义测试

$vega-custom 对目标执行自定义测试
```

### 添加新命令

1. 创建命令配置文件：

```bash
touch commands/custom.md
```

2. 编写命令配置：

```yaml
---
name: custom
description: 执行自定义测试
prompt: |
  $vega-custom 执行自定义测试
---
```

### 添加新钩子

1. 创建钩子脚本：

```python
# hooks/custom-hook.py
import sys

def main():
    print("Custom hook executed!")
    # 自定义逻辑
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

2. 注册钩子：

```json
// hooks/settings-hooks.json
{
  "hooks": {
    "custom-event": {
      "command": "python3 hooks/custom-hook.py",
      "enabled": true
    }
  }
}
```

---

## 外部集成

### FOFA API

VEGA 集成 FOFA 进行主动资产测绘：

```python
# FOFA API 调用示例
import requests
import base64

def fofa_search(query, email, api_key):
    query_b64 = base64.b64encode(query.encode()).decode()
    url = f"https://fofa.info/api/v1/search/all?email={email}&key={api_key}&qbase64={query_b64}"
    response = requests.get(url)
    return response.json()

# 搜索子域名
results = fofa_search('domain="example.com"')
```

### Burp Suite 集成

VEGA 提供 Burp Suite 插件实现流量同步：

```python
# Burp 插件核心逻辑
class VegaBurpPlugin(BurpExtender):
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # 提取请求信息
        url = self._helpers.analyzeRequest(messageInfo).getUrl()
        
        # 检查敏感信息
        if self.contains_sensitive_data(messageInfo):
            # 高亮显示
            messageInfo.setHighlight("red")
            
        # 同步到 VEGA 工作目录
        self.sync_to_vega(messageInfo)
```

---

## 性能优化

### 1. 上下文管理

避免在对话中保留大量数据：

```markdown
<!-- 错误：在对话中粘贴大量内容 -->
侦察结果：
{大量 JSON 数据}

<!-- 正确：使用文件传递 -->
侦察结果已保存到 assets.json，请读取该文件
```

### 2. 并行执行

多个独立任务并行执行：

```
# 同时启动多个 Agent
$vega-logic 测试逻辑漏洞
$vega-leak 检测信息泄露
```

### 3. 精准知识加载

只加载相关知识，避免全量读取：

```python
# 错误：全量读取
knowledge = read_all_knowledge()

# 正确：按需加载
knowledge = load_tech_patterns(["Spring Boot", "MySQL"])
```

---

## 安全考虑

### 1. 凭证管理

不在代码中硬编码凭证：

```bash
# 使用环境变量
export FOFA_EMAIL="xxx"
export FOFA_API_KEY="xxx"
```

### 2. 输出脱敏

报告中自动脱敏敏感信息：

```python
def mask_sensitive(text):
    # 脱敏 API Key
    text = re.sub(r'(api[_-]?key["\s:=]+)["\']?[\w-]{20,}', r'\1***', text)
    # 脱敏密码
    text = re.sub(r'(password["\s:=]+)["\']?\S+', r'\1***', text)
    return text
```

### 3. 请求频率控制

避免触发 WAF：

```python
import time

def safe_request(url):
    time.sleep(2)  # 请求间隔
    return requests.get(url)
```

---

[返回主页](../../README.md)
