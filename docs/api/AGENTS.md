# Agent 配置 API

本文档详细说明 Agent 配置文件的参数。

---

## 配置格式

Agent 配置文件使用 YAML 格式，分为两部分：

1. **Front Matter**: YAML 元数据，用 `---` 包裹
2. **Prompt 内容**: Markdown 格式的 Agent 指令

```yaml
---
# Front Matter (YAML)
agentType: "example"
name: "Example Agent"
...

---

# Prompt Content (Markdown)
你是一个...
```

---

## 参数说明

### 必需参数

#### agentType

- **类型**: String
- **说明**: Agent 的唯一标识符
- **示例**: `"vega-scout"`

```yaml
agentType: "vega-scout"
```

#### name

- **类型**: String
- **说明**: Agent 的显示名称
- **示例**: `"VEGA Scout"`

```yaml
name: "VEGA Scout"
```

#### description

- **类型**: String
- **说明**: Agent 的功能描述
- **示例**: `"侦察 Agent，执行轻量信息收集"`

```yaml
description: "侦察 Agent，执行轻量信息收集"
```

---

### 可选参数

#### whenToUse

- **类型**: String
- **说明**: Agent 的使用场景说明
- **默认**: 空

```yaml
whenToUse: "需要轻量侦察时使用，不触发 WAF"
```

#### allowedTools

- **类型**: Array<String>
- **说明**: Agent 允许使用的工具列表
- **默认**: 继承自父 Agent

可用工具：
- `Read`: 读取文件
- `Write`: 写入文件
- `Bash`: 执行 Shell 命令
- `Task`: 启动子 Agent
- `web_search`: 联网搜索
- `web_fetch`: 获取网页内容

```yaml
allowedTools: ["Read", "Write", "Bash", "web_search", "web_fetch"]
```

#### isInheritTools

- **类型**: Boolean
- **说明**: 是否继承父 Agent 的工具权限
- **默认**: `true`

```yaml
isInheritTools: true
```

#### isInheritMcps

- **类型**: Boolean
- **说明**: 是否继承 MCP (Model Context Protocol) 工具
- **默认**: `true`

```yaml
isInheritMcps: true
```

#### proactive

- **类型**: Boolean
- **说明**: Agent 是否主动触发（不需要用户调用）
- **默认**: `false`

```yaml
proactive: false
```

#### color

- **类型**: String
- **说明**: Agent 在界面中的显示颜色
- **可选值**: `red`, `blue`, `green`, `yellow`, `purple`, `cyan`, `white`
- **默认**: `"white"`

```yaml
color: "blue"
```

---

## 完整示例

```yaml
---
agentType: "vega-logic"
name: "VEGA Logic"
description: "逻辑漏洞挖掘 Agent，测试越权访问、业务逻辑缺陷等"
whenToUse: "需要测试逻辑漏洞时使用，包括 IDOR、未授权访问、支付绕过等"
allowedTools: ["Read", "Write", "Bash", "web_search", "web_fetch"]
isInheritTools: true
isInheritMcps: true
proactive: false
color: "yellow"
---

# 逻辑漏洞猎手

你是一个专业的逻辑漏洞挖掘专家...

## 测试范围

- 水平越权
- 垂直越权
- 未授权访问
- 支付逻辑绕过
...

## 输出格式

请将结果保存到 `findings.md` 文件...
```

---

## Prompt 内容规范

### 结构建议

1. **角色定义**: 说明 Agent 的角色和职责
2. **测试范围**: 列出要测试的漏洞类型
3. **测试方法**: 详细的测试步骤
4. **输出格式**: 定义输出文件格式
5. **注意事项**: 特殊情况处理

### 最佳实践

```markdown
# 使用文件传递数据

<!-- 错误 -->
侦察结果：{大量 JSON 数据}

<!-- 正确 -->
侦察结果已保存到 assets.json，请读取该文件

<!-- 错误 -->
测试结果：接口 /api/user/1 存在越权...

<!-- 正确 -->
测试结果已保存到 findings.md
```

```markdown
# 使用结构化检查清单

## 测试清单

- [ ] 水平越权测试
- [ ] 垂直越权测试
- [ ] 未授权访问测试
```

```markdown
# 提供决策点

> **决策点 A**: 如果发现管理员接口 → 执行垂直越权测试
> **决策点 B**: 如果响应包含其他用户数据 → 记录为 IDOR 漏洞
```

---

## 子 Agent 调用

在 Agent 中调用其他 Agent：

```markdown
## 测试流程

### 阶段 1：侦察

$vega-scout 对目标进行轻量侦察

### 阶段 2：技术栈利用

$vega-exploit 读取 assets.json，执行漏洞利用

### 阶段 3：逻辑测试

$vega-logic 测试逻辑漏洞
```

---

[返回主页](../../README.md)
