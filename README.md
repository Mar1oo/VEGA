# VEGA - 自进化漏洞赏金猎人

<div align="center">

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](https://github.com/vega-team/vega)
[![Platform](https://img.shields.io/badge/platform-iFlow%20CLI-green.svg)](https://github.com/iflow-cli)
[![Python](https://img.shields.io/badge/python-3.7%2B-yellow.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-orange.svg)](LICENSE)

**基于 iFlow CLI 的智能化漏洞挖掘 Agent 系统**

[快速开始](#快速开始) · [安装指南](docs/user/INSTALL.md) · [使用文档](docs/user/USAGE.md) · [技术架构](docs/developer/ARCHITECTURE.md)

</div>

---

## 简介

VEGA 是一个基于 **iFlow CLI** 构建的智能化漏洞赏金挖掘系统，采用多 Agent 协同架构，通过自进化机制不断提升测试能力。它结合了混合检索、知识图谱和主动推荐等技术，让漏洞挖掘更高效、更智能。

### 核心特性

- **多 Agent 协同** - 7 个专项 Agent 流水线作业，各司其职
- **知识库自进化** - 每次测试自动复盘，持续积累经验
- **智能决策树** - 根据技术栈自动调整测试策略
- **联网搜索** - 自动搜索最新 CVE、PoC 和绕过技术
- **FOFA 集成** - 主动资产测绘，发现更多攻击面
- **Burp 插件** - 与 Burp Suite 无缝集成
- **多模态投喂** - 支持 Word/PDF/HAR 等文档投喂

---

## 快速开始

### 前置要求

- iFlow CLI 已安装
- macOS / Linux 系统
- Python 3.7+
- Burp Suite 专业版（可选）

### 安装

```bash
# 克隆仓库
git clone https://github.com/vega-team/vega.git
cd vega

# 运行安装脚本
bash install.sh

# 验证安装
iflow
/agents list     # 应看到 VEGA 系列 Agent
/commands list   # 应看到 /scan /idor /leak 等命令
```

### 基本使用

```bash
# 方式一：完整扫描流程
/recon https://target.com   # 侦察阶段
/scan                       # 完整扫描

# 方式二：直接扫描
/scan https://target.com

# 方式三：专项测试
/idor     # IDOR 越权测试
/leak     # 信息泄露检测
/report   # 生成报告
/retro    # 复盘总结
```

---

## 项目结构

```
vega/
├── agents/                    # Agent 配置文件
│   ├── vega.md               # 总指挥 Agent
│   ├── vega-scout.md         # 侦察 Agent
│   ├── vega-exploit.md       # 技术栈利用 Agent
│   ├── vega-logic.md         # 逻辑漏洞 Agent
│   ├── vega-leak.md          # 信息泄露 Agent
│   ├── vega-growth.md        # 复盘进化 Agent
│   ├── vega-report.md        # 报告生成 Agent
│   └── vega-feed.md          # 文档投喂 Agent
├── commands/                  # 快捷命令
│   ├── scan.md               # /scan 命令
│   ├── recon.md              # /recon 命令
│   ├── idor.md               # /idor 命令
│   ├── leak.md               # /leak 命令
│   ├── report.md             # /report 命令
│   ├── retro.md              # /retro 命令
│   └── feed.md               # /feed 命令
├── hooks/                     # 生命周期钩子
│   ├── bbh-session-start.py  # 会话启动钩子
│   ├── bbh-session-stop.py   # 会话结束钩子
│   └── bbh-subagent-stop.py  # 子 Agent 结束钩子
├── skills/vega/              # 技能包
│   └── SKILL.md              # 赏金猎人方法论
├── burp-plugin/              # Burp Suite 插件
│   └── vega_burp_plugin.py   # 插件主文件
├── scripts/                   # 辅助脚本
│   └── vega-feed-docs.py     # 文档投喂脚本
├── docs/                      # 文档
│   ├── user/                 # 用户文档
│   ├── developer/            # 开发者文档
│   └── api/                  # API 文档
├── examples/                  # 示例工作流
├── knowledge-schema/          # 知识库 Schema
└── install.sh                # 安装脚本
```


---

## Agent 系统

VEGA 采用 7 个专项 Agent 协同工作的架构：

### 1. VEGA (总指挥)

**职责**：协调各专项 Agent，智能决策

- 分析目标特征，选择最优测试路径
- 根据技术栈信号调整测试策略
- 决定何时跳过阶段、何时深入测试

**触发条件**：手动调用或 `/scan` 命令

### 2. VEGA-Scout (侦察)

**职责**：轻量信息收集，不触发 WAF

- 被动子域名枚举（crt.sh、证书透明度）
- JS 文件分析与接口提取
- 技术栈指纹识别
- FOFA 主动资产测绘

**输出**：`assets.json` 结构化资产信息

### 3. VEGA-Exploit (技术栈利用)

**职责**：高危技术栈漏洞利用

- Shiro 反序列化密钥爆破
- Spring Boot Actuator 未授权
- Fastjson AutoType RCE
- SSRF 内网探测
- .env / Git 源码泄露

**特点**：自动联网搜索最新 PoC 和绕过技术

### 4. VEGA-Logic (逻辑漏洞)

**职责**：业务逻辑漏洞挖掘（核心阶段）

- 水平/垂直越权测试
- 未授权访问检测
- 支付逻辑绕过
- 密码找回缺陷
- 状态机绕过
- 多账号协同验证

### 5. VEGA-Leak (信息泄露)

**职责**：敏感信息泄露检测

- JS 文件中的 API Key
- 响应体中的敏感数据
- 备份文件发现
- nuclei 规则库集成

### 6. VEGA-Report (报告生成)

**职责**：标准化漏洞报告

- 从 `verified_vulns.json` 自动填充
- CVSS 评分计算
- HackerOne/Bugcrowd 格式适配

### 7. VEGA-Growth (复盘进化)

**职责**：知识库更新与经验沉淀

- 三维结构化记忆系统
- 漏洞模式库更新
- 技术栈经验积累

---

## 测试流程

```
┌─────────────────────────────────────────────────────────────┐
│                      目标确认                                │
└─────────────────────┬───────────────────────────────────────┘
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  阶段 1: vega-scout → assets.json                          │
│  - 被动信息收集                                              │
│  - JS 文件分析                                               │
│  - 技术栈识别                                                │
└─────────────────────┬───────────────────────────────────────┘
                      ▼
            ┌─────────────────┐
            │ high_risk_signals│
            │   有 CRITICAL?   │
            └────────┬────────┘
                     │
        ┌────────────┴────────────┐
        ▼                         ▼
┌───────────────┐         ┌───────────────┐
│ 阶段 1.5:     │         │  继续下一阶段  │
│ vega-exploit  │         └───────┬───────┘
│ (技术栈利用)   │                 │
└───────┬───────┘                 ▼
        │               ┌─────────────────────┐
        │               │ 阶段 2: vega-logic  │
        │               │ (逻辑漏洞，70%精力)  │
        │               └──────────┬──────────┘
        │                          │
        │                          ▼
        │               ┌─────────────────────┐
        │               │ 阶段 3: vega-leak   │
        │               │ (信息泄露，20%精力)  │
        │               └──────────┬──────────┘
        │                          │
        └─────────────┬────────────┘
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  阶段 4: vega-report → 漏洞报告                             │
└─────────────────────┬───────────────────────────────────────┘
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  阶段 5: vega-growth → 知识库更新                           │
└─────────────────────────────────────────────────────────────┘
```

---

## 快捷命令

| 命令 | 说明 | 示例 |
|------|------|------|
| `/recon` | 轻量侦察 | `/recon https://target.com` |
| `/scan` | 完整扫描 | `/scan` 或 `/scan https://target.com` |
| `/idor` | IDOR 专项 | `/idor` |
| `/leak` | 信息泄露 | `/leak` |
| `/report` | 生成报告 | `/report` |
| `/retro` | 复盘总结 | `/retro` |
| `/feed` | 文档投喂 | `/feed 报告.docx` |

---

## 知识库系统

### 知识库位置

```
~/.iflow/vega-memory/
├── vuln-patterns.json       # 漏洞模式库
├── tech-stack-patterns.json # 技术栈经验
├── business-patterns.json   # 业务类型经验
├── idor-params-hit-table.json # IDOR 参数命中统计
├── lessons-learned.md       # 历史经验
├── target-patterns.md       # 目标模式记录
└── waf-bypass.md            # WAF 绕过技巧
```

### 知识库投喂

```bash
# 投喂单个文档
python scripts/vega-feed-docs.py 漏洞报告.docx

# 投喂整个目录
python scripts/vega-feed-docs.py ~/Documents/SRC报告/
```

---

## Burp Suite 集成

VEGA 提供 Burp Suite 插件，实现与 Burp 的无缝集成：

### 安装

1. 打开 Burp Suite → Extender → Extensions
2. 点击 Add → 选择 Python 环境
3. 加载 `burp-plugin/vega_burp_plugin.py`

### 功能

- 自动同步 Burp 流量到 VEGA 工作目录
- 高亮显示敏感信息泄露
- 右键菜单快速调用 VEGA Agent

详见 [Burp 插件文档](docs/user/BURP_PLUGIN.md)


---

## 文档

- [安装指南](docs/user/INSTALL.md) - 详细安装步骤
- [使用手册](docs/user/USAGE.md) - 完整使用说明
- [技术架构](docs/developer/ARCHITECTURE.md) - 系统架构详解
- [Agent 配置](docs/api/AGENTS.md) - Agent 配置参数
- [Burp 插件](docs/user/BURP_PLUGIN.md) - Burp 集成指南

---

## 示例

查看 [examples/](examples/) 目录获取完整示例：

- [基础扫描流程](examples/basic-scan.md)
- [IDOR 深度测试](examples/idor-deep-dive.md)
- [技术栈漏洞利用](examples/exploit-chain.md)

---

## 安全声明

**⚠️ VEGA 仅限授权的安全研究使用**

- ✅ 在授权范围内使用
- ✅ 用于学习和研究目的
- ✅ 用于授权渗透测试项目
- ❌ 禁止用于任何非法活动
- ❌ 禁止用于未授权的测试

使用本工具进行任何非法活动，责任由使用者自行承担。

---

## 贡献指南

欢迎贡献代码、报告问题或提出建议！

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 开启 Pull Request

详见 [贡献指南](CONTRIBUTING.md)

---

## 更新日志

### v2.0.0 (2026-03-31)

**新功能**:
- ✅ FOFA 主动资产测绘集成
- ✅ 三维结构化记忆系统
- ✅ nuclei 规则库整合
- ✅ 严重性评级校准
- ✅ 多账号协同验证框架
- ✅ Burp Suite 插件

**改进**:
- 侦察速度提升 50%
- 减少 60-80% 无效测试
- 自动联网搜索最新 PoC

详见 [CHANGELOG.md](CHANGELOG.md)

---

## 许可证

本项目采用 MIT 许可证 - 详见 [LICENSE](LICENSE) 文件

---

## 致谢

- [iFlow CLI](https://github.com/iflow-cli) - 强大的 AI Agent 框架
- [nuclei](https://github.com/projectdiscovery/nuclei) - 漏洞扫描模板
- [FOFA](https://fofa.info) - 网络空间测绘引擎

---

## 联系方式

- **问题反馈**: [GitHub Issues](https://github.com/vega-team/vega/issues)
- **功能建议**: [GitHub Discussions](https://github.com/vega-team/vega/discussions)

---

<div align="center">

**VEGA Team** | 2026

[⬆ 返回顶部](#vega---自进化漏洞赏金猎人)

</div>
