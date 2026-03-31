# VEGA 安装指南

本文档详细介绍 VEGA 的安装过程，包括所有依赖项的配置。

---

## 目录

- [系统要求](#系统要求)
- [前置依赖](#前置依赖)
- [安装步骤](#安装步骤)
- [配置](#配置)
- [验证安装](#验证安装)
- [故障排除](#故障排除)

---

## 系统要求

### 支持的操作系统

| 操作系统 | 版本 | 状态 |
|---------|------|------|
| macOS | 11.0+ | ✅ 完全支持 |
| Ubuntu | 20.04+ | ✅ 完全支持 |
| Debian | 11+ | ✅ 完全支持 |
| CentOS | 8+ | ✅ 完全支持 |
| Windows | 10/11 | ⚠️ 需要 WSL2 |

### 硬件要求

- **CPU**: 2 核心以上
- **内存**: 4GB 以上（推荐 8GB）
- **磁盘**: 500MB 可用空间

---

## 前置依赖

### 1. iFlow CLI

VEGA 基于 iFlow CLI 运行，需要先安装 iFlow CLI：

```bash
# macOS/Linux
curl -fsSL https://get.iflow-cli.dev | bash

# 或使用 npm
npm install -g @iflow/cli

# 验证安装
iflow --version
```

### 2. Python 3.7+

```bash
# macOS (使用 Homebrew)
brew install python3

# Ubuntu/Debian
sudo apt update
sudo apt install python3 python3-pip

# 验证安装
python3 --version  # 应显示 Python 3.7+
```

### 3. Git

```bash
# macOS
brew install git

# Ubuntu/Debian
sudo apt install git

# 验证安装
git --version
```

### 4. curl / wget

```bash
# macOS (通常已预装)
brew install curl wget

# Ubuntu/Debian
sudo apt install curl wget
```

### 5. 可选依赖

#### Burp Suite (用于插件集成)

- 下载 [Burp Suite Professional](https://portswigger.net/burp)
- 安装 Jython 用于 Python 扩展支持

#### FOFA API (用于主动资产测绘)

- 注册 [FOFA 账号](https://fofa.info)
- 获取 API Key

---

## 安装步骤

### 方式一：使用安装脚本（推荐）

```bash
# 1. 克隆仓库
git clone https://github.com/vega-team/vega.git
cd vega

# 2. 运行安装脚本
bash install.sh

# 3. 验证安装
iflow
/agents list
```

### 方式二：手动安装

#### 步骤 1：克隆仓库

```bash
git clone https://github.com/vega-team/vega.git
cd vega
```


#### 步骤 2：创建知识库目录

```bash
# 创建知识库目录
mkdir -p ~/.iflow/vega-memory

# 初始化知识库文件
touch ~/.iflow/vega-memory/lessons-learned.md
touch ~/.iflow/vega-memory/target-patterns.md
touch ~/.iflow/vega-memory/waf-bypass.md
```

#### 步骤 3：复制 Agent 配置

```bash
# 确保 iFlow 配置目录存在
mkdir -p ~/.iflow/agents
mkdir -p ~/.iflow/commands
mkdir -p ~/.iflow/hooks
mkdir -p ~/.iflow/skills/vega

# 复制配置文件
cp -r agents/*.md ~/.iflow/agents/
cp -r commands/*.md ~/.iflow/commands/
cp -r hooks/* ~/.iflow/hooks/
cp -r skills/vega/* ~/.iflow/skills/vega/
```

#### 步骤 4：配置钩子

```bash
# 复制钩子配置
cp hooks/settings-hooks.json ~/.iflow/settings-hooks.json
```

#### 步骤 5：安装 Python 依赖（可选）

```bash
# 安装文档投喂脚本的依赖
pip3 install python-docx PyPDF2 beautifulsoup4 lxml
```

---

## 配置

### 1. FOFA API 配置

编辑 `agents/vega-scout.md`，配置你的 FOFA 凭证：

```yaml
fofa:
  email: "your-email@example.com"
  api_key: "your-api-key"
```

或使用环境变量：

```bash
export FOFA_EMAIL="your-email@example.com"
export FOFA_API_KEY="your-api-key"
```

### 2. 工作目录配置

默认工作目录为 `./vega-workspace/`，可在 Agent 配置中修改：

```bash
# 在 vega.md 中修改
WORKDIR="./vega-workspace"  # 改为你想要的路径
```

### 3. 知识库路径

知识库默认存储在 `~/.iflow/vega-memory/`，可通过环境变量修改：

```bash
export VEGA_MEMORY_DIR="/custom/path/to/memory"
```

---

## 验证安装

### 1. 检查 Agent

启动 iFlow CLI 并检查 Agent：

```bash
iflow
```

在 iFlow 中执行：

```
/agents list
```

应该看到以下 Agent：

```
VEGA                 - 总指挥 Agent
VEGA Scout           - 侦察 Agent
VEGA Exploit         - 技术栈利用 Agent
VEGA Logic           - 逻辑漏洞 Agent
VEGA Leak            - 信息泄露 Agent
VEGA Growth          - 复盘进化 Agent
VEGA Report          - 报告生成 Agent
VEGA Feed            - 文档投喂 Agent
```

### 2. 检查命令

```
/commands list
```

应该看到以下命令：

```
/recon   - 轻量侦察
/scan    - 完整扫描
/idor    - IDOR 专项测试
/leak    - 信息泄露检测
/report  - 生成报告
/retro   - 复盘总结
/feed    - 文档投喂
```

### 3. 测试运行

```
/recon https://example.com
```

如果能看到侦察输出，说明安装成功。

---

## 故障排除

### 问题 1：Agent 未显示

**原因**：配置文件未正确复制

**解决**：
```bash
# 检查配置文件是否存在
ls ~/.iflow/agents/

# 如果为空，重新复制
cp -r agents/*.md ~/.iflow/agents/
```

### 问题 2：命令未找到

**原因**：命令配置未加载

**解决**：
```bash
# 重启 iFlow CLI
iflow

# 检查命令目录
ls ~/.iflow/commands/
```

### 问题 3：Python 脚本报错

**原因**：缺少 Python 依赖

**解决**：
```bash
pip3 install python-docx PyPDF2 beautifulsoup4 lxml
```

### 问题 4：钩子不生效

**原因**：钩子配置未正确设置

**解决**：
```bash
# 检查钩子配置
cat ~/.iflow/settings-hooks.json

# 确保钩子脚本有执行权限
chmod +x ~/.iflow/hooks/*.py
```


### 问题 5：FOFA API 调用失败

**原因**：API 凭证未配置或无效

**解决**：
```bash
# 测试 FOFA API 连接
curl "https://fofa.info/api/v1/info/my?email=YOUR_EMAIL&key=YOUR_KEY"

# 检查余额
curl "https://fofa.info/api/v1/info/my?email=YOUR_EMAIL&key=YOUR_KEY" | jq
```

### 问题 6：Burp 插件加载失败

**原因**：Jython 未安装或路径错误

**解决**：
1. 下载 [Jython](https://www.jython.org/download.html)
2. 在 Burp Suite 中配置 Jython 路径：
   - Extender → Options → Python Environment
   - 设置 Jython jar 文件路径

---

## 卸载

```bash
# 删除配置文件
rm -rf ~/.iflow/agents/vega*.md
rm -rf ~/.iflow/commands/scan.md ~/.iflow/commands/recon.md
rm -rf ~/.iflow/hooks/bbh-*.py
rm -rf ~/.iflow/skills/vega/
rm -rf ~/.iflow/vega-memory/

# 删除仓库
rm -rf vega/
```

---

## 下一步

安装完成后，请阅读：

- [使用手册](USAGE.md) - 学习如何使用 VEGA
- [技术架构](../developer/ARCHITECTURE.md) - 了解系统设计

---

[返回主页](../../README.md)
