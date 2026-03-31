# Burp Suite 插件使用指南

VEGA 提供 Burp Suite 插件，实现流量自动同步和敏感信息检测。

---

## 安装

### 前置要求

- Burp Suite Professional 或 Community Edition
- Jython 2.7+ (Python 运行时)

### 安装 Jython

1. 下载 [Jython Standalone](https://www.jython.org/download.html)
2. 记录 Jython jar 文件路径

### 加载插件

1. 打开 Burp Suite
2. 进入 **Extender** → **Extensions**
3. 点击 **Add**
4. 选择：
   - Extension type: **Python**
   - Python environment: 选择 Jython jar 文件
   - Extension file: 选择 `burp-plugin/vega_burp_plugin.py`
5. 点击 **Next**

安装成功后，输出面板会显示：

```
[+] VEGA Burp Plugin loaded successfully
[+] Working directory: /path/to/vega-workspace
```

---

## 功能

### 1. 流量自动同步

所有 Burp 流量自动同步到 VEGA 工作目录：

```
vega-workspace/
└── burp-feed/
    ├── latest.txt           # 最新请求日志
    └── hae-hits/            # 敏感信息命中
        └── api-keys.txt
```

### 2. 敏感信息检测

插件自动检测以下敏感信息：

| 类型 | 规则 |
|------|------|
| API Key | AWS、GitHub、Stripe、Slack 等 |
| Token | JWT、Bearer Token |
| 密码 | password、passwd 字段 |
| 数据库连接串 | MySQL、PostgreSQL、MongoDB |
| 私钥 | RSA、SSH 私钥格式 |

检测到敏感信息时，请求会被**红色高亮**显示。

### 3. 右键菜单集成

在 Burp 中右键点击请求，选择 **Send to VEGA**：

- **Send to VEGA Scout**: 发送到侦察模块
- **Send to VEGA Logic**: 发送到逻辑测试模块
- **Send to VEGA Leak**: 发送到信息泄露检测模块

---

## 配置

### 修改工作目录

编辑插件文件，修改 `WORK_DIR` 变量：

```python
WORK_DIR = "/custom/path/to/vega-workspace"
```

### 添加自定义规则

在 `SENSITIVE_PATTERNS` 列表中添加正则表达式：

```python
SENSITIVE_PATTERNS = [
    # 现有规则...
    
    # 添加自定义规则
    (r'your-api-key["\s:=]+["\']?([\w-]{20,})', 'Custom API Key'),
]
```

---

## 使用示例

### 场景一：手动测试后自动分析

1. 在 Burp 中手动测试目标
2. 所有流量自动同步到 VEGA
3. 使用 `/feed` 命令导入流量：

```
/feed vega-workspace/burp-feed/latest.txt
```

4. VEGA 自动分析流量中的漏洞点

### 场景二：发现敏感信息

1. 浏览 Burp History
2. 红色高亮的请求包含敏感信息
3. 查看详情：

```
vega-workspace/burp-feed/hae-hits/api-keys.txt
```

---

## 故障排除

### 问题：插件加载失败

**原因**：Jython 路径未正确配置

**解决**：
1. Extender → Options → Python Environment
2. 设置 Jython jar 文件的完整路径

### 问题：右键菜单不显示

**原因**：插件未完全加载

**解决**：
1. 重新加载插件
2. 检查 Burp 输出面板的错误信息

### 问题：流量未同步

**原因**：工作目录权限问题

**解决**：
```bash
# 创建工作目录
mkdir -p vega-workspace/burp-feed/hae-hits

# 设置权限
chmod -R 755 vega-workspace
```

---

## 扩展开发

### 添加新的检测规则

```python
def check_sensitive_data(self, content):
    for pattern, name in self.SENSITIVE_PATTERNS:
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            self.log_finding(name, matches)
            return True
    return False
```

### 添加新的右键菜单项

```python
def createMenuItems(self, invocation):
    menu = []
    menu.append(MenuItem("Send to VEGA Scout", lambda: self.send_to_scout(invocation)))
    return menu
```

---

[返回主页](../../README.md)
