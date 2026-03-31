# VEGA Burp Plugin 安装说明

## 安装步骤

### 1. 安装 Jython

Burp → Extender → Options → Python Environment
→ 下载 Jython standalone jar：https://www.jython.org/download
→ 选择下载的 jython-standalone-xxx.jar

### 2. 加载插件

Burp → Extender → Extensions → Add
→ Extension Type: Python
→ Extension File: 选择 vega_burp_plugin.py
→ Next → 看到 "VEGA 插件已加载" 表示成功

### 3. 确认安装成功

Burp 顶部出现 "VEGA" 标签页即安装成功

---

## 使用方法

### 右键菜单（手动分析）

在任意请求上右键，有4个选项：
- **Send to VEGA (分析此请求)** — 全面分析
- **Send to VEGA (测试 IDOR/越权)** — 专门测越权
- **Send to VEGA (测试未授权访问)** — 专门测鉴权
- **Send to VEGA (测试信息泄露)** — 专门测泄露

点击后，请求自动保存到：
~/vega-workspace/burp-feed/latest.txt

然后在 iFlow 里：
```
$VEGA Logic 逻辑猎手 分析 ~/vega-workspace/burp-feed/latest.txt，找逻辑漏洞
```

### 自动收集模式

在 VEGA 标签页勾选"自动收集所有请求"
→ 所有经过 Burp 的 API 请求自动保存到：
   ~/vega-workspace/burp-feed/auto/域名/

在 iFlow 里批量分析：
```
$VEGA Logic 逻辑猎手 读取 ~/vega-workspace/burp-feed/auto/目标域名/ 目录下所有文件，系统测试所有接口的逻辑漏洞
```

---

## 配置说明

| 选项 | 默认 | 说明 |
|------|------|------|
| 自动收集 | 开启 | 自动保存所有请求 |
| 仅限Scope | 开启 | 只收集加入Scope的域名 |
| 过滤静态资源 | 开启 | 不收集js/css/图片 |

---

## 工作目录结构

```
~/vega-workspace/burp-feed/
├── latest.txt              ← 最后一次手动发送的请求
├── vega_idor_xxx_时间戳.txt ← 手动发送的请求（按模式命名）
└── auto/
    └── yxr.sx.gov.cn/
        ├── ent_login_时间戳.txt
        ├── ent_corporation_info_时间戳.txt
        └── ...
```
