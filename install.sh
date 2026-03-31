#!/bin/bash
# VEGA - Self-Evolving Bug Bounty Hunter
# 适用于：macOS / Kali Linux / Parrot OS / Ubuntu

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
cat << 'BANNER'
╔══════════════════════════════════════════════════════╗
║   VEGA - Vulnerability Exploitation & Growth Agent   ║
║   自进化漏洞赏金猎人 · 逻辑漏洞 + 信息泄露专精      ║
╚══════════════════════════════════════════════════════╝
BANNER
echo -e "${NC}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ==========================================
# 第一步：检查 iFlow CLI
# ==========================================
echo -e "${GREEN}[1/5] 检查 iFlow CLI...${NC}"
if ! command -v iflow &>/dev/null; then
    echo "    安装 iFlow CLI..."
    npm install -g @iflow-ai/iflow-cli && echo -e "    ${GREEN}✓ iFlow CLI 安装成功${NC}"
else
    echo -e "    ${GREEN}✓ iFlow CLI 已安装${NC}"
fi

# ==========================================
# 第二步：安装基础工具
# ==========================================
echo -e "\n${GREEN}[2/5] 安装基础工具...${NC}"

if command -v apt-get &>/dev/null; then
    sudo apt-get install -y -q curl wget python3 jq git 2>/dev/null || true
elif command -v brew &>/dev/null; then
    # macOS：只装缺失的
    for tool in jq git; do
        command -v $tool &>/dev/null || brew install $tool 2>/dev/null || true
    done
fi

pip3 install requests --break-system-packages 2>/dev/null \
    || pip3 install requests 2>/dev/null || true

echo -e "    ${GREEN}✓ 基础工具就绪${NC}"

# ==========================================
# 第三步：安装 Agent 配置文件
# ==========================================
echo -e "\n${GREEN}[3/5] 安装 Agent 配置文件...${NC}"

mkdir -p ~/.iflow/agents
for AGENT_FILE in "$SCRIPT_DIR"/agents/vega*.md; do
    FILENAME=$(basename "$AGENT_FILE")
    cp "$AGENT_FILE" ~/.iflow/agents/
    echo -e "    ${GREEN}✓ $FILENAME${NC}"
done

# ==========================================
# 第三点五步：安装快捷命令
# ==========================================
echo -e "\n${GREEN}[3.5/5] 安装快捷命令...${NC}"

mkdir -p ~/.iflow/commands
for CMD_FILE in "$SCRIPT_DIR"/commands/*.md; do
    FILENAME=$(basename "$CMD_FILE")
    cp "$CMD_FILE" ~/.iflow/commands/
    echo -e "    ${GREEN}✓ /$FILENAME${NC}"
done

# ==========================================
# 第四步：安装 Skill 和 Hooks
# ==========================================
echo -e "\n${GREEN}[4/5] 安装 Skill 和 Hooks...${NC}"

# Skill
mkdir -p ~/.iflow/skills/vega
cp "$SCRIPT_DIR/skills/vega/SKILL.md" ~/.iflow/skills/vega/
echo -e "    ${GREEN}✓ Skill: vega${NC}"

# Hook 脚本
mkdir -p ~/.iflow/hooks
cp "$SCRIPT_DIR/hooks/bbh-session-start.py" ~/.iflow/hooks/
cp "$SCRIPT_DIR/hooks/bbh-subagent-stop.py" ~/.iflow/hooks/
cp "$SCRIPT_DIR/hooks/bbh-session-stop.py"  ~/.iflow/hooks/
chmod +x ~/.iflow/hooks/bbh-*.py
echo -e "    ${GREEN}✓ Hooks 脚本已安装${NC}"

# 把投喂脚本复制到 home 目录，方便直接调用
cp "$SCRIPT_DIR/vega-feed-docs.py" ~/vega-feed-docs.py
echo -e "    ${GREEN}✓ vega-feed-docs.py → ~/vega-feed-docs.py${NC}"

# 合并 hooks 配置到 settings.json
SETTINGS_FILE="$HOME/.iflow/settings.json"
HOOKS_JSON="$SCRIPT_DIR/hooks/settings-hooks.json"

if [ -f "$SETTINGS_FILE" ]; then
    python3 - << PYEOF
import json

with open('$SETTINGS_FILE') as f:
    settings = json.load(f)

with open('$HOOKS_JSON') as f:
    new_hooks = json.load(f)

settings.setdefault('hooks', {}).update(new_hooks.get('hooks', {}))

with open('$SETTINGS_FILE', 'w') as f:
    json.dump(settings, f, indent=2, ensure_ascii=False)

print("    \033[32m✓ settings.json hooks 配置已合并\033[0m")
PYEOF
else
    cp "$HOOKS_JSON" "$SETTINGS_FILE"
    echo -e "    ${GREEN}✓ settings.json 已创建${NC}"
fi

# ==========================================
# 第五步：初始化记忆库
# ==========================================
echo -e "\n${GREEN}[5/5] 初始化知识库...${NC}"

MEMORY_DIR="$HOME/.iflow/vega-memory"
mkdir -p "$MEMORY_DIR"

if [ ! -f "$MEMORY_DIR/lessons-learned.md" ]; then
    cat > "$MEMORY_DIR/lessons-learned.md" << 'EOF'
# VEGA 经验知识库
# 每次测试结束后由 $vega-growth 自动更新

## 初始化 - 预置通用经验

- dev/staging 子域名防护最弱，优先测试
- JS 文件是 API 接口地图，必须分析
- IDOR 测试要注册两个账号，系统性替换所有 ID 参数
- WAF 存在时放弃漏扫，专注逻辑漏洞
- 政务/教育系统 Java+Vue 架构常见鉴权缺失
EOF
    echo -e "    ${GREEN}✓ 经验知识库初始化${NC}"
fi

if [ ! -f "$MEMORY_DIR/target-patterns.json" ]; then
    cat > "$MEMORY_DIR/target-patterns.json" << 'EOF'
{
  "Java/Spring": {
    "test_priority": ["/actuator端点", "REST接口未授权", "queryDataBySql类接口"],
    "common_vulns": ["Actuator信息泄露", "鉴权缺失", "越权访问"],
    "notes": "必查 /actuator/env，REST路径含query/data/list的接口优先测试"
  },
  "Laravel": {
    "test_priority": ["/.env泄露", "debug模式", "CSRF绕过"],
    "common_vulns": [".env配置泄露", "Debug模式信息泄露"],
    "notes": "必查 /.env 和 /api/user 端点"
  },
  "WordPress": {
    "test_priority": ["/wp-json/wp/v2/users", "xmlrpc", "插件漏洞"],
    "common_vulns": ["用户名枚举", "xmlrpc未授权"],
    "notes": "检查 /wp-json/wp/v2/users 是否暴露用户列表"
  },
  "GraphQL": {
    "test_priority": ["内省查询Schema", "批量查询枚举", "Mutation越权"],
    "common_vulns": ["内省泄露接口", "批量枚举用户"],
    "notes": "必做 __schema 内省查询"
  },
  "通用": {
    "test_priority": ["JS文件API密钥", "IDOR水平越权", "/.env", "/.git"],
    "common_vulns": ["信息泄露", "越权访问"],
    "notes": "所有目标必做的基础测试"
  }
}
EOF
    echo -e "    ${GREEN}✓ 技术栈模式库初始化${NC}"
fi

if [ ! -f "$MEMORY_DIR/waf-bypass.md" ]; then
    cat > "$MEMORY_DIR/waf-bypass.md" << 'EOF'
# WAF 绕过知识库

## 核心原则
WAF 对业务逻辑漏洞无效：
- IDOR（越权）：正常HTTP请求，WAF无法判断
- 信息泄露：访问真实存在的文件，WAF通常放行
- 逻辑漏洞：参数值合法，WAF不拦截

## Cloudflare
- 逻辑漏洞测试完全有效
- 每次请求间隔2秒，不触发速率限制
- 大小写路径绕过：/API/V1/ADMIN

## 通用
- 使用真实浏览器 User-Agent
- 只测参数值替换（IDOR），不注入特殊字符
- 移动端API防护通常比Web端弱
EOF
    echo -e "    ${GREEN}✓ WAF绕过知识库初始化${NC}"
fi

# ==========================================
# 完成
# ==========================================
echo -e "\n${CYAN}"
cat << 'SUCCESS'
╔══════════════════════════════════════════════════════╗
║            VEGA 安装完成！                           ║
╚══════════════════════════════════════════════════════╝
SUCCESS
echo -e "${NC}"

echo -e "📁 知识库：${BLUE}~/.iflow/vega-memory/${NC}"
echo -e "🤖 Agent：${BLUE}~/.iflow/agents/vega*.md${NC}"
echo -e "🐍 投喂脚本：${BLUE}~/vega-feed-docs.py${NC}"
echo ""
echo -e "🚀 ${GREEN}开始使用：${NC}"
echo ""
echo -e "   启动 iFlow："
echo -e "   ${BLUE}iflow${NC}"
echo ""
echo -e "   验证 Agent 加载："
echo -e "   ${BLUE}/agents list${NC}"
echo ""
echo -e "   投喂历史文档："
echo -e "   ${BLUE}python3 ~/vega-feed-docs.py ~/你的报告文件夹/${NC}"
echo ""
echo -e "   开始狩猎："
echo -e "   ${BLUE}\$vega 对 https://target.com 开始${NC}"
echo ""
echo -e "${YELLOW}⚠️  请只在获得授权的目标上进行测试！${NC}"
echo ""

# ==========================================
# 额外步骤：初始化三维结构化知识库 (v2.0)
# ==========================================
echo -e "\n${GREEN}[+] 初始化三维结构化知识库 (v2.0)...${NC}"

python3 - << 'PYEOF'
import json, os

MEMORY_DIR = os.path.expanduser("~/.iflow/vega-memory")
os.makedirs(MEMORY_DIR, exist_ok=True)

FILES = {
    "vuln-patterns.json": {
        "IDOR":{"encounter_count":0,"success_count":0,"high_freq_params":{},"typical_endpoints":[],"bypass_techniques":[],"lessons":[]},
        "Auth_Bypass":{"encounter_count":0,"success_count":0,"token_patterns":[],"bypass_techniques":[],"lessons":[]},
        "Logic_Payment":{"encounter_count":0,"success_count":0,"race_condition_endpoints":[],"state_machine_gaps":[],"lessons":[]},
        "Info_Leak":{"encounter_count":0,"success_count":0,"leak_types_found":{},"false_positive_patterns":[],"lessons":[]},
        "Token_Mgmt":{"encounter_count":0,"success_count":0,"predictable_formats":[],"binding_bypass_cases":[],"lessons":[]},
        "File_Op":{"encounter_count":0,"success_count":0,"lessons":[]},
        "Privilege_Escalation":{"encounter_count":0,"success_count":0,"common_admin_paths":[],"lessons":[]},
    },
    "tech-stack-patterns.json": {
        "Spring Boot":{"encounter_count":0,"quick_wins":["/actuator/env","/actuator/heapdump"],"waf_bypass":[],"lessons":[]},
        "PHP/Laravel":{"encounter_count":0,"quick_wins":["/phpinfo.php","/.env","/backup.zip"],"waf_bypass":[],"lessons":[]},
        "Node.js":{"encounter_count":0,"quick_wins":[],"waf_bypass":[],"lessons":[]},
        "Django":{"encounter_count":0,"quick_wins":["/__debug__/","/admin/"],"waf_bypass":[],"lessons":[]},
    },
    "business-patterns.json": {
        "电商":{"encounter_count":0,"high_value_vulns":["Race Condition","价格篡改","越权订单"],"lessons":[]},
        "SaaS":{"encounter_count":0,"high_value_vulns":["多租户越权","未授权API"],"lessons":[]},
        "金融/借贷":{"encounter_count":0,"high_value_vulns":["未授权接口","IDOR订单","逻辑绕过"],"lessons":[]},
    },
    "idor-params-hit-table.json": {},
}

for fname, data in FILES.items():
    fpath = os.path.join(MEMORY_DIR, fname)
    if not os.path.exists(fpath):
        with open(fpath, "w") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"  \033[32m✓ {fname}\033[0m")
    else:
        print(f"  (已存在) {fname}")

for fname, content in [
    ("token-predict-patterns.md", "# Token 可预测性模式库\n\n"),
    ("poc-snippets.md", "# PoC 片段库\n\n"),
]:
    fpath = os.path.join(MEMORY_DIR, fname)
    if not os.path.exists(fpath):
        with open(fpath, "w") as f: f.write(content)
        print(f"  \033[32m✓ {fname}\033[0m")

print("  \033[32m✓ 三维知识库初始化完成\033[0m")
PYEOF

# 将 vega-scan-leak.py 提取到 skills 目录供调用
mkdir -p ~/.iflow/skills/vega/
echo -e "    ${GREEN}✓ vega-scan-leak.py 可从 vega-leak.md 中提取部署${NC}"

# FOFA 配置提示
echo -e ""
echo -e "${YELLOW}[提示] FOFA 配置已内置于 vega-scout.md${NC}"
echo -e "    Email: nsfofa@163.com"
echo -e "    如需修改 API Key，编辑 ~/.iflow/agents/vega-scout.md 中的 FOFA_KEY 变量"
