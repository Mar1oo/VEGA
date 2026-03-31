#!/usr/bin/env python3
"""
vega-feed-docs.py  v2.0
把历史渗透测试 Word 文档批量投喂给知识库
支持格式：中文安全报告（未授权/越权/信息泄露/逻辑漏洞等）

用法：python3 vega-feed-docs.py ./your-docs-folder/
      python3 vega-feed-docs.py report1.docx report2.docx
      python3 vega-feed-docs.py ./docs/ --force   # 强制重新处理
"""

import os
import sys
import json
import subprocess
import re
import hashlib
from datetime import datetime
from pathlib import Path
from collections import Counter

MEMORY_DIR = Path.home() / ".iflow" / "vega-memory"
MEMORY_DIR.mkdir(parents=True, exist_ok=True)

# 已处理文件记录（避免重复投喂）
PROCESSED_LOG = MEMORY_DIR / "fed-documents.json"

# ==========================================
# 颜色输出
# ==========================================
def c(text, color):
    colors = {"red":"\033[31m","green":"\033[32m","yellow":"\033[33m","blue":"\033[34m","cyan":"\033[36m","reset":"\033[0m"}
    return f"{colors.get(color,'')}{text}{colors['reset']}"

def banner():
    print(c("""
╔══════════════════════════════════════════════════════╗
║     BBH 知识库投喂工具                               ║
║     将历史测试 Word 文档解析为结构化经验             ║
╚══════════════════════════════════════════════════════╝
""", "cyan"))

# ==========================================
# 加载已处理记录
# ==========================================
def load_processed():
    if PROCESSED_LOG.exists():
        with open(PROCESSED_LOG) as f:
            return json.load(f)
    return {}

def save_processed(processed):
    with open(PROCESSED_LOG, "w") as f:
        json.dump(processed, f, ensure_ascii=False, indent=2)

def file_hash(path):
    """计算文件MD5，用于判断文件是否已处理"""
    h = hashlib.md5()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()

# ==========================================
# 提取 Word 文档内容
# ==========================================
def extract_docx(docx_path):
    """使用 pandoc 提取 docx 文本内容"""
    try:
        result = subprocess.run(
            ["pandoc", str(docx_path), "-t", "plain", "--wrap=none"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            return result.stdout.strip()
        # pandoc 失败时尝试备用方案
        return extract_docx_fallback(docx_path)
    except FileNotFoundError:
        print(c("  [!] pandoc 未安装，尝试备用方案...", "yellow"))
        return extract_docx_fallback(docx_path)
    except Exception as e:
        print(c(f"  [!] pandoc 提取失败: {e}", "yellow"))
        return extract_docx_fallback(docx_path)

def extract_docx_fallback(docx_path):
    """pandoc 不可用时用 python-docx 提取"""
    try:
        import docx
        doc = docx.Document(str(docx_path))
        text = "\n".join(p.text for p in doc.paragraphs if p.text.strip())
        return text
    except ImportError:
        print(c("  [!] 请安装：pip3 install python-docx", "red"))
        return ""
    except Exception as e:
        print(c(f"  [!] 提取失败: {e}", "red"))
        return ""

# ==========================================
# 核心分析引擎（专为中文安全报告优化）
# ==========================================

def analyze_document(text, filename):
    """
    从文档文本中结构化提取安全测试信息。
    针对中文安全报告格式深度优化，支持：
    - 未授权访问 + 数据泄露报告（如图片中的格式）
    - 逻辑漏洞报告
    - 渗透测试报告
    """
    # 尝试从文件名补充系统名称（如"杭州市疾病预防控制中心"）
    system_from_filename = extract_system_from_filename(filename)

    result = {
        "filename": filename,
        "processed_at": datetime.now().isoformat(),
        "report_type":     detect_report_type(text),
        "target":          extract_target(text),
        "affected_system": extract_affected_system(text) or system_from_filename,
        "tech_stack":      extract_tech_stack(text),
        "waf":             extract_waf(text),
        "vulnerabilities": extract_vulnerabilities(text),
        "vuln_detail":     extract_vuln_detail(text),
        "data_exposure":   extract_data_exposure(text),
        "api_endpoints":   extract_api_endpoints(text),
        "attack_path":     extract_attack_path(text),
        "successful_techniques": extract_successful_techniques(text),
        "failed_techniques":     extract_failed_techniques(text),
        "tools_used":      extract_tools(text),
        "raw_snippets":    extract_key_snippets(text),
        "severity":        extract_severity(text),
        "bounty_amount":   extract_bounty(text),
    }
    # 用文件名补充系统名（文本里没识别到时）
    if result["affected_system"] == "未识别" and system_from_filename:
        result["affected_system"] = system_from_filename
    return result


def extract_system_from_filename(filename):
    """从文件名提取单位/系统名称（中文报告文件名通常含有目标名称）"""
    name = Path(filename).stem
    noise_words = [
        "漏洞情况报告", "安全报告", "渗透测试报告", "测试报告", "漏洞报告",
        "安全评估", "情况报告", "_简_", "_简", "（简）", "(简)", "（详）", "(详)",
    ]
    for n in noise_words:
        name = name.replace(n, "")
    # 去掉"存在XXX漏洞/缺陷/问题"及之后的内容
    name = re.sub(r'存在.{2,20}(?:漏洞|缺陷|问题|缺失|风险).*', '', name)
    # 去掉末尾下划线、空格、短横线
    name = name.strip("_-— ")
    return name if 4 <= len(name) <= 30 else ""


def detect_report_type(text):
    """判断报告类型"""
    text_lower = text.lower()
    
    if any(k in text for k in ["未授权访问", "未授权接口", "未鉴权", "无需登录", "无需认证"]):
        return "未授权访问"
    if any(k in text for k in ["越权", "IDOR", "水平越权", "垂直越权", "平行越权"]):
        return "越权访问"
    if any(k in text for k in ["信息泄露", "敏感信息", "数据泄露", "隐私泄露"]):
        return "信息泄露"
    if any(k in text for k in ["SQL注入", "SQLi", "sql injection"]):
        return "SQL注入"
    if any(k in text for k in ["逻辑漏洞", "业务逻辑", "支付", "价格篡改"]):
        return "业务逻辑漏洞"
    if any(k in text for k in ["XSS", "跨站脚本"]):
        return "XSS"
    if any(k in text for k in ["RCE", "命令执行", "远程代码执行", "代码执行"]):
        return "RCE"
    if any(k in text for k in ["SSRF", "服务端请求"]):
        return "SSRF"
    if any(k in text for k in ["文件上传", "上传绕过"]):
        return "文件上传漏洞"
    if any(k in text for k in ["密码重置", "找回密码", "重置Token"]):
        return "密码重置逻辑"
    if any(k in text for k in ["渗透测试", "安全评估", "安全测试"]):
        return "渗透测试报告"
    return "安全漏洞报告"


def extract_target(text):
    """提取目标URL/IP，优先提取完整URL"""
    # 优先级：完整URL > 域名 > IP
    
    # 1. 抓 1.1/目标/IP地址、URL 后面的内容（报告标题格式）
    m = re.search(r'(?:目标.*?IP.*?URL|目标.*?URL|URL)[^\n]{0,10}\n\s*(https?://[^\s\n]+)', text)
    if m:
        return m.group(1).strip()
    
    # 2. 直接找 https:// 开头的URL
    urls = re.findall(r'https?://[a-zA-Z0-9._/:%?=&@-]{10,150}', text)
    if urls:
        # 优先返回看起来像接口的URL（路径较深的）
        api_urls = [u for u in urls if u.count('/') >= 4]
        return api_urls[0] if api_urls else urls[0]
    
    # 3. 找IP地址
    m = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?)\b', text)
    if m:
        return m.group(1)
    
    # 4. 找域名
    m = re.search(r'(?:目标|Target|Host|Domain)[：:\s]+([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', text)
    if m:
        return m.group(1).strip()
    
    return "未识别"


def extract_affected_system(text):
    """提取受影响的系统/平台名称"""
    patterns = [
        r'(?:系统|平台|网站|应用)[：:\s]*([^\n，。,]{4,30}(?:系统|平台|网站|管理))',
        r'([^\n，。,]{2,20}(?:管理系统|管理平台|信息系统|业务系统|服务平台))',
        r'(?:针对|测试对象|目标系统)[：:\s]*([^\n，。]{4,40})',
    ]
    for p in patterns:
        m = re.search(p, text)
        if m:
            result = m.group(1).strip()
            if len(result) > 3:
                return result
    return "未识别"


def extract_tech_stack(text):
    """识别技术栈"""
    stack = []
    tech_keywords = {
        "Java/Spring":    ["spring", "springboot", "spring boot", ".java", "tomcat", "struts", "weblogic", "jboss", "jersey", "rest/"],
        "Laravel/PHP":    ["laravel", "artisan", ".php", "phpinfo", "php"],
        "WordPress":      ["wordpress", "wp-admin", "wp-content", "wp-json"],
        "Django/Python":  ["django", "python", "settings.py", "wsgi", "flask"],
        "Node.js":        ["node.js", "nodejs", "express", "npm"],
        "ASP.NET":        ["asp.net", "aspx", "iis", ".net"],
        "Ruby on Rails":  ["rails", "ruby"],
        "GraphQL":        ["graphql", "__schema"],
        "Vue/React":      ["vue", "react", "webpack", "bundle.js", "dist/#"],
        "MySQL":          ["mysql", "information_schema"],
        "MongoDB":        ["mongodb", "nosql"],
        "Redis":          ["redis"],
        "AWS":            ["aws", "s3.", "ec2", "amazonaws"],
        "Nginx":          ["nginx"],
        "Apache":         ["apache"],
        # 中国常见
        "国产框架/系统":   ["ruoyi", "若依", "jeecg", "jeecg-boot", "xjar", "fastjson", "shiro"],
        "政务系统":       ["政务", "政府", "教育", "卫健", "疾控", "公安", "社保"],
    }
    text_lower = text.lower()
    for tech, keywords in tech_keywords.items():
        if any(kw.lower() in text_lower for kw in keywords):
            stack.append(tech)
    return stack if stack else ["未识别"]


def extract_waf(text):
    """识别WAF/防护情况"""
    waf_map = {
        "Cloudflare":    ["cloudflare", "cf-ray"],
        "阿里云WAF":      ["阿里云", "alicloud", "wafnginx"],
        "腾讯云WAF":      ["腾讯云", "tencent waf"],
        "安全狗":         ["安全狗", "safedog"],
        "D盾":           ["d盾"],
        "ModSecurity":   ["modsecurity"],
        "无WAF/无防护":   ["无waf", "没有waf", "未发现waf", "无防护", "未加固"],
    }
    text_lower = text.lower()
    found = [waf for waf, keys in waf_map.items() if any(k in text_lower for k in keys)]
    return found if found else ["未检测到明显WAF"]


def extract_vulnerabilities(text):
    """提取漏洞类型列表"""
    vuln_map = [
        # 未授权/越权（图片中的核心类型）
        (["未授权访问", "未授权接口", "无需登录即可", "无需认证", "未鉴权", "未经授权",
           "鉴权机制失效", "鉴权机制缺失", "鉴权机制缺陷", "认证机制失效",
           "无需登录", "不需要登录", "鉴权.*失效"], "未授权/鉴权缺失"),
        (["水平越权", "平行越权", "越权访问他人", "查看他人",
           "findPhoneAndName", "根据.*id.*获取", "userId.*获取",
           "通过.*bidId", "bidId.*获取", "链式.*越权"], "水平越权/IDOR"),
        (["垂直越权", "普通用户.*管理", "提权",
           "proxyapi", "内部.*接口.*未", "log/pages",
           "越权访问", "权限.*绕过"], "垂直越权"),
        # 信息泄露
        (["信息泄露", "敏感信息", "数据泄露", "隐私泄露", "身份证", "手机号.*泄露"], "敏感信息泄露"),
        (["API.*泄露", "接口.*泄露", "响应.*敏感"], "API数据过度暴露"),
        ([".env泄露", "环境变量泄露", "配置文件泄露"], ".env/配置泄露"),
        (["git.*泄露", r"\.git"], "Git仓库泄露"),
        # 注入
        (["SQL注入", "sqli", "sql injection", "数据库.*注入"], "SQL注入"),
        (["XSS", "跨站脚本", "cross-site scripting"], "XSS"),
        (["命令执行", "RCE", "远程代码执行", "代码执行漏洞"], "RCE"),
        (["SSRF", "服务端请求伪造"], "SSRF"),
        (["XXE", "XML外部实体"], "XXE"),
        (["反序列化", "deserialization"], "反序列化"),
        # 逻辑
        (["密码重置", "找回密码.*漏洞", "重置.*绕过"], "密码重置逻辑"),
        (["支付.*绕过", "价格.*篡改", "负数.*充值", "并发.*重复"], "支付逻辑漏洞"),
        (["验证码.*绕过", "验证码.*无效", "短信.*轰炸"], "验证码逻辑缺陷"),
        (["暴力破解", "枚举.*无限制", "无速率限制"], "无速率限制"),
        (["文件上传", "上传.*绕过", "webshell"], "文件上传漏洞"),
        (["目录遍历", "路径穿越", "任意文件读取"], "目录遍历/文件读取"),
    ]

    found = []
    for keywords, label in vuln_map:
        for kw in keywords:
            if re.search(kw, text, re.IGNORECASE):
                if label not in found:
                    found.append(label)
                break
    return found if found else ["未明确标注漏洞类型"]


def extract_vuln_detail(text):
    """提取漏洞描述原文（报告中的危害描述段落）"""
    # 匹配"安全隐患描述"/"漏洞描述"/"危害"等章节后的内容
    patterns = [
        r'(?:安全隐患描述|漏洞描述|漏洞说明|危害说明|风险说明)[^\n]*\n([^\n]{20,300})',
        r'(?:危害|影响)[：:]\s*([^\n]{20,300})',
        r'可(?:获取|访问|读取|修改|删除).{5,200}(?:数据|信息|记录)',
    ]
    details = []
    for p in patterns:
        for m in re.finditer(p, text, re.IGNORECASE):
            snippet = m.group(1).strip() if m.lastindex else m.group(0).strip()
            snippet = snippet[:200]
            if snippet and snippet not in details:
                details.append(snippet)
    return details[:3]


def extract_data_exposure(text):
    """提取数据泄露规模（条数、字段类型）"""
    info = {}

    # 数据量
    m = re.search(r'(\d[\d,，万亿]*)\s*(?:条|条数据|条记录|个用户|个账号)', text)
    if m:
        raw = m.group(1).replace(",", "").replace("，", "")
        info["record_count"] = raw

    # 泄露字段类型
    sensitive_fields = []
    field_map = {
        "姓名": ["姓名", "真实姓名", "用户名"],
        "身份证号": ["身份证", "身份证号", "证件号"],
        "手机号": ["手机号", "电话", "联系方式", "手机"],
        "密码": ["密码", "password", "口令"],
        "地址": ["地址", "住址", "家庭地址"],
        "银行卡": ["银行卡", "卡号", "账号"],
        "邮箱": ["邮箱", "email"],
        "学号/工号": ["学号", "工号", "员工号", "学生编号"],
        "医疗信息": ["病历", "诊断", "健康", "病情"],
        "位置信息": ["经纬度", "位置", "GPS", "定位"],
    }
    for field_name, keywords in field_map.items():
        if any(kw in text for kw in keywords):
            sensitive_fields.append(field_name)

    info["exposed_fields"] = sensitive_fields
    return info


def extract_api_endpoints(text):
    """提取文档中出现的API接口路径"""
    endpoints = []

    # 完整URL
    urls = re.findall(r'https?://[a-zA-Z0-9._/:%?=&@-]{15,200}', text)
    for u in urls:
        if u not in endpoints:
            endpoints.append(u)

    # 纯路径（/api/xxx 格式）
    paths = re.findall(r'(?<![a-zA-Z])((?:/[a-zA-Z0-9_-]+){2,8}(?:\?[^\s]*)?)', text)
    for p in paths:
        if len(p) > 8 and p not in endpoints:
            endpoints.append(p)

    return endpoints[:15]


def extract_attack_path(text):
    """提取复现步骤摘要"""
    steps = []

    # 匹配编号步骤
    numbered = re.findall(r'(?:^|\n)\s*(?:\d+[.、]|步骤\s*\d+)[^\n]{10,150}', text)
    steps.extend([s.strip() for s in numbered[:6]])

    # 匹配"访问/注册/登录/抓包/发送"等动作句
    action_sents = re.findall(
        r'(?:访问|注册|登录|抓包|发送请求|修改参数|替换|构造).{5,120}[。\n]',
        text
    )
    for s in action_sents[:4]:
        s = s.strip()
        if s and s not in steps:
            steps.append(s)

    return steps[:8]


def extract_successful_techniques(text):
    """提取成功的测试技巧（过滤纯URL片段）"""
    techniques = []
    patterns = [
        r'(?:成功|有效).{0,10}([^，。\n]{15,100})',
        r'(?:绕过|bypass).{0,10}([^，。\n]{10,80})',
        r'(?:直接访问|直接调用|无需.*即可).{0,10}([^，。\n]{10,80})',
        r'(注册.*?登录.*?可(?:访问|获取|查看)[^，。\n]{5,60})',
        r'(抓包.*?发现[^，。\n]{5,60})',
    ]
    for p in patterns:
        for m in re.finditer(p, text, re.IGNORECASE):
            t = (m.group(1) if m.lastindex else m.group(0)).strip()[:120]
            # 过滤：纯URL、URL片段、太短、重复
            is_url_frag = bool(re.match(r'^[a-z]{1,5}://', t)) or bool(re.match(r'^[a-z]{1,4}\.[a-z]', t))
            if t and len(t) > 12 and not is_url_frag and t not in techniques:
                techniques.append(t)
    return techniques[:8]


def extract_failed_techniques(text):
    """提取失败或被防护拦截的技术"""
    failures = []
    patterns = [
        r'(?:失败|无效|被拦截|WAF拦截|防护|被封|无法).{0,10}([^，。\n]{10,80})',
        r'(?:Failed|Blocked|Filtered).{0,60}',
    ]
    for p in patterns:
        for m in re.finditer(p, text, re.IGNORECASE):
            t = m.group(1).strip()[:100] if m.lastindex else m.group(0).strip()[:100]
            if t and t not in failures:
                failures.append(t)
    return failures[:4]


def extract_tools(text):
    """提取使用的工具"""
    tool_names = [
        "burp", "burp suite", "sqlmap", "nmap", "nuclei", "nikto",
        "gobuster", "ffuf", "dirbuster", "subfinder", "amass",
        "curl", "wget", "postman", "insomnia",
        "xray", "awvs", "appscan", "nessus", "w13scan",
        "爬虫", "抓包", "fiddler", "charles", "wireshark",
    ]
    text_lower = text.lower()
    return [t for t in tool_names if t in text_lower]


def extract_severity(text):
    """提取严重程度，优先读文档标注，无标注则根据漏洞内容推断"""

    # 优先：文档明确标注的等级
    if any(k in text for k in ["严重", "Critical", "CRITICAL"]):
        return "严重 (Critical)"
    if any(k in text for k in ["高危", "High", "HIGH"]):
        return "高危 (High)"
    if any(k in text for k in ["中危", "Medium", "MEDIUM"]):
        return "中危 (Medium)"
    if any(k in text for k in ["低危", "Low", "LOW", "信息级", "Info"]):
        return "低危 (Low)"

    # 推断：根据漏洞类型和数据规模
    critical_signals = [
        "RCE", "命令执行", "远程代码", "getshell", "webshell",
        "万条", "百万", "全部用户", "所有用户", "身份证",
    ]
    if any(re.search(k, text, re.IGNORECASE) for k in critical_signals):
        return "严重 (Critical) [推断]"

    high_signals = [
        # 鉴权问题（覆盖"缺失/失效/缺陷/不完善/绕过"等各种说法）
        "鉴权机制", "鉴权.*缺", "鉴权.*失", "鉴权.*绕", "鉴权.*不",
        "认证机制", "认证.*缺", "认证.*失", "认证.*绕",
        "未授权", "未鉴权", "无需.*登录", "无需.*认证", "无需.*鉴权",
        "不需要.*登录", "不需要.*认证",
        # 越权
        "越权", "垂直越权", "水平越权", "权限.*绕过",
        # 敏感接口直接暴露
        "uploadFile", "文件上传.*接口",
        "findPhoneAndName", "getPhone", "getUserInfo",
        # 用户隐私数据
        "手机号", "电话号码", "用户.*姓名", "真实姓名",
        "userId.*获取", "根据.*id.*获取",
        # IDOR 链式攻击特征
        "bidId", "createUserId", "通过.*id.*查询",
        # 内部接口/日志暴露
        "内部.*接口", "日志.*接口", "后台.*接口",
        "log/pages", "proxyapi",
    ]
    if any(re.search(k, text, re.IGNORECASE) for k in high_signals):
        return "高危 (High) [推断]"

    medium_signals = [
        "信息泄露", "接口.*泄露", "路径泄露",
        "XSS", "CSRF", "跨站", "目录.*遍历",
    ]
    if any(re.search(k, text, re.IGNORECASE) for k in medium_signals):
        return "中危 (Medium) [推断]"

    return "待评估"


def extract_bounty(text):
    """提取赏金金额"""
    patterns = [
        r'(?:赏金|bounty|奖励|reward|积分|元)[：:\s]*[\$￥¥]?\s*(\d[\d,]*)',
        r'[\$￥¥]\s*(\d[\d,]*)',
        r'(\d[\d,]*)\s*(?:元|美元|USD|积分)',
    ]
    for p in patterns:
        m = re.search(p, text, re.IGNORECASE)
        if m:
            return m.group(1).replace(",", "")
    return "未记录"


def extract_key_snippets(text):
    """提取关键请求/命令片段"""
    snippets = []
    # HTTP请求行
    http_reqs = re.findall(r'(?:GET|POST|PUT|DELETE|PATCH)\s+https?://[^\s\n]{10,150}', text)
    snippets.extend([f"REQ: {r}" for r in http_reqs[:3]])
    # curl命令
    curls = re.findall(r'curl\s+[^\n\r]{20,200}', text)
    snippets.extend([f"CMD: {c}" for c in curls[:2]])
    # PoC
    pocs = re.findall(r'(?:PoC|POC|payload)[：:\s]+([^\n\r]{10,200})', text, re.IGNORECASE)
    snippets.extend([f"POC: {p}" for p in pocs[:2]])
    return snippets[:6]

# ==========================================
# 写入知识库（增强版）
# ==========================================
def write_to_memory(doc_info):
    """将解析结果写入知识库各文件"""

    filename  = doc_info["filename"]
    target    = doc_info["target"]
    date      = doc_info["processed_at"][:10]
    severity  = doc_info.get("severity", "未标注")
    rtype     = doc_info.get("report_type", "安全报告")
    system    = doc_info.get("affected_system", "")
    exposure  = doc_info.get("data_exposure", {})

    # ---- 1. lessons-learned.md ----------------------------------------
    lessons_file = MEMORY_DIR / "lessons-learned.md"
    with open(lessons_file, "a", encoding="utf-8") as f:
        header = f"\n## {date} [{severity}] {rtype}"
        if system and system != "未识别":
            header += f" — {system}"
        header += f"\n> 来源: {filename}  |  目标: {target}\n"
        f.write(header)

        # 漏洞类型
        vulns = doc_info["vulnerabilities"]
        if vulns and vulns != ["未明确标注漏洞类型"]:
            f.write(f"\n### 漏洞类型\n")
            for v in vulns:
                f.write(f"- {v}\n")

        # 泄露数据规模（高价值信息）
        if exposure.get("record_count"):
            f.write(f"\n### 数据泄露规模\n")
            f.write(f"- 记录数：{exposure['record_count']} 条\n")
        if exposure.get("exposed_fields"):
            f.write(f"- 泄露字段：{', '.join(exposure['exposed_fields'])}\n")

        # 接口路径
        endpoints = doc_info.get("api_endpoints", [])
        if endpoints:
            f.write(f"\n### 关键接口\n")
            for ep in endpoints[:5]:
                f.write(f"- `{ep}`\n")

        # 复现路径
        attack_path = doc_info.get("attack_path", [])
        if attack_path:
            f.write(f"\n### 攻击路径摘要\n")
            for step in attack_path[:4]:
                f.write(f"- {step[:120]}\n")

        # 漏洞详情
        details = doc_info.get("vuln_detail", [])
        if details:
            f.write(f"\n### 危害描述\n")
            for d in details[:2]:
                f.write(f"> {d[:200]}\n")

        # 成功技巧
        if doc_info["successful_techniques"]:
            f.write(f"\n### 成功技巧 ✅\n")
            for t in doc_info["successful_techniques"][:5]:
                f.write(f"- {t}\n")

        # 失败原因
        if doc_info["failed_techniques"]:
            f.write(f"\n### 被拦/失败 ❌\n")
            for t in doc_info["failed_techniques"][:3]:
                f.write(f"- {t}\n")

        if doc_info["bounty_amount"] != "未记录":
            f.write(f"\n### 赏金\n- ¥/$ {doc_info['bounty_amount']}\n")

        f.write("\n---\n")

    # ---- 2. target-patterns.json ----------------------------------------
    patterns_file = MEMORY_DIR / "target-patterns.json"
    try:
        with open(patterns_file) as f:
            patterns = json.load(f)
    except:
        patterns = {}

    for tech in doc_info["tech_stack"]:
        if tech == "未识别":
            continue
        if tech not in patterns:
            patterns[tech] = {
                "encounter_count": 0,
                "vuln_count": 0,
                "common_vulns": [],
                "test_priority": [],
                "notes": ""
            }
        patterns[tech]["encounter_count"] = patterns[tech].get("encounter_count", 0) + 1
        patterns[tech]["vuln_count"]      = patterns[tech].get("vuln_count", 0) + len(doc_info["vulnerabilities"])
        for v in doc_info["vulnerabilities"]:
            if v not in patterns[tech].get("common_vulns", []) and "未明确" not in v:
                patterns[tech].setdefault("common_vulns", []).append(v)

    with open(patterns_file, "w", encoding="utf-8") as f:
        json.dump(patterns, f, ensure_ascii=False, indent=2)

    # ---- 3. waf-bypass.md ----------------------------------------
    wafs = doc_info.get("waf", [])
    if wafs and wafs != ["未检测到明显WAF"]:
        waf_file = MEMORY_DIR / "waf-bypass.md"
        with open(waf_file, "a", encoding="utf-8") as f:
            for waf in wafs:
                if doc_info["successful_techniques"]:
                    f.write(f"\n### {waf} 实战经验（来自 {filename}）\n")
                    for t in doc_info["successful_techniques"][:3]:
                        f.write(f"- {t}\n")

    # ---- 4. api-endpoints.md（高价值接口积累）----
    endpoints = doc_info.get("api_endpoints", [])
    if endpoints:
        ep_file = MEMORY_DIR / "discovered-endpoints.md"
        with open(ep_file, "a", encoding="utf-8") as f:
            f.write(f"\n## {target} ({date})\n")
            for ep in endpoints[:10]:
                f.write(f"- `{ep}`\n")

    # ---- 5. poc-snippets.md ----------------------------------------
    if doc_info["raw_snippets"]:
        snippets_file = MEMORY_DIR / "poc-snippets.md"
        with open(snippets_file, "a", encoding="utf-8") as f:
            f.write(f"\n## {rtype} — {target} ({date})\n")
            for s in doc_info["raw_snippets"]:
                f.write(f"```\n{s}\n```\n")

# ==========================================
# 主流程
# ==========================================
def find_docx_files(paths):
    """收集所有 .docx 和 .doc 文件"""
    files = []
    for p in paths:
        path = Path(p)
        if path.is_file() and path.suffix.lower() in [".docx", ".doc"]:
            files.append(path)
        elif path.is_dir():
            files.extend(path.rglob("*.docx"))
            files.extend(path.rglob("*.doc"))
    return files

def process_file(docx_path, processed, force=False):
    """处理单个文件"""
    fhash = file_hash(docx_path)
    if fhash in processed and not force:
        print(c(f"  ⏭️  跳过（已处理）: {docx_path.name}", "yellow"))
        return None

    print(c(f"\n  📄 处理: {docx_path.name}", "blue"))

    text = extract_docx(docx_path)
    if not text:
        print(c(f"  ❌ 提取失败，跳过", "red"))
        return None

    print(f"  ✓ 提取 {len(text)} 字符")

    doc_info = analyze_document(text, docx_path.name)

    # 打印关键识别结果
    print(f"  📋 报告类型: {c(doc_info['report_type'], 'cyan')}")
    print(f"  📍 目标:     {doc_info['target'][:80]}")
    if doc_info['affected_system'] != "未识别":
        print(f"  🏢 系统:     {doc_info['affected_system'][:60]}")
    print(f"  🛠️  技术栈:  {', '.join(doc_info['tech_stack'][:4])}")
    print(f"  ⚠️  严重度:  {c(doc_info['severity'], 'red')}")

    vulns = doc_info["vulnerabilities"]
    if vulns and "未明确" not in vulns[0]:
        print(f"  🐛 漏洞:    {', '.join(vulns[:3])}")

    exposure = doc_info.get("data_exposure", {})
    if exposure.get("record_count"):
        print(c(f"  💀 泄露量:  {exposure['record_count']} 条 | 字段: {', '.join(exposure.get('exposed_fields',[])[:4])}", "red"))

    endpoints = doc_info.get("api_endpoints", [])
    if endpoints:
        print(f"  🔌 接口:    发现 {len(endpoints)} 个（{endpoints[0][:60]}...）")

    if doc_info['bounty_amount'] != "未记录":
        print(c(f"  💰 赏金:    ¥/$ {doc_info['bounty_amount']}", "green"))

    write_to_memory(doc_info)

    processed[fhash] = {
        "filename": str(docx_path),
        "name": docx_path.name,
        "processed_at": doc_info["processed_at"],
        "target": doc_info["target"],
        "report_type": doc_info["report_type"],
        "severity": doc_info["severity"],
        "vulns_found": len(doc_info["vulnerabilities"]),
    }

    print(c(f"  ✅ 已写入知识库", "green"))
    return doc_info

def generate_summary(all_docs):
    """生成投喂总结"""
    
    total_vulns = []
    tech_counter = {}
    total_bounty = 0
    
    for doc in all_docs:
        if doc:
            total_vulns.extend(doc["vulnerabilities"])
            for tech in doc["tech_stack"]:
                tech_counter[tech] = tech_counter.get(tech, 0) + 1
            try:
                if doc["bounty_amount"] != "未记录":
                    total_bounty += int(doc["bounty_amount"])
            except:
                pass
    
    # 漏洞统计
    from collections import Counter
    vuln_counts = Counter(total_vulns)
    
    # 写入投喂总结
    summary_file = MEMORY_DIR / "feed-summary.md"
    with open(summary_file, "w", encoding="utf-8") as f:
        f.write(f"# 历史文档投喂总结\n\n")
        f.write(f"投喂时间：{datetime.now().strftime('%Y-%m-%d %H:%M')}\n\n")
        f.write(f"## 统计\n")
        f.write(f"- 处理文档数：{len([d for d in all_docs if d])}\n")
        f.write(f"- 提取漏洞条目：{len(total_vulns)}\n")
        if total_bounty > 0:
            f.write(f"- 历史总赏金：${total_bounty:,}\n")
        f.write(f"\n## 漏洞类型分布（最高频）\n")
        for vuln, count in vuln_counts.most_common(10):
            f.write(f"- {vuln}: {count}次\n")
        f.write(f"\n## 技术栈分布\n")
        for tech, count in sorted(tech_counter.items(), key=lambda x: -x[1]):
            f.write(f"- {tech}: {count}次\n")
    
    return vuln_counts, tech_counter, total_bounty

def main():
    banner()
    
    if len(sys.argv) < 2:
        print("用法：")
        print("  python3 vega-feed-docs.py ./documents/         # 处理整个文件夹")
        print("  python3 vega-feed-docs.py report1.docx report2.docx  # 处理指定文件")
        print("  python3 vega-feed-docs.py ./docs/ --force      # 强制重新处理（覆盖已处理）")
        print()
        print("支持格式：.docx .doc")
        sys.exit(0)
    
    args = sys.argv[1:]
    force = "--force" in args
    paths = [a for a in args if not a.startswith("--")]
    
    # 收集文件
    files = find_docx_files(paths)
    if not files:
        print(c("❌ 未找到任何 .docx/.doc 文件", "red"))
        sys.exit(1)
    
    print(c(f"找到 {len(files)} 个文档文件", "cyan"))
    
    # 加载已处理记录
    processed = load_processed()
    
    # 处理每个文件
    results = []
    for i, f in enumerate(files, 1):
        print(c(f"\n[{i}/{len(files)}]", "cyan"), end="")
        result = process_file(f, processed, force=force)
        results.append(result)
        save_processed(processed)  # 每处理一个就保存，防止中断丢失
    
    # 生成总结
    print(c("\n\n" + "="*54, "cyan"))
    print(c("投喂完成！生成总结...", "green"))
    
    vuln_counts, tech_counter, total_bounty = generate_summary(results)
    
    success_count = len([r for r in results if r])
    print(c(f"\n✅ 成功处理：{success_count}/{len(files)} 个文档", "green"))
    
    print(c("\n📊 高频漏洞类型（你最擅长的方向）：", "cyan"))
    for vuln, count in list(vuln_counts.most_common(5)):
        bar = "█" * min(count, 20)
        print(f"  {vuln:<20} {bar} {count}")
    
    print(c("\n🛠️  高频技术栈（你最熟悉的目标）：", "cyan"))
    for tech, count in sorted(tech_counter.items(), key=lambda x: -x[1])[:5]:
        print(f"  {tech:<20} {count}次")
    
    if total_bounty > 0:
        print(c(f"\n💰 历史总赏金：${total_bounty:,}", "yellow"))
    
    print(c(f"\n📁 知识库已更新：{MEMORY_DIR}", "blue"))
    print(c("  下次启动 iFlow 时经验将自动加载！", "green"))
    print()

if __name__ == "__main__":
    main()
