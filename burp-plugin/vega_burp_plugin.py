# -*- coding: utf-8 -*-
"""
VEGA Burp Plugin v2.0
- Right-click: Send to VEGA (4 modes)
- Auto collect all API requests
- HaE Rules built-in: auto scan every response
- Full Jython 2.7 compatibility
"""

from burp import IBurpExtender, IContextMenuFactory, IHttpListener, ITab
from javax.swing import (JMenuItem, JPanel, JLabel, JTextField, JButton,
                         JCheckBox, JScrollPane, JTextArea, BoxLayout,
                         BorderFactory, Box)
from java.awt import BorderLayout, FlowLayout, Color, Font
from java.util import ArrayList
from java.io import PrintWriter, FileOutputStream, OutputStreamWriter, BufferedWriter
from java.lang import String as JString
import os
import re
import time
import platform

_home = os.path.expanduser("~")
DEFAULT_WORKSPACE = os.path.join(_home, "vega-workspace", "burp-feed")

# ==========================================
# HaE 规则（内置，来自 Rules.yml）
# scope: request / response / any / response body / response header / any header / request line
# ==========================================
HAE_RULES = [
    # ── Fingerprint ───────────────────────────────────────────────────────
    {"name": "Shiro",             "group": "Fingerprint",
     "regex": r"(=deleteMe|rememberMe=)",
     "scope": ["request", "response", "any"], "sensitive": True},
    {"name": "JWT",               "group": "Fingerprint",
     "regex": r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,})",
     "scope": ["request", "response", "any"], "sensitive": True},
    {"name": "Swagger UI",        "group": "Fingerprint",
     "regex": r'(swagger-ui\.html|"swagger":|Swagger UI|swaggerUi|swaggerVersion)',
     "scope": ["response"], "sensitive": False},
    {"name": "Druid",             "group": "Fingerprint",
     "regex": r"(Druid Stat Index)",
     "scope": ["response"], "sensitive": False},
    {"name": "Vite DevMode",      "group": "Fingerprint",
     "regex": r"(@vite/client)",
     "scope": ["response"], "sensitive": True},
    # ── Maybe Vulnerability ───────────────────────────────────────────────
    {"name": "Java Deserialization", "group": "Maybe Vulnerability",
     "regex": r"(javax\.faces\.ViewState)",
     "scope": ["response"], "sensitive": False},
    {"name": "Debug Parameters",  "group": "Maybe Vulnerability",
     "regex": r"(access=|adm=|admin=|debug=|delete=|exec=|execute=|shell=|test=|root=|config=|enable=|disable=)",
     "scope": ["request"], "sensitive": False},
    {"name": "URL As Value",      "group": "Maybe Vulnerability",
     "regex": r"(=(https?)(://|%3a%2f%2f))",
     "scope": ["request", "response"], "sensitive": False},
    {"name": "Upload Form",       "group": "Maybe Vulnerability",
     "regex": r'(type="file")',
     "scope": ["response"], "sensitive": False},
    {"name": "Passwd File",       "group": "Maybe Vulnerability",
     "regex": r"(/root:/bin/bash)",
     "scope": ["response"], "sensitive": True},
    {"name": "Win.ini File",      "group": "Maybe Vulnerability",
     "regex": r"(for 16-bit app)",
     "scope": ["response"], "sensitive": True},
    # ── Basic Information ─────────────────────────────────────────────────
    {"name": "Email",             "group": "Basic Information",
     "regex": r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,5})",
     "scope": ["response"], "sensitive": False},
    {"name": "Chinese IDCard",    "group": "Basic Information",
     "regex": r"(\d{6}(18|19|20)\d{2}(0[1-9]|10|11|12)([0-2]\d|30|31)\d{3}[\dXx])",
     "scope": ["response"], "sensitive": True},
    {"name": "Chinese Mobile",    "group": "Basic Information",
     "regex": r"(1(?:3\d|4[5-79]|5[0-35-9]|6[5-7]|7[0-8]|8\d|9[189])\d{8})",
     "scope": ["response"], "sensitive": False},
    {"name": "Internal IP",       "group": "Basic Information",
     "regex": r"((127\.0\.0\.1)|(10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))",
     "scope": ["response"], "sensitive": True},
    {"name": "MAC Address",       "group": "Basic Information",
     "regex": r"([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})",
     "scope": ["response"], "sensitive": True},
    # ── Sensitive Information ─────────────────────────────────────────────
    {"name": "Cloud Key",         "group": "Sensitive Information",
     "regex": r"(((access)(|-|_)(key)(|-|_)(id|secret))|(LTAI[a-z0-9]{12,20}))",
     "scope": ["request", "response"], "sensitive": False},
    {"name": "JDBC Connection",   "group": "Sensitive Information",
     "regex": r"(jdbc:[a-z:]+://[a-z0-9\.\-_:;=/@?,&]+)",
     "scope": ["request", "response"], "sensitive": False},
    {"name": "Authorization",     "group": "Sensitive Information",
     "regex": r"((basic [a-z0-9=:_\+\/-]{5,100})|(bearer [a-z0-9_.=:_\+\/-]{5,100}))",
     "scope": ["response"], "sensitive": False},
    {"name": "Password Field",    "group": "Sensitive Information",
     "regex": r'(["\'][\w\.]{0,32}(?:pass|pwd|passwd|password)[\w\.]{0,32}["\'][\s]*[:=][^,\n]{1,50})',
     "scope": ["response"], "sensitive": False},
    {"name": "Sensitive Field",   "group": "Sensitive Information",
     "regex": r'(["\'][\w\.]{0,32}(?:key|secret|token|auth|access|admin|ticket)[\w\.]{0,32}["\'][\s]*[:=][^,\n]{1,50})',
     "scope": ["response"], "sensitive": False},
    {"name": "WeCom Key",         "group": "Sensitive Information",
     "regex": r"((corp)(id|secret))",
     "scope": ["response"], "sensitive": False},
    {"name": "Source Map",        "group": "Other",
     "regex": r"(\.js\.map)",
     "scope": ["response"], "sensitive": False},
    {"name": "All URL",           "group": "Other",
     "regex": r"(https?://[-A-Za-z0-9+&@#/%?=~_|!:,.;]+[-A-Za-z0-9+&@#/%=~_|])",
     "scope": ["response"], "sensitive": True},
]

# 预编译所有规则
_compiled_rules = []
for _r in HAE_RULES:
    try:
        _compiled_rules.append({
            "name":      _r["name"],
            "group":     _r["group"],
            "pattern":   re.compile(_r["regex"], re.IGNORECASE),
            "scope":     _r["scope"],
            "sensitive": _r["sensitive"],
        })
    except Exception:
        pass


def scan_with_hae(req_str, resp_str, url):
    """用 HaE 规则扫描请求和响应，返回命中列表"""
    hits = []
    for rule in _compiled_rules:
        targets = []
        for s in rule["scope"]:
            if s in ("request",):
                targets.append(("request", req_str))
            elif s in ("response", "response body", "response header"):
                targets.append(("response", resp_str))
            elif s in ("any", "any header"):
                targets.append(("request",  req_str))
                targets.append(("response", resp_str))

        for src, text in targets:
            if not text:
                continue
            try:
                m = rule["pattern"].search(text)
                if m:
                    matched = m.group(0)[:120]
                    hits.append({
                        "rule":      rule["name"],
                        "group":     rule["group"],
                        "source":    src,
                        "match":     matched,
                        "sensitive": rule["sensitive"],
                        "url":       url,
                    })
                    break  # 同一规则只记一次
            except Exception:
                pass
    return hits


def j2p(java_str):
    if java_str is None:
        return ""
    try:
        return JString(java_str).toString().encode("utf-8", "replace").decode("utf-8")
    except Exception:
        try:
            return str(java_str).decode("utf-8", "replace")
        except Exception:
            return repr(java_str)


def bytes2str(byte_array):
    if not byte_array or len(byte_array) == 0:
        return ""
    try:
        return JString(byte_array, "UTF-8").toString().encode("utf-8", "replace").decode("utf-8")
    except Exception:
        try:
            return JString(byte_array, "ISO-8859-1").toString().encode("utf-8", "replace").decode("utf-8")
        except Exception:
            return ""


class BurpExtender(IBurpExtender, IContextMenuFactory, IHttpListener, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._cb     = callbacks
        self._h      = callbacks.getHelpers()
        self._out    = PrintWriter(callbacks.getStdout(), True)
        self._err    = PrintWriter(callbacks.getStderr(), True)

        self.workspace       = DEFAULT_WORKSPACE
        self.auto_collect    = True
        self.scope_only      = True
        self.filter_static   = True
        self.count           = 0
        self.hae_count       = 0
        self.domain_whitelist = []

        callbacks.setExtensionName("VEGA - Bug Bounty Assistant")
        callbacks.registerContextMenuFactory(self)
        callbacks.registerHttpListener(self)
        self._mkdir(self.workspace)
        self._mkdir(os.path.join(self.workspace, "hae-hits"))
        self._build_ui()
        callbacks.addSuiteTab(self)
        self._out.println("[VEGA v2.0] Loaded. HaE rules: " + str(len(_compiled_rules)))

    def getTabCaption(self):  return "VEGA"
    def getUiComponent(self): return self._panel

    # ── UI ────────────────────────────────────────────────────────────────
    def _build_ui(self):
        self._panel = JPanel(BorderLayout())
        self._panel.setBorder(BorderFactory.createEmptyBorder(10,10,10,10))

        title = JLabel("VEGA v2.0 - Bug Bounty Assistant")
        title.setFont(Font("Arial", Font.BOLD, 16))
        title.setForeground(Color(41,128,185))
        sub = JLabel("HaE Rules built-in (" + str(len(_compiled_rules)) + " rules) | Right-click -> Send to VEGA")
        sub.setForeground(Color(100,100,100))
        hdr = JPanel(BorderLayout())
        hdr.add(title, BorderLayout.NORTH)
        hdr.add(sub,   BorderLayout.CENTER)
        hdr.setBorder(BorderFactory.createEmptyBorder(0,0,12,0))

        cfg = JPanel()
        cfg.setLayout(BoxLayout(cfg, BoxLayout.Y_AXIS))
        cfg.setBorder(BorderFactory.createTitledBorder("Config"))

        row1 = JPanel(FlowLayout(FlowLayout.LEFT))
        row1.add(JLabel("Workspace:"))
        self._dir_f = JTextField(self.workspace, 40)
        row1.add(self._dir_f)
        ab = JButton("Apply"); ab.addActionListener(lambda e: self._apply())
        row1.add(ab)
        cfg.add(row1)

        row2 = JPanel(FlowLayout(FlowLayout.LEFT))
        self._auto_cb   = JCheckBox("Auto collect",  self.auto_collect)
        self._scope_cb  = JCheckBox("Scope only",    self.scope_only)
        self._static_cb = JCheckBox("Filter static", self.filter_static)
        self._hae_cb    = JCheckBox("HaE scan",      True)
        self._auto_cb.addActionListener(lambda e: self._tog())
        for cb in [self._auto_cb, self._scope_cb, self._static_cb, self._hae_cb]:
            row2.add(cb)
        cfg.add(row2)

        row3 = JPanel(FlowLayout(FlowLayout.LEFT))
        row3.add(JLabel("Domain whitelist:"))
        self._domain_f = JTextField("", 32)
        self._domain_f.setToolTipText("comma-separated, e.g: app.z2ehospital.com  (empty=all)")
        row3.add(self._domain_f)
        row3.add(JLabel("(empty=all)"))
        cfg.add(row3)

        # 状态栏
        stat = JPanel()
        stat.setLayout(BoxLayout(stat, BoxLayout.Y_AXIS))
        stat.setBorder(BorderFactory.createTitledBorder("Status / Log"))

        sr = JPanel(FlowLayout(FlowLayout.LEFT))
        self._stat = JLabel("Collected: 0  |  HaE hits: 0")
        self._stat.setForeground(Color(39,174,96))
        sr.add(self._stat)

        cb2 = JButton("Clear Log")
        def _clear_log(e):
            self._log_a.setText("")
            self.count = 0
            self.hae_count = 0
            self._stat.setText("Collected: 0  |  HaE hits: 0")
        cb2.addActionListener(_clear_log)
        sr.add(cb2)

        cb3 = JButton("Clear Feed")
        def _clear_feed(e):
            try:
                import shutil
                deleted = 0
                for fname in os.listdir(self.workspace):
                    fp = os.path.join(self.workspace, fname)
                    if fname.endswith(".txt"):
                        os.remove(fp)
                        deleted += 1
                for sub_dir in ["auto", "hae-hits"]:
                    sd = os.path.join(self.workspace, sub_dir)
                    if os.path.exists(sd):
                        shutil.rmtree(sd)
                        os.makedirs(sd)
                self._log_a.setText("")
                self.count = 0
                self.hae_count = 0
                self._stat.setText("Collected: 0  |  HaE hits: 0")
                self._log("Feed cleared: " + str(deleted) + " files")
            except Exception as ex:
                self._log("Clear error: " + str(ex))
        cb3.addActionListener(_clear_feed)
        sr.add(cb3)

        ob = JButton("Open folder"); ob.addActionListener(lambda e: self._open())
        sr.add(ob)
        stat.add(sr)

        self._log_a = JTextArea(10, 80)
        self._log_a.setEditable(False)
        self._log_a.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._log_a.setBackground(Color(30,30,30))
        self._log_a.setForeground(Color(0,255,0))
        stat.add(JScrollPane(self._log_a))

        # 使用说明
        help_t = JTextArea(
            "Usage:\n"
            "1. Right-click -> Send to VEGA (choose mode) -> latest.txt saved\n"
            "2. HaE auto scan: hits saved to hae-hits/<host>/ automatically\n\n"
            "In iFlow:\n"
            "  /scan                     <- analyze latest.txt\n"
            "  /idor                     <- test IDOR on latest.txt\n"
            "  /leak                     <- check leakage in latest.txt\n"
            "  $VEGA Leak analyze ~/vega-workspace/burp-feed/hae-hits/  <- analyze all HaE hits\n"
        )
        help_t.setEditable(False)
        help_t.setFont(Font("Monospaced", Font.PLAIN, 11))
        help_t.setBackground(Color(245,245,245))
        hp = JPanel(BorderLayout())
        hp.setBorder(BorderFactory.createTitledBorder("Usage"))
        hp.add(JScrollPane(help_t))

        main = JPanel()
        main.setLayout(BoxLayout(main, BoxLayout.Y_AXIS))
        for w in [hdr, cfg, Box.createVerticalStrut(6),
                  stat, Box.createVerticalStrut(6), hp]:
            main.add(w)
        self._panel.add(JScrollPane(main), BorderLayout.CENTER)

    # ── Context menu ──────────────────────────────────────────────────────
    def createMenuItems(self, invocation):
        items = ArrayList()
        for label, mode in [
            ("Send to VEGA - General",      "general"),
            ("Send to VEGA - IDOR/Auth",    "idor"),
            ("Send to VEGA - Unauthorized", "unauth"),
            ("Send to VEGA - Info Leakage", "leak"),
        ]:
            item = JMenuItem(label)
            item.addActionListener(self._mk(invocation, mode))
            items.add(item)
        return items

    def _mk(self, inv, mode):
        def h(e): self._send(inv, mode)
        return h

    def _send(self, inv, mode):
        for msg in inv.getSelectedMessages():
            try:
                ri   = self._h.analyzeRequest(msg)
                url  = j2p(ri.getUrl().toString())
                host = j2p(ri.getUrl().getHost())
                txt  = self._build(msg, ri, mode)
                ts   = int(time.time())
                safe = re.sub(r'[^\w.-]', '_', host)
                fn   = "vega_{}_{}_{}.txt".format(mode, safe, ts)
                fp   = os.path.join(self.workspace, fn)
                self._write(fp, txt)
                self._write(os.path.join(self.workspace, "latest.txt"), txt)
                self._log("[{}] {} -> {}".format(mode, url[:60], fn))
                self._log("iFlow: " + self._iflow_cmd(fp, mode))
                self.count += 1
                self._update_stat()
            except Exception as ex:
                self._err.println("[VEGA] send error: " + str(ex))

    # ── HTTP listener ─────────────────────────────────────────────────────
    def processHttpMessage(self, tool, isReq, msg):
        if isReq or not self.auto_collect:
            return
        try:
            ri   = self._h.analyzeRequest(msg)
            url  = ri.getUrl()
            host = j2p(url.getHost())
            path = j2p(url.getPath())

            # Scope 过滤
            if self.scope_only:
                try:
                    if not self._cb.isInScope(url): return
                except Exception:
                    pass

            # 域名白名单
            if self.domain_whitelist:
                if not any(w in host for w in self.domain_whitelist):
                    return

            # 静态资源过滤
            if self.filter_static and self._is_static(path):
                return

            # 只处理 API 请求
            if not self._is_api(path, ri):
                return

            # ── HaE 规则扫描 ──────────────────────────────────────────
            if self._hae_cb.isSelected():
                req_str  = bytes2str(msg.getRequest())
                resp_str = bytes2str(msg.getResponse()) if msg.getResponse() else ""
                url_str  = j2p(url.toString())
                hits = scan_with_hae(req_str, resp_str, url_str)

                if hits:
                    self._save_hae_hits(host, path, url_str, hits, msg, ri)
                    for h in hits[:3]:  # 日志只显示前3条
                        sensitive_flag = " [!SENSITIVE]" if h["sensitive"] else ""
                        self._log("[HaE][{}]{} {} -> {}".format(
                            h["group"], sensitive_flag,
                            url_str[url_str.find(host)+len(host):][:40],
                            h["rule"]
                        ))
                    self.hae_count += len(hits)
                    self._update_stat()

            # 常规自动收集
            txt  = self._build(msg, ri, "auto")
            hdir = os.path.join(self.workspace, "auto", host)
            self._mkdir(hdir)
            sp   = re.sub(r'[^\w.-]', '_', path.strip('/'))[:50]
            self._write(os.path.join(hdir, "{}_{}.txt".format(sp or "root", int(time.time()))), txt)

            self.count += 1
            self._update_stat()
            self._log("[Auto] " + host + path[:50])

        except Exception as ex:
            self._err.println("[VEGA auto] " + str(ex))

    def _save_hae_hits(self, host, path, url_str, hits, msg, ri):
        """把 HaE 命中结果保存到 hae-hits/<host>/ 目录"""
        hdir = os.path.join(self.workspace, "hae-hits", host)
        self._mkdir(hdir)
        sp = re.sub(r'[^\w.-]', '_', path.strip('/'))[:40]
        ts = int(time.time())
        fp = os.path.join(hdir, "{}_{}.txt".format(sp or "root", ts))

        lines = [
            "# HaE Scan Result",
            "URL: " + url_str,
            "Time: " + time.strftime("%Y-%m-%d %H:%M:%S"),
            "Hits: " + str(len(hits)),
            "",
            "## Matched Rules",
        ]
        for h in hits:
            sensitive = " [SENSITIVE]" if h["sensitive"] else ""
            lines.append("[{}]{} {} | source:{} | match: {}".format(
                h["group"], sensitive, h["rule"], h["source"], h["match"]
            ))

        lines += ["", "## Full Request"]
        lines += [j2p(x) for x in ri.getHeaders()]
        body = bytes2str(msg.getRequest()[ri.getBodyOffset():])
        if body:
            lines += ["", body[:500]]

        if msg.getResponse():
            rr = self._h.analyzeResponse(msg.getResponse())
            lines += ["", "## Response Preview"]
            lines.append(bytes2str(msg.getResponse()[rr.getBodyOffset():])[:1000])

        self._write(fp, "\n".join(lines))

    # ── Build request text ────────────────────────────────────────────────
    def _build(self, msg, ri, mode):
        url    = j2p(ri.getUrl().toString())
        method = j2p(ri.getMethod())
        hdrs   = [j2p(h) for h in ri.getHeaders()]
        body   = bytes2str(msg.getRequest()[ri.getBodyOffset():])

        status  = ""
        preview = ""
        if msg.getResponse():
            rr = self._h.analyzeResponse(msg.getResponse())
            status  = str(rr.getStatusCode())
            preview = bytes2str(msg.getResponse()[rr.getBodyOffset():])[:2000]

        hints = {
            "general": "Full analysis - find all vulnerability types",
            "idor":    "IDOR focus - replace userId/entId/orderId, test privilege escalation",
            "unauth":  "Remove Cookie/Token and replay - check if auth enforced",
            "leak":    "Check response for sensitive data exposure",
            "auto":    "Auto collected - analyze security risks",
        }

        curl = self._curl(url, method, hdrs, msg.getRequest()[ri.getBodyOffset():])

        lines = [
            "# VEGA Request Analysis",
            "Time: "   + time.strftime("%Y-%m-%d %H:%M:%S"),
            "Mode: "   + mode,
            "Task: "   + hints.get(mode, ""),
            "",
            "## Request",
            "URL: "    + url,
            "Method: " + method,
            "Status: " + status,
            "",
            "## Headers",
        ] + hdrs + [
            "",
            "## Body",
            body,
            "",
            "## Response (first 2000 chars)",
            preview,
            "",
            "## curl",
            curl,
        ]
        return "\n".join(lines)

    def _curl(self, url, method, hdrs, body_bytes):
        skip = {"host", "content-length", "connection"}
        parts = ["curl -s -v", "-X " + method]
        for h in hdrs[1:]:
            name = h.split(":")[0].lower().strip()
            if name not in skip:
                parts.append("-H '{}'".format(h.replace("'", "\\'")))
        if body_bytes and len(body_bytes) > 0:
            b = bytes2str(body_bytes)[:400]
            parts.append("--data-raw '{}'".format(b.replace("'", "\\'")))
        parts.append("'{}'".format(url))
        return " \\\n  ".join(parts)

    # ── Helpers ───────────────────────────────────────────────────────────
    def _is_static(self, path):
        return os.path.splitext(path.split('?')[0])[1].lower() in {
            '.js','.css','.png','.jpg','.jpeg','.gif','.ico',
            '.svg','.woff','.woff2','.ttf','.eot','.map','.webp'
        }

    def _is_api(self, path, ri):
        kws = ['/api/','/rest/','/v1/','/v2/','/v3/','/ent/','/gov/',
               '/admin/','/back/','/user/','/auth/','/login','/query',
               '/search','/list','/info','/detail','/data','/gateway/',
               '/service/','/inner/','/outer/','/open/']
        pl = path.lower()
        if any(k in pl for k in kws): return True
        for h in ri.getHeaders():
            if 'application/json' in j2p(h).lower(): return True
        return False

    def _mkdir(self, path):
        if not os.path.exists(path):
            os.makedirs(path)

    def _write(self, filepath, content):
        try:
            fos = FileOutputStream(filepath)
            osw = OutputStreamWriter(fos, "UTF-8")
            bw  = BufferedWriter(osw)
            bw.write(content)
            bw.close()
        except Exception as ex:
            self._err.println("[VEGA] write error: " + str(ex))

    def _log(self, msg):
        line = "[{}] {}\n".format(time.strftime("%H:%M:%S"), msg)
        self._log_a.append(line)
        self._out.println(line.strip())

    def _update_stat(self):
        self._stat.setText("Collected: {}  |  HaE hits: {}".format(
            self.count, self.hae_count))

    def _iflow_cmd(self, fp, mode):
        fp_fwd = fp.replace("\\", "/")
        cmds = {
            "general": "$VEGA Logic analyze {}, find all logic vulnerabilities".format(fp_fwd),
            "idor":    "$VEGA Logic analyze {}, test IDOR replace all ID params".format(fp_fwd),
            "unauth":  "$VEGA Logic analyze {}, test unauthorized access".format(fp_fwd),
            "leak":    "$VEGA Leak  analyze {}, check sensitive data leakage".format(fp_fwd),
        }
        return cmds.get(mode, cmds["general"])

    def _apply(self):
        self.workspace     = self._dir_f.getText()
        self.scope_only    = self._scope_cb.isSelected()
        self.filter_static = self._static_cb.isSelected()
        self._mkdir(self.workspace)
        self._mkdir(os.path.join(self.workspace, "hae-hits"))
        raw = self._domain_f.getText().strip()
        self.domain_whitelist = [d.strip() for d in raw.split(",") if d.strip()] if raw else []
        if self.domain_whitelist:
            self._log("Whitelist: " + ", ".join(self.domain_whitelist))
        else:
            self._log("Whitelist: all domains")
        self._log("Config updated: " + self.workspace)

    def _tog(self):
        self.auto_collect = self._auto_cb.isSelected()
        self._log("Auto collect: " + ("ON" if self.auto_collect else "OFF"))

    def _open(self):
        try:
            import subprocess
            if platform.system() == "Windows":
                subprocess.Popen(["explorer", self.workspace])
            else:
                subprocess.Popen(["open", self.workspace])
        except Exception:
            self._log("Workspace: " + self.workspace)
