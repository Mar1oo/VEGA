---
description: 针对 Burp 最新请求专项测试 IDOR 越权，自动替换所有 ID 参数
---

请调用 $VEGA Logic 逻辑猎手，读取 ~/vega-workspace/burp-feed/latest.txt，专项测试 IDOR：

1. 找出所有可能是 ID 的参数（数字型、UUID型、编码型）
2. 注册两个测试账号 A 和 B
3. 用 A 的 Token 替换所有 ID 参数为 B 的资源 ID
4. 直接执行 curl 命令验证，对比响应
5. 如果返回他人数据 → 立即记录为漏洞

目标：{{args}}
