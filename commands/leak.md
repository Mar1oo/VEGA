---
description: 检测 Burp 最新请求的响应中是否有敏感信息泄露
---

请调用 $VEGA Leak 信息猎手，读取 ~/vega-workspace/burp-feed/latest.txt，检测信息泄露：

1. 分析响应中是否有多余的敏感字段（密码hash、手机号、身份证、token、内部路径）
2. 检查是否返回了超出权限的数据
3. 检查错误信息是否暴露技术细节（数据库类型、框架版本、内部IP）
4. 给出每个泄露字段的危害评估

{{args}}
