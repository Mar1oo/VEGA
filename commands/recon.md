---
description: 对目标进行轻量侦察，不用漏扫，专注JS接口挖掘和技术栈识别
---

请调用 $VEGA Scout 侦察，对以下目标进行轻量侦察：

目标：{{args}}

重点：
1. 下载所有 JS 文件，提取 API 接口列表
2. 分析响应头识别技术栈和 WAF
3. 测试高价值路径（/.env /.git /swagger.json /actuator）
4. 检查 robots.txt 和 sitemap.xml
5. 被动子域名收集（crt.sh）

完成后列出：接口列表、技术栈、有趣路径、建议测试方向
