---
description: 分析 Burp 最新发送的请求，找逻辑漏洞（IDOR/越权/未授权），给出可执行的测试步骤
---

请调用 $VEGA Logic 逻辑猎手，执行以下操作：

1. 先确认文件路径：
   - 默认读取 ~/vega-workspace/burp-feed/latest.txt
   - 如果用户指定了其他路径，读取指定路径

2. 分析 HTTP 请求内容：
   - 识别所有 ID 类参数（userId/entId/orderId 等）
   - 识别认证方式（Cookie/Token/Header）
   - 识别业务接口类型（查询/修改/删除）

3. 针对性测试：
   - 水平越权：替换 ID 参数看能否访问他人数据
   - 垂直越权：用普通账号访问管理接口
   - 未授权：去掉 Token/Cookie 后重放

4. 给出可直接在终端执行的 curl 命令

{{args}}
