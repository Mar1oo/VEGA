---
description: 把历史渗透测试 Word 文档投喂给 VEGA 知识库
---

请执行以下命令，将历史测试文档投喂给知识库：

目标路径：{{args}}

!{python3 ~/vega-feed-docs.py {{args}}}

投喂完成后显示统计结果，包括处理文档数、提取漏洞类型、更新的知识库文件。
