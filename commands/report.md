---
description: 把当前发现的漏洞生成符合 SRC/HackerOne 格式的提交报告
---

请调用 $VEGA Report 报告专家，根据以下信息生成漏洞报告：

{{args}}

如果没有提供信息，请读取 ~/vega-workspace/ 目录下最新的 poc-*.txt 文件。

报告要求：
1. 标题格式：[系统名] - [漏洞类型] via [接口名]
2. 包含：漏洞描述、危害评估、复现步骤、curl PoC、修复建议
3. 严重程度参考 CVSS 3.1 评分
4. 语言：中文，适合国内 SRC 平台提交
