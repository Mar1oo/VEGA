# 知识库 Schema

本文档定义知识库文件的数据结构。

---

## vuln-patterns.json

漏洞模式知识库，按漏洞类型索引。

```json
{
  "<漏洞类型>": {
    "count": <遭遇次数>,
    "success_count": <成功次数>,
    "typical_endpoints": ["<典型接口>"],
    "bypass_techniques": ["<绕过技巧>"],
    "lessons": ["<经验教训>"]
  }
}
```

**示例**:

```json
{
  "IDOR": {
    "count": 15,
    "success_count": 12,
    "typical_endpoints": [
      "/api/user/{id}",
      "/api/order/{order_id}"
    ],
    "bypass_techniques": [
      "修改 ID 参数为其他用户 ID",
      "修改请求方法 GET -> POST"
    ],
    "lessons": [
      "优先测试数字型 ID"
    ]
  }
}
```

---

## tech-stack-patterns.json

技术栈模式知识库，按技术栈索引。

```json
{
  "<技术栈名称>": {
    "quick_wins": ["<速赢路径>"],
    "waf_bypass": ["<WAF绕过技巧>"],
    "known_vulnerabilities": ["<已知漏洞>"],
    "experience": ["<经验>"]
  }
}
```

**示例**:

```json
{
  "Spring Boot": {
    "quick_wins": [
      "Actuator 未授权访问",
      "SnakeYAML 反序列化"
    ],
    "waf_bypass": [
      "使用 /actuator;path 绕过"
    ],
    "experience": [
      "Spring Boot 1.x 默认暴露更多端点"
    ]
  }
}
```

---

## business-patterns.json

业务类型模式知识库，按业务类型索引。

```json
{
  "<业务类型>": {
    "common_features": ["<常见功能>"],
    "common_vulns": ["<常见漏洞>"],
    "test_priority": ["<测试优先级>"]
  }
}
```

**示例**:

```json
{
  "电商": {
    "common_features": ["购物车", "订单", "支付"],
    "common_vulns": ["支付绕过", "优惠券滥用"],
    "test_priority": ["支付逻辑", "订单管理"]
  }
}
```

---

## idor-params-hit-table.json

IDOR 参数命中统计表。

```json
{
  "params": {
    "<参数名>": {
      "hits": <出现次数>,
      "success": <成功次数>
    }
  },
  "sorted_by_success": ["<按成功率排序的参数列表>"]
}
```

**示例**:

```json
{
  "params": {
    "user_id": {"hits": 25, "success": 20},
    "id": {"hits": 18, "success": 12},
    "order_id": {"hits": 15, "success": 10}
  },
  "sorted_by_success": ["user_id", "id", "order_id"]
}
```

---

## assets.json

侦察结果输出格式。

```json
{
  "target": "<目标URL>",
  "subdomains": ["<子域名列表>"],
  "ips": ["<IP列表>"],
  "tech_stack": ["<技术栈列表>"],
  "js_files": [
    {
      "url": "<JS文件URL>",
      "size": <文件大小>,
      "apis": ["<发现的API接口>"]
    }
  ],
  "high_risk_signals": [
    {
      "type": "<信号类型>",
      "severity": "<严重性>",
      "source": "<来源>",
      "details": "<详情>"
    }
  ],
  "fofa_high_risk": ["<FOFA发现的高危资产>"],
  "fofa_panels": ["<FOFA发现的管理面板>"],
  "icp": {
    "icp_id": "<ICP备案号>",
    "company": "<公司名称>"
  }
}
```

---

## verified_vulns.json

已验证漏洞输出格式。

```json
{
  "vulnerabilities": [
    {
      "id": "<漏洞ID>",
      "type": "<漏洞类型>",
      "severity": "<严重性>",
      "cvss": <CVSS评分>,
      "title": "<漏洞标题>",
      "endpoint": "<漏洞接口>",
      "method": "<请求方法>",
      "poc": "<PoC命令>",
      "impact": "<影响描述>",
      "remediation": "<修复建议>"
    }
  ]
}
```

---

[返回主页](../../README.md)
