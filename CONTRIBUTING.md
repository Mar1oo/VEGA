# 贡献指南

感谢你对 VEGA 项目的关注！本文档将指导你如何参与贡献。

---

## 行为准则

- 尊重所有贡献者
- 接受建设性批评
- 关注对社区最有利的事情
- 对其他社区成员表现出同理心

---

## 如何贡献

### 报告 Bug

如果你发现了 Bug，请创建 [Issue](https://github.com/vega-team/vega/issues) 并包含：

1. **标题**：简洁描述问题
2. **环境**：操作系统、Python 版本、iFlow CLI 版本
3. **复现步骤**：详细描述如何复现
4. **期望行为**：你期望发生什么
5. **实际行为**：实际发生了什么
6. **日志/截图**：如有，请附上相关日志或截图

### 建议新功能

欢迎提出新功能建议！请在 Issue 中详细描述：

1. 功能描述
2. 使用场景
3. 预期效果
4. 可能的实现方式（可选）

### 提交代码

1. **Fork 仓库**

```bash
git clone https://github.com/YOUR_USERNAME/vega.git
cd vega
```

2. **创建分支**

```bash
git checkout -b feature/your-feature-name
```

3. **进行修改**

确保代码风格一致，添加必要的测试。

4. **提交更改**

```bash
git add .
git commit -m "feat: 添加 XXX 功能"
```

提交信息格式：
- `feat:` 新功能
- `fix:` Bug 修复
- `docs:` 文档更新
- `refactor:` 代码重构
- `test:` 测试相关
- `chore:` 构建/工具相关

5. **推送分支**

```bash
git push origin feature/your-feature-name
```

6. **创建 Pull Request**

在 GitHub 上创建 PR，描述你的更改。

---

## 开发指南

### 代码风格

- Python: 遵循 PEP 8
- Markdown: 使用标准 Markdown 格式
- 注释: 保持清晰简洁

### Agent 开发

添加新 Agent 时，请：

1. 遵循现有 Agent 配置格式
2. 在文档中添加说明
3. 提供使用示例

### 测试

在提交前，请确保：

```bash
# 验证 Agent 配置
iflow
/agents list

# 验证命令
/commands list

# 测试基本功能
/recon https://httpbin.org
```

---

## 项目结构

```
vega/
├── agents/          # Agent 配置（核心）
├── commands/        # 快捷命令
├── hooks/           # 生命周期钩子
├── skills/          # 技能包
├── burp-plugin/     # Burp 插件
├── scripts/         # 辅助脚本
├── docs/            # 文档
│   ├── user/        # 用户文档
│   ├── developer/   # 开发者文档
│   └── api/         # API 文档
├── examples/        # 示例
└── knowledge-schema/ # 知识库 Schema
```

---

## 许可证

通过贡献代码，你同意你的代码将在 MIT 许可证下发布。

---

## 联系方式

- GitHub Issues: 用于 Bug 报告和功能建议
- GitHub Discussions: 用于一般讨论

感谢你的贡献！
