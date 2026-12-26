# MemoryShield 1.0

面向本地 AI 智能体的长期记忆安全治理工具。检查受支持的 Codex 文件、Skill 与 MCP 配置，管理自管记忆的来源、策略、依赖、隔离与受控恢复。

A local-first memory security console for AI agents, with read-only inspection of supported Codex assets and a controlled memory ledger.

[Windows 下载](https://github.com/hanhandan1/MemoryShield/releases/tag/v1.0) · [使用手册](docs/guide.md) · [架构与边界](docs/architecture.md) · [MIT 许可证](LICENSE)

## 快速开始

1. 准备 Windows x64 和 Python 3.13 x64（运行 `python --version` 确认）。
2. 从 Release 下载 `MemoryShield-1.0-Win64.zip` 和对应 SHA256 文件。解压到可写的独立文件夹。
3. 首次建议双击 `Demo-MemoryShield.cmd`，以合成数据体验全部核心流程。启动器会使用附带的哈希锁定依赖包离线创建独立环境。
4. 若要实际检查本机，关闭演示后双击 `Start-MemoryShield.cmd`。默认浏览器打开本机回环管理界面。退出请在启动窗口按 Ctrl+C。
5. 运行状态位于项目的 `.ms4-state`，请勿上传、分享或删除。不要将临时浏览器访问凭证转发给他人。

在 PowerShell 核对发布包：

```powershell
Get-FileHash .\MemoryShield-1.0-Win64.zip -Algorithm SHA256
```

结果应和 Release 上的校验文件一致。

## 核心功能

- 资产审计：读取允许范围内的 Codex 指令、Skill、MCP 声明与受支持的记忆文件，比较摘要与风险线索。
- 自管记忆：来源、来源族、可信度、规则及可选英文分类器辅助判断；未知来源和冲突进入复核。
- 传播关系：显式父节点和受控计算，撤销影响链，符合条件时以独立证据重建。
- 恢复审批：预览、单次限时审批、依赖复查与审计记录。
- 本机安全：加密归档、单机回环服务、临时访问凭证；真实 Codex 文件默认只读。

## 安全边界

这是人工操作的本地防御原型，不是 Codex 内置安全功能。它不会自动安装 Hook、修改真实原生记忆或阻止全部提示词注入；外部信息的真伪及来源仍需人工核实。分类器不是完整检测器。不要把受控文本作为高权限指令执行。发布包只包含运行所需源码、依赖、文档和核心回归测试，不包含用户状态、实验报告、历史压缩包或本机凭证。

## 开发与验证

```powershell
.\Prepare-MemoryShield.cmd
& .\ops\.venv\Scripts\python.exe -B -m unittest discover -s v4_tests
```

核心 Python 回归测试使用合成数据。浏览器测试另外需要 Node.js 和 Playwright；它不是普通运行依赖。
第三方组件与分类器来源见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
