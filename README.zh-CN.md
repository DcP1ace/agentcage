# agentcage

[![CI](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml/badge.svg)](https://github.com/DcP1ace/agentcage/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/agentcage-cli.svg)](https://pypi.org/project/agentcage-cli/)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**用一条命令把任意 AI 编程工具或陌生脚本关进 Docker 沙盒——自动 `.env` 密钥隐身、人工 Diff 审批、随时一键 `agentcage undo` 撤回。**

纯 Python 标准库实现，零第三方依赖，跨平台支持 **Windows / macOS / Linux**。

[English Documentation (README.md)](README.md) · [5 分钟新手实战教程](docs/getting-started.zh-CN.md)

<p align="center">
  <img src="assets/demo.gif" alt="agentcage 终端演示：.env 隐身、Diff 审批与一键撤回" width="820" />
</p>

---

## 解决什么问题？

越来越多开发者直接让 AI CLI（Claude Code、Codex、OpenClaw 等）在本地跑终端和改代码，但实际落地最常踩三个坑：

1. **沙盒配置麻烦且跨平台易崩**：Windows 本地沙盒容易报错，手敲一长串 `docker run` 安全参数太繁琐；
2. **密钥裸奔**：即使提示词叮嘱“不要读 `.env`”，进程仍然有物理权限读到真实 API Key、私钥和凭证文件；
3. **改坏难撤回**：还没来得及 `git commit`，AI 一次批量修改把工作区改乱，缺少独立的一键 `/undo` 后悔药。

`agentcage` 在你的真实项目和 AI 命令之间加一层透明安全外壳：

```text
  你的真实项目目录（全程不被容器直接触碰）
         │
         ├── 1. 复制到临时影子目录（.env 值替换成 __CAGED_SECRET_N__，私钥文件直接排除）
         ▼
  加固 Docker 容器（--rm · 默认断网 · 只读根文件系统 · 全清特权 · 内存/进程/超时上限）
         │
         ├── 2. 终端输出自动脱敏（防意外打印密钥）
         ├── 3. 对比影子目录与真实目录差异（拦截容器内伪造的软链接与密钥篡改）
         ▼
  人工审查 Diff：[y]确认应用 / [N]丢弃 / [d]看逐行差异
         │
         ├── 4. 应用前自动备份快照至 .agentcage/snapshots/<id>/
         ▼
  同步回宿主机  <──── 从快照恢复：`agentcage undo`
```

---

## 快速开始

### 安装（零依赖，1 行命令）

```bash
pip install agentcage-cli
```

> PyPI 包名为 `agentcage-cli`，安装后在终端中直接运行 `agentcage`。

也可以直接从 GitHub 安装最新 `main` 分支：

```bash
pip install git+https://github.com/DcP1ace/agentcage.git
```

### 1. 检查沙盒环境

```bash
agentcage doctor
```

### 2. 体检当前目录（支持 CI 门禁）

```bash
agentcage audit .

# 接入 CI / pre-commit：发现未忽略密钥或硬编码泄漏时返回非 0
agentcage audit --strict --fail-under 90 .
```

测试夹具行末尾可加 `# agentcage: ignore`（或 `// agentcage: ignore`）跳过误报。

### 3. 在安全笼子里运行命令

```bash
# 默认断网 + .env 自动脱敏 + 实时流式输出脱敏 + 跑完人工确认才改真实文件
agentcage run -- python3 refactor_script.py

# 只预览改动，绝不写回宿主机
agentcage run --dry-run --show-diff --shell -- "echo hello > demo.txt"

# 放行网络并仅透传 1 个白名单模型 Key（其余 .env 密钥与私钥仍 100% 隐身）
agentcage run --allow-net --pass-env ANTHROPIC_API_KEY -- claude -p "fix tests"

# 限定只允许写回 src/ 与 tests/ 目录（其余路径改动自动拦截）
agentcage run --allow-write "src/**" --allow-write "tests/**" -- python3 refactor.py
```

审批提示 `[y]es / [N]o / [d]iff / [s]elect` 中输入 `s` 可逐文件挑选需要应用的改动。选择过程中按 `q` 可取消整次写回。

`--` 后的参数按原样传入容器。重定向、管道或组合命令使用 `--shell`，后面传入一条 shell 表达式。`--pass-env VAR` 优先读宿主机环境变量，其次读 `.env` 的单行值。多行值请先导出到宿主机环境。密钥不进入 Docker 命令行，实时输出和审批预览会脱敏。`--yes` 仅在命令成功时自动写回。

`.env` 的单行值和带引号的多行值会被替换为占位符。遇到无法解析的文件时，整个文件会从影子目录排除。

### 4. 项目配置（`.agentcage.toml`）与 `pre-commit`

使用 `agentcage init` 生成项目配置。

```bash
agentcage init
```

写入范围和排除规则自动生效。审阅配置后，可加 `--trust-config` 采用其中的镜像、网络、环境变量和资源限制。容器内的改动不能写回 `.agentcage.toml`。

严格审计使用 Git 实际生效的忽略规则。已被跟踪的凭证文件，以及无法核实忽略状态的凭证文件，都会计为未忽略。

也可以直接接入 `.pre-commit-config.yaml`，每次提交前自动防密钥泄漏：

```yaml
repos:
  - repo: https://github.com/DcP1ace/agentcage
    rev: v0.3.0
    hooks:
      - id: agentcage-audit
```

### 5. 查看快照详情（`show`）、历史、一键撤回与清理

```bash
agentcage history
agentcage show
agentcage undo
agentcage prune --keep 10
```

写回前会检查工作区冲突、自动生成 `.agentcage/.gitignore`（防误提交快照）并登记恢复快照。撤销前可用 `agentcage show` 查看具体改动 Diff；`agentcage prune` 会清理旧快照和已撤销快照，但永远保留待恢复的 `pending` 快照。

---

## 常用命令速查

| 命令 | 说明 |
| :--- | :--- |
| `agentcage run [参数] -- <命令>` | 在影子目录 + Docker 沙盒里运行命令，实时流式脱敏输出，支持 `--pass-env`、`--allow-write` 与 `[y/N/d/s]` 审批 |
| `agentcage init` | 在当前目录生成 `.agentcage.toml` 项目默认配置 |
| `agentcage show [快照ID]` | 查看最近一次（或指定）快照的改动文件与完整 Diff |
| `agentcage undo [快照ID]` | 一键回滚最近一次（或指定）已应用的改动，恢复旧文件并删除新增文件 |
| `agentcage history` | 列出所有已应用的运行记录与快照 ID |
| `agentcage prune [--keep N \| --all]` | 清理已撤销和较旧的快照以释放空间（永远保留待恢复的 `pending` 快照） |
| `agentcage audit [目录]` | 扫描未忽略的 `.env`、私钥与硬编码密钥（支持 `--strict` / `--fail-under` / `pre-commit`） |
| `agentcage doctor` | 检查 Docker 引擎状态与可用沙盒镜像 |

---

## 运行测试

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — 详见 [LICENSE](LICENSE)。

## V2.1 本地审批控制台

在项目目录中安装当前分支后，运行以下任一命令。第一条查看当前目录的历史，第二条在 Docker 中运行示例并打开待审阅文件。

```sh
python -m agentcage dashboard
python -m agentcage run --review-ui --shell -- "echo hello > demo.txt"
```

选择文件可并排或统一查看差异。勾选要保留的文件，确认后只写回所选项，其余改动丢弃。进入「快照管理」检查已保存的差异。撤回会恢复原文件并移除该次新增的文件。若检测到后续编辑，请先处理冲突。

控制台只监听本机回环地址，不提供远程命令执行。浏览器打开失败时，终端会显示本次会话的私有地址，请勿转发。可加 `--no-browser` 手动打开。完成后点「结束会话」或按 Ctrl+C，关闭浏览器标签不会立即结束进程。30 分钟无操作自动退出，未批准的改动丢弃。审批模式与自动批准、仅预览模式互斥。
