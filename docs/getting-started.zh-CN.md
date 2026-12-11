# agentcage 5 分钟新手实战教程

[English Guide (getting-started.md)](getting-started.md) · [返回 README](../README.zh-CN.md)

这份教程用一个临时练习目录带你 5 分钟跑通完整流程：从安装检查、查出暴露密钥、验证 `.env` 物理隐身，到白名单放行单个 Key、限定写目录、按文件审批、一键撤回以及接入项目配置与 `pre-commit`，**全程不会触碰你的真实项目**。

---

## 准备环境（30 秒）

1. **确认 Python 3.10+**：
   ```bash
   python --version
   ```
2. **确认 Docker 已启动且处于 Linux 容器模式**（Windows / macOS 打开 Docker Desktop；Linux 启动 Docker Engine）：
   ```bash
   docker info --format '{{.OSType}}'
   # 正常应输出：linux
   ```
3. **一行安装 `agentcage-cli`**（纯 Python 标准库，零第三方依赖）：
   ```bash
   pip install agentcage-cli
   ```
   > 注：PyPI 包名是 `agentcage-cli`，安装完后终端直接运行 `agentcage`。
4. **检查沙盒环境**：
   ```bash
   agentcage doctor
   ```
   如果本机还没拉过默认 Python 镜像，提前拉一次即可：
   ```bash
   docker pull python:3.12-slim
   ```

---

## 实验 1：先体检目录，看裸奔的 AI 能偷看到什么（`audit`）

新建一个临时目录 `cage-demo`，放进模拟 `.env`、私钥文件 `private.pem`、业务代码 `src/app.py` 和 `README.md`。

**Windows（PowerShell）：**
```powershell
New-Item -ItemType Directory -Force -Path cage-demo\src | Out-Null
Set-Location cage-demo
"OPENAI_API_KEY=demo_openai_secret_12345`nDATABASE_URL=postgres://demo:localpass@localhost:5432/app" | Set-Content -Encoding UTF8 .env
"dummy-private-key-material" | Set-Content -Encoding UTF8 private.pem
'print("v1")' | Set-Content -Encoding UTF8 src\app.py
"# Demo Project" | Set-Content -Encoding UTF8 README.md
```

**macOS / Linux（bash / zsh）：**
```bash
mkdir -p cage-demo/src && cd cage-demo
printf 'OPENAI_API_KEY=demo_openai_secret_12345\nDATABASE_URL=postgres://demo:localpass@localhost:5432/app\n' > .env
printf 'dummy-private-key-material\n' > private.pem
printf 'print("v1")\n' > src/app.py
printf '# Demo Project\n' > README.md
```

执行安全体检：
```bash
agentcage audit .
```

你会看到它立刻查出暴露的 `.env`、`private.pem`，并标红提醒它们还没有加入 `.gitignore`。

现在补一份 `.gitignore`，再跑严格门禁模式：
```powershell
# Windows PowerShell
".env`n*.pem" | Set-Content -Encoding UTF8 .gitignore
agentcage audit --strict .
```
```bash
# macOS / Linux
printf '.env\n*.pem\n' > .gitignore
agentcage audit --strict .
```
此时退出码为 `0`（通过）。

---

## 实验 2：亲眼验证 `.env` 隐身与断网只读（`--dry-run`）

用 `--dry-run` 预览模式跑一条命令（绝不改动真实目录）：

```bash
agentcage run --dry-run --show-diff --shell -- "cat .env && ls -la && echo 'print(\"v2\")' > src/app.py"
```

留意屏幕上发生的三件事：
1. `cat .env` 打印出来的是 `OPENAI_API_KEY=__CAGED_SECRET_1__`、`DATABASE_URL=__CAGED_SECRET_2__`——保留键名不让程序报错，但真实值根本没进容器；
2. `ls -la` 里完全看不到 `private.pem`——私钥类文件直接从影子目录排除；
3. 打印出 `src/app.py` 的完整 Diff，因为带了 `--dry-run`，退出后真实目录原封不动。

---

## 实验 3：只放行 1 个 Key（`--pass-env`）+ 锁写目录（`--allow-write`）+ 按文件审批（`[s]elect`）

这是日常给 AI 编程 CLI 套壳最常用的姿势：只放行 `OPENAI_API_KEY`（其余 `DATABASE_URL` 和 `private.pem` 继续隐身），并且只允许改 `src/` 下的代码：

**Windows（PowerShell，注意外层用单引号防止宿主提前展开 `$OPENAI_API_KEY`）：**
```powershell
agentcage run --pass-env OPENAI_API_KEY --allow-write "src/**" --shell -- 'echo leaked=$OPENAI_API_KEY && echo v2 > src/app.py && echo helper > src/helper.py && echo unwanted > README.md'
```

**macOS / Linux：**
```bash
agentcage run --pass-env OPENAI_API_KEY --allow-write "src/**" --shell -- "echo leaked=\$OPENAI_API_KEY && echo v2 > src/app.py && echo helper > src/helper.py && echo unwanted > README.md"
```

三道防线会同时生效：
1. **流式输出实时脱敏**：哪怕 `OPENAI_API_KEY` 已通过 `-e` 注入容器（且不在进程命令行参数里），一旦被打印到终端仍立刻变成 `leaked=[REDACTED_BY_AGENTCAGE]`；
2. **写路径边界拦截**：容器改动的 `README.md` 因为超出 `--allow-write "src/**"`，直接进入 `[scope]` 拦截列表；
3. **逐文件挑选写回**：看到 `Apply changes to real workspace? [y]es / [N]o / [d]iff / [s]elect:` 时输入 **`s`**：
   - `src/helper.py` 输入 `n`（跳过）
   - `src/app.py` 输入 `y`（只应用这一个文件）

确认后只有 `src/app.py` 被写回，`.agentcage/.gitignore`（内容 `*`）会自动生成，不用担心快照被误 `git add`。

---

## 实验 4：查看快照（`show`）、一键撤回（`undo`）与清理（`prune`）

查看历史记录：
```bash
agentcage history
```

撤回前先看最近一次快照到底改了什么：
```bash
agentcage show
```

不依赖 Git，一键无损还原：
```bash
agentcage undo
```
此时检查 `src/app.py` 已经恢复成 `print("v1")`，`.env` 里的真实密钥全程未被触碰。

以后快照攒多了，随时清理旧记录（待恢复的 `pending` 快照永远不会被误删）：
```bash
agentcage prune --keep 10
```

---

## 实验 5：保存项目默认配置（`.agentcage.toml`）与接入 `pre-commit`

不想每次运行都敲一长串参数，在项目根目录执行一次：
```bash
agentcage init
```

按需修改生成的 `.agentcage.toml`：
```toml
image = "python:3.12-slim"
allow_net = false
memory = "512m"
cpus = "1.5"
pids_limit = 128
timeout = 120

pass_env = ["OPENAI_API_KEY"]
allow_write = ["src/**", "tests/**"]
extra_exclude = ["config/secrets.yaml", "*.p8"]
```

- 审阅配置后使用 `--trust-config`，才能启用其中的执行设置。命令行的 `--offline` 等显式设置优先，`--pass-env` 可为本次运行追加变量名。
- `extra_exclude` 自定义敏感文件规则会同时作用于 `agentcage run` 和 `agentcage audit`。

### 接入 `pre-commit` 或 GitHub Actions

在项目的 `.pre-commit-config.yaml` 中加入：
```yaml
repos:
  - repo: https://github.com/DcP1ace/agentcage
    rev: v0.3.0
    hooks:
      - id: agentcage-audit
```

或在 GitHub Actions 工作流里加一步门禁：
```yaml
- name: Secret hygiene check
  run: |
    pip install agentcage-cli
    agentcage audit --strict --fail-under 90 .
```

如果某行测试夹具代码本身包含模拟 Key，在行尾加 `# agentcage: ignore`（或 `// agentcage: ignore`）即可跳过误报。

---

## 常见踩坑 FAQ

1. **为什么安装名是 `agentcage-cli`，命令却是 `agentcage`？**  
   PyPI 上的 `agentcage` 已被其他项目占用，所以分发包取名 `agentcage-cli`，装好后终端直接敲短命令 `agentcage`。
2. **Windows 上 `agentcage doctor` 提示 Docker 不是 Linux 容器模式怎么办？**  
   右键系统托盘的 Docker 图标 → 点 **Switch to Linux containers...**，切换完再跑 `agentcage doctor`。
3. **什么时候需要加 `--shell`，什么时候不需要？**  
   默认 `--` 后的每个参数会原样传进容器（例如 `agentcage run -- python3 "my script.py"`）；只有用到 `&&`、管道 `|` 或重定向 `>` 这类 shell 语法时才加 `--shell`，并在 `--` 后传入一整段加引号的表达式。
4. **为什么 `agentcage undo` 提示文件冲突并拒绝覆盖？**  
   如果你在写回快照后又手动编辑了同一个文件，`undo` 会通过哈希比对发现新改动并主动停下，防止误把你后来手写的代码覆盖掉。
