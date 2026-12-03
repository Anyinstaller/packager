# Anyinstaller Packager Skill 安装指南

本仓库包含仓库级 Codex Skill：

```text
.agents/skills/anyinstaller-packager/
├─ SKILL.md
├─ agents/openai.yaml
└─ references/packager-reference.md
```

支持两种安装方式：

- **仓库级安装（推荐给贡献者）**：打开本仓库时由 Codex 自动发现。
- **全局安装**：把 Skill 安装到 Codex 全局技能目录，在其他仓库中也能调用。

## 前置要求

- Codex 客户端或支持 Codex Skill 的环境
- Git
- Windows 使用 PowerShell 7+
- Packager 本身只在 Windows 10/11 上运行

## 方式一：仓库级安装

克隆并打开仓库：

```powershell
git clone https://github.com/Anyinstaller/packager.git
cd packager
```

在 Codex 中打开 `packager` 仓库。Codex 会从 `.agents/skills/` 发现 Skill。

在对话中调用：

```text
$anyinstaller-packager
```

仓库级安装不会修改全局 Codex 配置，适合开发 Packager 或审查 Skill。

## 方式二：全局安装

### Windows PowerShell

先确定 Codex 技能目录：

```powershell
$skillsRoot = if ($env:CODEX_HOME) {
    Join-Path $env:CODEX_HOME "skills"
} else {
    Join-Path $HOME ".codex/skills"
}
```

克隆 Packager 仓库：

```powershell
$repoRoot = Join-Path $HOME "src/packager"
if (Test-Path -LiteralPath $repoRoot) {
    git -C $repoRoot pull --ff-only
} else {
    git clone https://github.com/Anyinstaller/packager.git $repoRoot
}
```

安装或更新 Skill：

```powershell
$source = Join-Path $repoRoot ".agents/skills/anyinstaller-packager"
$target = Join-Path $skillsRoot "anyinstaller-packager"
New-Item -ItemType Directory -Path $target -Force | Out-Null
Copy-Item -Path (Join-Path $source "*") -Destination $target -Recurse -Force
```

复制内容而不是复制父目录，避免已有安装时生成嵌套目录：

```text
错误：...\skills\anyinstaller-packager\anyinstaller-packager\SKILL.md
正确：...\skills\anyinstaller-packager\SKILL.md
```

### macOS / Linux

```bash
git clone https://github.com/Anyinstaller/packager.git ~/src/packager
skills_root="${CODEX_HOME:-$HOME/.codex}/skills"
mkdir -p "$skills_root/anyinstaller-packager"
cp -R ~/src/packager/.agents/skills/anyinstaller-packager/. \
  "$skills_root/anyinstaller-packager/"
```

## 验证安装

确认关键文件存在：

```powershell
Get-ChildItem -Recurse -File $target
Get-Content -Encoding utf8 (Join-Path $target "SKILL.md") -TotalCount 8
```

应至少看到：

```text
SKILL.md
agents/openai.yaml
references/packager-reference.md
```

使用官方 Skill 校验器时，需要临时提供 PyYAML：

```powershell
$env:PYTHONUTF8 = "1"
uv run --with pyyaml python `
  "$HOME/.codex/skills/.system/skill-creator/scripts/quick_validate.py" `
  $target
```

期望输出：

```text
Skill is valid!
```

## 调用

在 Codex 对话中输入：

```text
使用 $anyinstaller-packager 帮我检查 build 输入并生成安装器。
```

该 Skill 会引导 AI：

- 定位或构建 `packager.exe`
- 校验 `config.toml`、`payload.zip` 和构建目录
- 选择 `--unsigned`、PFX 或证书指纹签名模式
- 保护 PFX 密码等秘密
- 处理 `.aip-install.toml`、`appId`、`versionCode` 和升级策略
- 避免擅自覆盖输出或运行安装器
- 构建后校验 SHA-256 与 Authenticode 状态

## 更新

```powershell
$repoRoot = Join-Path $HOME "src/packager"
git -C $repoRoot pull --ff-only
$source = Join-Path $repoRoot ".agents/skills/anyinstaller-packager"
$target = Join-Path $skillsRoot "anyinstaller-packager"
Copy-Item -Path (Join-Path $source "*") -Destination $target -Recurse -Force
```

更新后建议新建对话，让 Codex 重新加载 Skill 元数据。

## 故障排查

### Codex 找不到 Skill

检查：

1. 目录名必须严格为 `anyinstaller-packager`。
2. `SKILL.md` 必须直接位于该目录下。
3. `SKILL.md` frontmatter 必须包含 `name` 和 `description`。
4. 自定义 `CODEX_HOME` 时，应安装到 `$CODEX_HOME/skills`。
5. 重新打开 Codex 或新建对话。

### 出现重复嵌套目录

删除错误嵌套目录后重新按“复制目录内容”的命令安装。该操作会删除文件，应先确认目标路径。

### 更新后行为仍是旧版本

对比仓库与全局副本哈希：

```powershell
Get-FileHash `
  (Join-Path $source "SKILL.md"), `
  (Join-Path $target "SKILL.md") `
  -Algorithm SHA256
```

哈希应一致，然后新建 Codex 对话。

## 安全说明

- Skill 是给 AI 的工程指令，不包含 Packager 二进制。
- 使用前应审查 `SKILL.md` 和 `references/packager-reference.md`。
- Packager 的签名、路径、ZIP 和安装安全规则仍以程序校验为准。
- 不要把 PFX、密码、令牌或私钥复制到 Skill 目录。