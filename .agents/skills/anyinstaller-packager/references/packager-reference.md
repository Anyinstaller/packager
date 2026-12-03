# Anyinstaller Packager 参考

## 输入目录契约

```text
build\
├─ stub.exe
├─ client.exe
├─ backend.exe
├─ config.toml
├─ payload.zip
└─ assets\            # 可选，递归内嵌
```

`.exe` 必须是普通 PE 文件。`config.toml` 必须为 UTF-8 无 BOM。`payload.zip` 是安装载荷；它不是最终安装器，也不能为空。

`assets\` 仅用于客户端确实需要的外部运行时资源。单文件客户端应省略该目录，packager 不应因此失败。

## 最小 config.toml

```toml
protocol = 1
name = "Example App"
appId = "com.example.app"
version = "1.0.0"
versionCode = 10000
background = "acrylic"

[upgrade]
allowDowngrade = false

[defaults]
installLocation = '%LocalAppData%\Programs\Example App'
createStartMenuFolder = true
createDesktopShortcut = true
```

可选字段：

- `icon`：本机图片路径或构建目录相对路径；省略时使用内置 Anyinstaller 图标。
- `background`：图片路径、`acrylic`、`acrylicBlur`、`mica`、`windowsManaged`、`transparent` 或 `#RRGGBB`。

`name` 不参与默认安装路径计算；`installLocation` 必须单独给出。

升级元数据：

- `appId`：跨版本稳定的应用身份；省略时回退到 `name`。
- `version`：仅用于展示。
- `versionCode`：非负整数，唯一排序依据；更低值默认视为降级并拒绝。
- `[upgrade] allowDowngrade`：默认 `false`。
- `.aip-install.toml` 由 backend 在安装后生成；payload 必须拒绝该保留路径。

## 签名模式

| 场景 | 参数 | 说明 |
| --- | --- | --- |
| 本地测试 | `--unsigned` | 与 PFX/指纹互斥；公开发布不推荐 |
| PFX 文件 | `--pfx <file> --pfx-password-env <ENV>` | 密码只通过环境变量读取 |
| 证书存储 | `--thumbprint <SHA1>` | 当前用户证书存储中的 40 位 SHA-1 |
| 时间戳服务 | `--timestamp-url <URL>` | 默认 `http://timestamp.digicert.com` |
| 签名工具 | `--signtool <PATH>` | 未指定时自动查找 |

示例：

```powershell
# 本地测试
packager.exe build --build-dir build --output dist\App-Setup.exe --unsigned

# PFX；先由用户设置 AIP_PFX_PASSWORD，不要打印该变量
packager.exe build --build-dir build --output dist\App-Setup.exe `
  --pfx C:\keys\release.pfx --pfx-password-env AIP_PFX_PASSWORD

# 证书存储
packager.exe build --build-dir build --output dist\App-Setup.exe `
  --thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

已有输出文件时，`packager` 默认拒绝覆盖。确认用户希望替换后，才添加 `--force`。

## payload 与快捷方式目标

backend 从 payload 解压后的 EXE 中选择启动目标。匹配顺序：

1. 主文件名与 `config.name` 经 Windows 文件名清理后的值完全相同且唯一。
2. 仅有一个根目录 EXE。
3. payload 只有一个 EXE。
4. 否则报错。

因此，如果 payload 同时包含主程序和辅助 EXE，可把辅助 EXE 放入子目录，或让主程序文件名与 `config.name` 唯一匹配。

## 构建后的检查

```powershell
$output = "dist\App-Setup.exe"
Get-Item -LiteralPath $output | Select-Object FullName, Length, LastWriteTime
Get-FileHash -LiteralPath $output -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath $output | Select-Object Status, StatusMessage, SignerCertificate
```

期望结果：

- 输出是单个 `.exe`，不是目录，也不依赖同目录 sidecar 文件。
- unsigned 构建的签名状态为 `NotSigned`。
- 正式签名构建的签名状态应为 `Valid`。
- 记录 SHA-256 与 packager 输出的哈希一致。

## 常见失败

| 报错或现象 | 处理 |
| --- | --- |
| `config.toml must not start with a BOM` | 以 UTF-8 无 BOM 重写配置 |
| `unsupported AIP protocol number` | 使用 `protocol = 1` |
| `payload.zip` 为空或格式错误 | 重新生成非空、store/deflate 的安全 ZIP |
| `stub.exe already has an Authenticode certificate table` | 换用未签名 stub；签名最终安装器 |
| 找不到 payload 可执行文件 | 在 payload 中放入真正的 `.exe` |
| `multiple executables ... none uniquely matches` | 让主 EXE 文件名匹配 `config.name`，或整理目录结构 |
| `--pfx` 缺少密码环境变量 | 同时传入 `--pfx-password-env`，由用户设置变量 |
| `--unsigned` 与其他签名参数冲突 | 只保留一种签名模式 |
| 输出文件已存在 | 更换输出名，或经用户明确同意后使用 `--force` |
| 图片路径无效 | 使用存在且可解码的本地文件，或删除可选图片字段 |

## 边界

- 不复制 packager 的实现细节来替代实际构建。
- 不通过删除校验、修改脚本或强行覆盖来让失败“消失”。
- 不自动发布 Release、提交仓库或安装生成的软件；这些是独立操作。