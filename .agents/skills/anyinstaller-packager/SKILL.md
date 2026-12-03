---
name: anyinstaller-packager
description: 构建、验证和排查 Anyinstaller AIP v1 单文件安装器时使用，尤其是整理 build 输入、选择签名模式和解释 packager.exe 报错；不用于发布 Release，也不默认驱动 GUI。
---

# Anyinstaller Packager

以 `packager.exe` 的校验结果为准，不要自行复制或绕开它的 AIP 校验逻辑。目标是生成了一个可直接分发的单文件 `foo.exe`，并明确报告输出路径、SHA-256 和签名模式。

## 工作流

1. 定位打包器。优先使用 PATH 中的 `packager.exe`；在 Anyinstaller 工作区中通常为 `packager/target/release/packager.exe`。只有需要重新编译时才执行 `cargo build --release`。
2. 检查 `build` 输入目录。必须有 `stub.exe`、`client.exe`、`backend.exe`、`config.toml` 和 `payload.zip`；`assets/` 可选。
3. 确认 `config.toml` 是 UTF-8 无 BOM，包含 `protocol = 1`、`name` 和完整的 `[defaults]`。`icon` 省略时会使用 Anyinstaller 内置图标。
4. 判断签名模式，只选择一种：
   - 本机测试或无证书：`--unsigned`，并说明公开发布不推荐。
   - PFX：同时提供 `--pfx` 和 `--pfx-password-env`；不要读取、打印或回显密码。
   - 当前用户证书存储：提供 40 位 SHA-1 `--thumbprint`。
5. 运行 `packager build`。输出已存在时不要默认加 `--force`；先换输出名，或在用户明确要求覆盖后使用。
6. 构建成功后核对输出文件、SHA-256 和签名状态。未要求测试安装时，不要自动运行安装器。

## 非显然规则

- `assets/` 是可选资源目录。Rune 单文件客户端，例如当前 `voidclient`，不需要 `assets/`；不要在构建时强制要求它。
- `payload.zip` 至少要有一个文件，只能使用 store/deflate，不能加密，不能包含符号链接或路径穿越。
- 安装快捷方式的目标来自 payload 中的 EXE。多个 EXE 时，让一个根目录 EXE 的主文件名与 `config.name`（Windows 文件名清理后）唯一匹配，或保证根目录只有一个 EXE；否则 backend 会拒绝安装。
- `stub.exe` 必须没有现成的 Authenticode 证书表；签名针对最终生成的安装器，而不是输入 stub。
- `config.toml` 中的图片源路径可以是本机路径；打包器会把资源嵌入并重写为包内相对路径。不要手工把本机绝对路径留在最终配置里。
- 升级包必须设置稳定的 `appId` 和单调递增的 `versionCode`；默认拒绝降级，只有 `[upgrade] allowDowngrade = true` 才允许。
- backend 会在安装根目录写入 `.aip-install.toml`；payload 不得包含该保留路径。升级保留非托管文件，但不要承诺自动清理旧版本遗留文件。
- 新 client 的 `queryInstallState` / `installState` 只是预展示；必须以 `startInstall` 时 backend 重算的结果和 `installFinished` 为准。
- 打包器会在写入后重新打开、校验哈希、清单和资源引用。不要用“文件已生成”代替“构建成功”。
- 最终发布目录只应保留安装器文件；运行依赖必须已嵌入。

## 安全边界

- 不在命令行中放置 PFX 密码、令牌或其他秘密。
- 不执行 payload、不启动安装器、不修改用户安装目录，除非用户明确要求进行一次测试。
- 不为了让命令通过而删除文件、跳过校验或关闭签名验证。

## 详细参考

需要完整目录契约、命令示例、签名参数矩阵或常见报错处理时，阅读 [packager-reference.md](references/packager-reference.md)。