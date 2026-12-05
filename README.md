# AI Quant OS — V4.5 Empirical Research Core

> **当前定位**：离线合成研究、防自欺统计验证与硬风控审计框架（*synthetic research only*）。  
> **安全边界**：不接入实盘券商、不启用下单、不提交任何凭证或 API 密钥。

## 分支与版本说明

| 分支 | 用途 |
|---|---|
| `main` | 原始主分支（仅保留初始化 README） |
| `dev/v4.4-deterministic-core` | V4.4 确定性量化核心 |
| `dev/v4.5-empirical-research` | V4.5 最新研发分支（R01~R05 + Mac ARM64 部署工具） |
| `dev/v4.5-mac-hardening` | 基于 V4.5 的 macOS ARM64 兼容与可测试性加固分支 |

详细里程碑文档见：[V44.md](V44.md)、[E05-README.md](E05-README.md)、[R04-README.md](R04-README.md)、[R05-README.md](R05-README.md)、[DEPLOY-README.md](DEPLOY-README.md)。

## 核心模块导览

- **启动门禁与复现基础**：`gate.py`、`replay.py`、`evidence_core.py`、`trusted_tools.py`
- **时点数据与防前视（PIT）**：`pit.py`、`data_lake.py`、`rc2_data.py`
- **滚动验证与多重检验校正**：`walk_forward.py`（Purge / Embargo + Exact Sign Test + Holm 校正）、`experiment_engine.py`
- **硬风控与不可逆熔断**：`hard_risk.py`（13 类下单前预检 + SQLite 触发器单向 `KillSwitch`）、`rc2_risk.py`
- **研究溯源、签名与发布完整性**：`h1.py`~`h4.py`、`rc2_research.py`、`rc2_fair.py`、`rc2_release.py`、`deploy_vm.py`、`deploy_trust.py`

## macOS (Apple Silicon) 本地运行与测试

### 1. 环境前置
- 原生 ARM64 Python 3（纯标准库，无第三方 Python 依赖）
- 支持 Ed25519 的 OpenSSL（macOS 自带的 `/usr/bin/openssl` 为 LibreSSL，不支持 Ed25519；需安装 Homebrew OpenSSL，如 `brew install openssl`）。`trusted_tools.py` 会按固定受信任白名单路径解析并做权限与 Ed25519 能力探针，不读取 `PATH` 或环境变量覆盖。

### 2. 生成历史基线产物 `E05-run/`（首次克隆后执行一次）
`test_rc2_research.py` 需要核对本地 `E05-run/` 中的复现产物（已被 `.gitignore` 忽略）：
```bash
python3 -B research_rc1.py --output E05-run
```

### 3. 运行全量单元测试
```bash
python3 -B -m unittest
```
- **macOS 本地预期结果**：`Ran 1363 tests ... OK (skipped=140)`（0 failures, 0 errors）。
- **关于 skipped（140 项）**：其中包含依赖 Linux `root` 权限 `chroot + uid drop + seccomp` 进程隔离（`H1` / `model_gateway` / `rc2_fair`）以及 macOS sandbox 的测试。在非 Linux / 非 root 环境下，生产代码依然保持 fail-closed（拒绝执行并抛出 `ISOLATION_UNAVAILABLE`），测试层通过 `@requires_linux_isolation` 显式跳过，不做虚假通过。完整 Linux 隔离验收请在独立离线 Linux ARM64 VM 中按 [DEPLOY-README.md](DEPLOY-README.md) 执行。

## Mac 加固变更摘要（`dev/v4.5-mac-hardening`）

1. **受信任 OpenSSL 跨平台解析（`trusted_tools.py` + `test_trusted_tools.py`）**：替换 10 个模块中硬编码的 `/usr/bin/openssl`，采用固定路径白名单 + 文件/父目录权限校验 + Ed25519 实测探针，解决 macOS LibreSSL 报错，同时保持 fail-closed 安全约束。
2. **修复路径别名检测（`deploy_vm.py` + `test_deploy.py`）**：`path_arg()` 改用 `Path.resolve(strict=False)`，解决 macOS `/var` → `/private/var` 符号链接导致的别名误判与路径冲突漏检，并新增 `test_symlinked_parent_alias` 回归测试。
3. **明确 Linux 隔离测试边界**：新增 `requires_linux_isolation` 装饰器标注 4 个需要 Linux root 隔离的测试文件，区分“本机可验证逻辑”与“Linux 隔离环境验收”。
4. **复现基线说明与 `.gitignore`**：将 `E05-run/` 加入 `.gitignore` 防止误提交大体积产物，并补齐首次运行说明。
