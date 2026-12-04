# V4.5-RC2-DEPLOY — Mac ARM64 & trust infrastructure

基线 Git commit `a02d56ebf6b9e93a3df1228f6b66ffc9b807c745`；原 RC2 ZIP SHA-256 `79e267e88c3d35634066b29436d99e35d8b365885660ab69f8a95b94e02f9eaa`。全部功能仅用于离线合成研究。程序没有任何真实权限激活接口。**任何时候均 NO-GO。**

## 1. Mac 前置条件（必须由实际管理员检查）

- Apple Silicon，原生 ARM64 Python 3（非 Rosetta），普通用户，独立研究账户，受信任的 QEMU ARM64/HVF 安装及 ARM64 UEFI 固件。分别保存经过独立验证的 QEMU 可执行文件、固件、预安装 Linux ARM64 原始磁盘镜像和只读传输介质 SHA-256。不要用这个脚本自动下载或安装依赖。QEMU 的动态库和操作系统仍需单独供应链审计。
- 原始磁盘为可启动 raw 镜像（不是 qcow2 或 DMG），使用 ARM virt 兼容启动及 EFI 可移除介质回退路径、PL011 串口控制台、内置 Python 3 和 Linux `/usr/bin/openssl`（支持 Ed25519）、标准库 SQLite。此处不附带操作系统镜像或 QEMU。提前在隔离环境准备所有依赖；部署时不启用网络。
- 传输镜像只放经审核的公开文件：RC2 ZIP、分离发布签名信封、RC2 公钥及检查点、3个部署 Python 文件及工具清单。可在 Mac 上创建 ISO（例如 `hdiutil makehybrid -iso -joliet -o transfer.iso PUBLIC_INPUT_DIRECTORY`），独立核对镜像内容和摘要。禁止加入任何私钥、账户凭据、个人文件和真实行情。挂载到 guest 的只读块设备，例如识别正确设备后 `mount -t iso9660 -o ro /dev/vdb /mnt/transfer`，不要照抄未经实际确认的设备名。
- VM 固定 `-accel hvf -machine virt -cpu host -nodefaults -no-user-config -nic none -monitor none -display none -serial stdio`。只有 guest raw 和只读传输块设备，无共享目录、剪贴板、USB透传或虚拟网络；使用普通用户，绝不提升 Mac 主机权限。工具不检查第三方 hypervisor 或宿主机全部状态。实际 QEMU 参数参考 https://www.qemu.org/docs/master/system/invocation.html 和 https://www.qemu.org/docs/master/system/arm/virt.html ；必须结合安装版本验证，未在本轮实际 Mac 启动。

## 2. Mac 启动命令

先使用独立验证过的发布签名、公钥和清单验证部署工具。以下 `$...` 是须填写的本地变量；不把本地生成的摘要冒充可信来源。`VM_PINS` 为 JSON 文件，键严格为 `qemu`、`firmware`、`image`、`media`，值为各独立核对后的64字符 SHA-256。QEMU 文件使用解析后的真实普通文件路径，不传 symlink。所有路径父目录须由可信管理员控制；禁止逗号等 QEMU 选项分隔符。

```
python3 -B deploy_vm.py vm-prepare --work "$VM_DIR" --qemu "$QEMU_BIN" \
  --firmware "$ARM_UEFI" --image "$LINUX_RAW" --media "$TRANSFER_ISO" \
  --pins "$VM_PINS" --cpus 4 --memory 8192
shasum -a 256 "$VM_DIR/vm-plan.json"
# 人工审阅 vm-plan.json 中全部参数并独立保存摘要 PLAN_PIN
python3 -B deploy_vm.py vm-launch --work "$VM_DIR" --plan-pin "$PLAN_PIN"
```

准备时复制原始盘，不直接写原盘；启动时再次校验输入、命令、计划和初始盘。仅支持第一次启动；如果需要重启，使用新审阅的基线、新目录和新计划，禁止修改/删除锁绕过检查。异常退出的旧目录需隔离；不得用旧计划接受已经修改的盘。实际串口登录、guest UEFI 兼容、文件系统和 QEMU/HVF 均未在本轮运行。退出时使用 guest 自身正常关机。磁盘镜像必须预留足够空间（包括原盘完整复制、两套源码及研究日志）。

## 3. Guest 可复现实机验收

在新建专用 VM 内确认没有其他网络接口、没有共享文件系统，人工独立检查 Mac 侧 hypervisor 配置。只在该独立 guest 中使用既有 root 环境（H1 工作进程需要降权及 chroot）；不得在个人 Mac、通用服务器或带凭据容器上执行 root 研究测试。

把部署工具与清单放在已核对的只读目录。`TOOLKIT_PIN` 必须从独立保留的 `DEPLOY-toolkit-manifest.json` 摘要取得；在运行 Python 之前使用可信工具核对该清单和部署 Python 文件。`RC2_PINS` 为先前独立保留的 `R05-release-pins.json`，包括原 RC2 ZIP、签名信封和公钥摘要。

```
python3 -B deploy_vm.py status
python3 -B deploy_vm.py guest-accept --archive "$RC2_ZIP" \
  --envelope "$RC2_ENVELOPE" --key "$RC2_PUBLIC" --pins "$RC2_PINS" \
  --toolkit-manifest "$TOOLKIT_MANIFEST" --toolkit-manifest-pin "$TOOLKIT_PIN" \
  --output "$NEW_GUEST_LOCAL_OUTPUT"
```

验收严格要求 ARM64 Linux、UID0、仅 lo 和无已知共享挂载。先检查冻结原包摘要，再安全解包和验证原签名；执行原版1311项完整回归、R05 prepare/run/audit；最后在另一个源码副本运行42项新工具测试，避免改变原研究登记。报告记录实际版本、测试数、日志及 anchor SHA-256、工具清单摘要。命令失败会保留真实日志，不生成成功 `guest-report.json`；不能用旧目录重试。系统未实际执行时不生成成功报告。guest 自检不能证明无隐藏共享、宿主机安全、VM 真实隔离、宿主机身份、时钟可信或供应链可信。所有权限仍关闭。导出报告须经过独立审查，可通过串口导出少量摘要；大文件应采用另行评审的离线交换流程，切勿自动在日常 Mac 挂载不可信 guest 输出磁盘。

## 4. 离线见证参考服务及密钥托管

`deploy_trust.py` 是离线签名文件交换 CLI，**没有网络监听服务**。实际应部署在另一台独立管理的 Linux 机器；分别由两个管理员持有操作方与见证方密钥，研究 VM 不保管任一私钥。需要从独立可信来源验证此工具及依赖（同原 RC2 源码），并通过另外渠道交换两个公钥摘要。以下仅为参考命令；不要在同一台实际见证机上生成或保存两个角色私钥。`keygen` 生成新的 Ed25519 文件密钥，目录0700、私钥0600，不覆盖旧目录。文件密钥未进行硬件保护或应用层加密，实际需独立全盘加密、离线备份、双人控制、审计或 HSM 方案。真实密钥不得提交 GitHub、存入聊天或进入部署包。

```
# 各角色分别在自己的独立 Linux 管理机运行
python3 -B deploy_trust.py keygen --directory "$MY_KEY_DIRECTORY"
# 在两方已独立核验公钥后（所有命令的相同四个参数）
COMMON=(--operator "$OP_PUBLIC" --witness "$WIT_PUBLIC" --operator-pin "$OP_PIN" --witness-pin "$WIT_PIN")
python3 -B deploy_trust.py root "${COMMON[@]}"
# 独立保留 genesis_pin；见证方在新目录执行
python3 -B deploy_trust.py init "${COMMON[@]}" --directory "$STORE" --expected "$GENESIS_PIN"
# 操作方在独立机器人工审核证据文件、生成 subject.json（四个严格键见下），
# 每次使用新的64位十六进制 nonce（openssl rand -hex 32），SEQ从1开始
python3 -B deploy_trust.py request "${COMMON[@]}" --expected "$LATEST_HEAD" --seq "$SEQ" \
  --nonce "$NONCE" --subject "$SUBJECT" --key "$OP_PRIVATE" > request.json
# 见证方独立核对原始证据及签名请求，从自己的可信渠道读取LATEST_HEAD
python3 -B deploy_trust.py append "${COMMON[@]}" --directory "$STORE" --expected "$LATEST_HEAD" \
  --request request.json --key "$WIT_PRIVATE" > receipt.json
```

subject.json 仅允许 `archive_sha256`（固定 RC2 原包）、`guest_report_sha256`、`research_anchor_sha256`（anchor.json 文件 SHA-256）、`release_envelope_pin`（RC2 原签名信封的规范 JSON 摘要，而非信封文件字节 SHA-256）。见证者必须实际查看并校验这些材料；程序只签署摘要声明，不自动证明材料真实或 Mac 已验收。两个角色密钥 DER 必须不同。签名绑定序号、上个head、根摘要、nonce、subject 和全部关闭权限；重复 nonce、过期 head、签名篡改、错误角色或扩大权限均拒绝。每次新 head 必须另存至独立不可变存储并由双方复核，代码不宣称外部发布成功或可信时间。仅支持100条记录的参考实现；到达容量上限停止，不能重置。未实现真实 HSM、跨机 WORM、外部时间认证或自动换根；换根/密钥泄漏须停止，独立治理并审核保留 H4 多角色轮换机制，不允许无授权重置历史。

## 5. 灾难恢复

```
python3 -B deploy_trust.py audit "${COMMON[@]}" --directory "$STORE" --expected "$LATEST_HEAD"
python3 -B deploy_trust.py backup "${COMMON[@]}" --directory "$STORE" --expected "$LATEST_HEAD" --destination "$NEW_BACKUP"
python3 -B deploy_trust.py restore "${COMMON[@]}" --source "$NEW_BACKUP" --destination "$FRESH_STORE" --expected "$LATEST_HEAD"
```

备份包含公开签名链而非私钥，私钥备份另行独立管理。备份必须匹配最新独立 head；旧备份、伪造或缺失链拒绝。恢复只能写入新目录。追加事务使用 flock、临时文件 fsync、os.replace、目录 fsync；依赖本地可信文件系统、管理员、独立 head。进程异常退出可能在 rename 前遗留暂存文件，或在 rename 后尚未发布外部 head；后者必须冻结，不得回滚到旧 head 或擅自使用本地新 head。双方核验完整签名链、原请求及独立发布记录，再独立批准新的 head；本轮实测进程退出不是突然断电或底层硬件故障认证。若最新外部 head 已丢失、所有备份回滚、密钥遗失或私钥被盗，不得自行重置或继续。需独立人工处置。

## 6. 安全放行矩阵（任何检查都不自动激活真实权限）

本地可验证：RC2 原发布签名、固定命令构造、镜像摘要校验、文件权限、42项新增专项测试、角色签名与回滚/恢复探测。需实际 Mac ARM64 VM 运行 1311+42 测试及 R05 全链路；需独立操作员审核真实 hypervisor/guest/host canary，独立外部 witness 及 WORM 最新头、可信时间、密钥托管与轮换、故障恢复、供应链及第三方安全审计、可核实云端 CI。未实际验证的一律不得标记 PASS。没有真实模型、行情、券商、账户、交易、生产部署或真实盈利证据。
