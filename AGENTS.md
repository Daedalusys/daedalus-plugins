# daedalus-plugins — Knowledge Base

**Generated:** 2026-09-21(2026-10-21 校正 cap 清单与发布链)
**Repo:** `github.com/Daedalusys/daedalus-plugins/<cap>` (14 子模块 monorepo)
**Siblings:** `../daedalus-core/` (Daedalusys, runtime + image), `../daedalus-sdk/` (11 安全核心包)

## OVERVIEW
Daedalus 插件仓根 = 四层结构中的**插件层**。14 个 Go 能力插件
(`fs` / `shell` / `pkg` / `sysinfo` / `service` / `blueprint` 为 6 个官方出厂件,
`tx` 为事务写通道,`dupe` / `diskclean` / `organize` / `trace` / `proc` / `osstate` / `snapshot` 为观测与清理型,均 `runtime=native`)
的 monorepo,独立仓根。**copilot 插件**(Deno) 留主仓 `../daedalus-core/plugin/copilot/`,**不在此仓**。

每个插件一个子目录、内含 `daedalus.plugin.json` (manifest) + `cmd/` (Go 源码) +
`bin/` (构建产物,`just plugin-pack` 拷入,**不入库**)。各插件**独立 `go.mod`**
(`module github.com/Daedalusys/daedalus-plugins/<cap>`),经
`replace github.com/Daedalusys/daedalus-sdk => ../daedalus-sdk` 引用 SDK —— 该路径
是**插件仓 CI 形状**(Actions 不许 checkout 逃出 `GITHUB_WORKSPACE`,SDK 检出到
`daedalus-plugins/daedalus-sdk`);三仓平级的本地布局下此路径不存在,由主仓
`../daedalus-core/go.work` 的版本限定 replace 覆盖,勿改 `go.mod`。仓根 `go.work` 聚合各插件模块。

## STRUCTURE
```
daedalus-plugins/
├── go.work                          # 聚合 14 个插件模块 (use .)
├── fs/                              # daedalus.fs  - 路径作用域文件读写
│   ├── daedalus.plugin.json
│   ├── cmd/daedalus-fs/             # Go 源码 (go-sdk stdio MCP 服务器)
│   ├── bin/daedalus-fs              # 构建产物 (just plugin-pack 拷入;不入库)
│   ├── go.mod                       # module github.com/Daedalusys/daedalus-plugins/fs
│   ├── go.sum
│   └── i18n/                        # locale 文件 (如有)
├── shell/                           # daedalus.shell - 15 命令白名单
├── pkg/                             # daedalus.pkg - dnf/rpm 只读查询
├── sysinfo/                         # daedalus.sysinfo - OS/hardware/network
├── service/                         # daedalus.service - systemd 单元只读观测
└── blueprint/                       # daedalus.blueprint - 6 配置蓝图
    └── blueprints/                  # ★ 数据目录 (6 蓝图 × 5 文件; //go:embed 源)
        ├── nginx-vhost/
        ├── nginx-reverse-proxy/
        ├── postgres-db/
        ├── postgres-user/
        ├── redis-acl/
        └── haproxy-backend/
        # 每目录: manifest.json + schema.json + template.tmpl +
        #         post_check.sh + README.md
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| fs 路径读写实现 | `fs/cmd/daedalus-fs/` | 调 `daedalus-sdk/pathguard` |
| shell 命令白名单实现 | `shell/cmd/daedalus-shell/` | 调 `daedalus-sdk/shellpolicy`;15 命令 / 4 bin 目录 |
| pkg 包查询实现 | `pkg/cmd/daedalus-pkg/` | 调 `daedalus-sdk/pkgquery`;声明 `resources[].kind=package` |
| sysinfo 系统探测 | `sysinfo/cmd/daedalus-sysinfo/` | 调 `daedalus-sdk/sysinfo` |
| service 只读观测 | `service/cmd/daedalus-service/` | 调 `daedalus-sdk/{objectmodel,state,dirs}`;状态变更走 `daedalus-tx` |
| 蓝图渲染 + 应用 | `blueprint/cmd/daedalus-blueprint/` | 调 `daedalus-sdk/blueprint` + `shellpolicy` post_check 钩子 |
| 蓝图数据(参数化模板) | `blueprint/blueprints/<id>/` | `//go:embed` 源;主仓 `just blueprint-embed` rsync 到 `cmd/.../blueprints/` |
| 插件 manifest schema | `*/daedalus.plugin.json` | id/type/runtime/executable/tools/resources/permissions/i18n |
| 跨仓 SDK 引用 | 各插件 `go.mod` 的 `replace` | `=> ../daedalus-sdk`(CI 形状);本地平级布局由主仓 `go.work` 的 v0.0.0 与零伪版本两行 replace 覆盖 |

## 插件索引

| 插件 | id | MCP 工具 | 依赖 SDK 包 | 实际能力(不是……) |
|------|----|----------|-------------|--------------------|
| `fs/` | `daedalus.fs` | `read_file` / `write_file` / `list_dir` / `move_file` | `pathguard` | 路径作用域文件读写 — **不是**文件系统本身 |
| `shell/` | `daedalus.shell` | `shell_exec` | `shellpolicy` | 受控命令执行 (15 命令白名单沙箱) — **不是** shell 解释器 |
| `pkg/` | `daedalus.pkg` | `dnf_query` / `dnf_list_installed` | `pkgquery` | dnf/rpm 只读包查询 — **不是**包管理器 |
| `sysinfo/` | `daedalus.sysinfo` | `os_release` / `hardware_info` / `network_status` | `sysinfo` | OS/hardware/network 只读探测 |
| `service/` | `daedalus.service` | `service.query` / `service.list` | `objectmodel`、`state`、`dirs` | systemd 单元只读观测 — **不是** systemd 服务,也不改服务状态(走 `daedalus-tx`) |
| `blueprint/` | `daedalus.blueprint` | `blueprint_list` / `blueprint_inspect` / `blueprint_render` / `blueprint_apply` / `blueprint_status` / `blueprint_remove` | `blueprint`、`shellpolicy` (post_check 钩子) | 6 参数化配置蓝图 (nginx/postgres/redis/haproxy) 渲染/应用 |
| `dupe/` | `daedalus.dupe` | `scan_large` / `scan_dupes` | `pathguard` | 大文件 + 重复文件只读扫描 (L0) — **不是** 删除工具(删除走 `daedalus.diskclean`) |
| `diskclean/` | `daedalus.diskclean` | `disk_scan` / `disk_estimate` / `disk_explain` / `disk_clean` | `confirmation`, `pathguard` | 磁盘清理(扫描 + 显式 confirm_token + 走 daedalus-tx `disk.clean` 适配器;`pathguard.ValidateWritePath` 二档) — **不是** 系统级包管理(包变更走 `daedalus-tx` `package.set`) |
| `organize/` | `daedalus.organize` | `organize_plan` / `organize_preview` / `organize_apply` | `confirmation`, `pathguard`, `policy` | 按规则文件整理(by_type/by_date/by_size/by_ext):plan 生成 confirm_token + 冲突列表,preview 解析 rename/skip/abort,apply 经 daedalus-tx `organize.move` 适配器事务性 os.Rename — **不是** 任意目录重排(白名单 `pathguard.ValidateWritePath` 二档),也不是删除(删除走 `daedalus.diskclean`) |
| `trace/` | `daedalus.trace` | `trace_session` / `trace_tool` / `trace_tx` / `trace_summary` | `audit` | audit.jsonl 哈希链回放只读视图 (L0, 游标分页) — **不是** 重放执行(那是 030 workflow),也不做链完整性校验(`daedalus-audit verify`) |
| `proc/` | `daedalus.proc` | `proc_list` / `proc_tree` / `proc_fds` / `proc_listen` / `proc_cgroup` | —(直读 `/proc`) | 进程/fd/监听端口/cgroup 只读侦察 (L0, 零 exec) — **不是** 进程控制(kill/signal/renice 走 `daedalus-tx`) |
| `osstate/` | `daedalus.osstate` | `os_state` / `filesystem_info` | `sysinfo` | OS 身份(发行版/包管理器/init)与挂载点事实,只读,零 exec — **不是** 包管理器,也不改系统状态 |
| `snapshot/` | `daedalus.snapshot` | `snapshot_backends` / `snapshot_list` | —(仅 `audit`) | 快照后端是否就位 + 快照列举,只读 — **不是** 快照工具,不创建/不删除/不回滚 |
| `tx/` | `daedalus.tx` | `tx_preview` / `tx_apply` / `tx_status` / `tx_list` / `tx_pending` / `tx_grants` / `tx_rollback` | `autonomy`、`policy`、`audit`、`grant`、`pending` | 事务写通道(MCP 侧唯一写面):`tx_apply` 接 `service.set`/`task.set`/`container.set` 三种 kind;task/container 事务的 `tx_rollback` 一律按 kind 整笔拒绝(与档位无关),须由人执行 `daedalus-tx rollback <tx-id>` — **不是** 事务引擎本身(引擎在 core 仓 `cmd/daedalus-tx`) |

## 命名语义 (目录名 ≠ 系统组件,是"能力提供者")

每个插件**两个名字**,职责不同、互不替代:

| 标识符 | 例子 | 性质 | 用途 |
|--------|------|------|------|
| **目录名 / id** | `shell/`、`daedalus.shell` | **稳定、机器可解析** | systemd 单元、CI、import 路径、copilot 硬编码引用 — **改动即破坏全链路** |
| **`name` 字段** | `Daedalus Command Execution` | **人类可读、可自由演进** | `daedalus-host list` / `inspect` 展示 — 只影响展示层 |

**约定**: 目录名与 id 永不改;`name` 按"XX 能力"语义命名。

## CONVENTIONS
- **注释语言(强制)**: 本仓全部 `.go` / `daedalus.plugin.json` 注释字段 / `template.tmpl` / `*.sh` 注释**必须英文**。标识符 / 字符串字面量 / JSON 键 / HTTP 头保留英文。注释按同一把尺子取舍:
  - **该留**: why(为什么这么做 / 为什么不能那么做)、证据型 why(实测日期、run id、issue 号、错误原文)、不变量(invariant)。
  - **该删**: 只写 what(复述代码本身)、现状陈述(描述"现在是什么",会随时间腐烂)、进度痕迹(计划编号 / 轮次 / 阶段)、精确行号引用(`foo.go:123`)、与代码矛盾或与相邻文件重复的注释。
  - **注释门禁**: 由 `daedalus-core` 仓的 `tests/ci/comment-language.sh` 统一守四仓(扫 `.go`/`.sh`/`.ts`/`.yml` 的注释行)。允许清单已清零(`BASELINE_MAX=0`),四仓任一处出现中文注释即红;heredoc 体、跨行引号字符串与字符串字面量里的文本不算注释,不受约束。
- **插件布局统一**: 每个 `<cap>/` = `daedalus.plugin.json` + `cmd/daedalus-<cap>/` + `bin/daedalus-<cap>` + `go.mod` + `go.sum` (+ 可选 `i18n/`,`blueprint/` 独有 `blueprints/`)。
- **独立 go.mod**: 每插件 `module github.com/Daedalusys/daedalus-plugins/<cap>`,**不聚合到根模块**;跨插件共享代码 → 提 SDK,不要在本仓共享子包。
- **跨仓 dev 桥**: 各插件 `go.work.example` (`use ( . ../../daedalus-sdk )`) 是单仓 clone 兜底;三仓平级 clone 时以主仓 `../daedalus-core/go.work` 为准 — 它 `use` 全部 cap 并对 SDK 的各 require 版本各钉一行 replace,workspace 级 replace 覆盖模块级,因此本地无需符号链接桥。
- **tx 插件的档位与危险名单**: 档位由 `autonomy` 判定(出厂预设 + 档位表 + 危险名单)。`systemd:user:start:*` 与 `podman:start:*` 是 auto(降档条件 = action=start + 已启用 + 未运行 + 属性已知),`podman:stop:*` 仍 confirm;观测查不到 ⇒ 属性未知 ⇒ human 档 —— task/container **不再恒 human**。危险名单两个维度:`high_risk_services` 平铺(对所有 kind 生效,`sshd` 仍否掉 `sshd.timer`),`high_risk_tasks` / `high_risk_containers` 按 kind 生效(`Attributes.Kind` + `Config.DenyNamesByKind`,timer 名不牵连 service、容器名不牵连 timer)。
- **release 即供料口**: 本仓经 `.github/workflows/release.yml` 发布 GitHub release(14 个 `daedalus.<cap>.plugin.zip`),主仓 CI 构建镜像时用 `gh release download` 取 **latest**。因此 release 是链路的一环,不是可跳过的可选步骤;`bin/` 与 zip 都不入库。
- **Blueprint 数据单一事实源**: `blueprint/blueprints/<id>/` 是唯一权威;主仓 `just blueprint-embed` rsync 到 `cmd/daedalus-blueprint/blueprints/` 供 `//go:embed`,**复制产物不入库**。
- **manifest `resources`**: `service` 和 `pkg` 两个插件声明 `resources[]` (`kind=service` / `kind=package`),其余 12 个不写。`name="*"` 匹配所有资源。
- **i18n**: locale 文件在 `<cap>/i18n/<locale>.json` (POSIX 下划线命名);manifest 声明 `"i18n": ["en_US", "zh_CN"]` 数组,en_US 必定位兜底。
- **禁止注释引用计划编号**: `todo N` / `决策 N` / `oracle review` / `round-N` 等进度信息写 commit message 或 `.omo/plans/`,不进源码注释。
- **注释只写 why,不写 what**: 代码可自解释处不加注释。
- **单文件注释密度软上限 ~15%**: 后续可接 CI 门禁。
- **跨仓/跨语言对齐注释不写精确行号**: `py:43-53` 这类行号会腐烂,只写行为语义。
- **文件头 ≤8 行**: 一句 what + 关键 invariant + 指回 README/AGENTS 的链接。

## 跨仓 release 流程

发布出口分两段:本仓 GitHub release 供料,主仓镜像构建消费。release zip 是主仓 CI 构建镜像的唯一插件来源。

1. **改插件源码**(本仓 `<cap>/cmd/` 或 manifest) → 逐 cap 独立模块自检 `cd <cap> && go build ./cmd/... && go test ./...`(仓根无 go.mod,根目录 `go build ./...` 在 workspace 形态下不可用);
2. **SDK 变更联动**: 插件依赖的 SDK 包改动在 `../daedalus-sdk/` 独立演进。14 个 cap 的 `go.mod` 必须 require **同一个** SDK 版本(当前 v0.10.0),该版本同时写在 `test.yml` / `release.yml` 的 `env.SDK_VERSION`,并作为 checkout 的 tag(`ref: v${{ env.SDK_VERSION }}`);两处不一致会被「SDK 版本一致性门禁」当场拒。抬 SDK 版本 = 一次本仓发版;
3. **发 release**: push `v*` tag,或 `gh workflow run release.yml -f tag=vX.Y.Z` → `release.yml` 逐 cap `go build` 并用 `daedalus-plugin-pack` 打 14 个 `daedalus.<cap>.plugin.zip`(注入逐条目 sha256 + manifest 规范化自摘要),再 `gh release create/upload` 发布;

   **第三条边(打包器 + 工具链)**: zip 里装的是 Go 二进制,「同一 tag 重新构建出同字节」
   要求打包器与工具链都不浮动。打包器取自 core 仓 `cmd/daedalus-plugin-pack`,钉 **commit**
   (`env.PACKER_CORE_SHA`,40 位 SHA,不钉分支也不钉 tag);Go 工具链钉**精确版本**
   (`env.GO_VERSION = 1.26.0`,与各 sub-module `go.mod` 的 `go` 指令一致),`go build` 一律带
   `-trimpath -buildvcs=false` —— 检出目录路径与 `vcs.revision` / `vcs.modified` 都不得进二进制。
   三者齐了,同 tag 重建出的 zip 字节一致;release 资产含 `SHA256SUMS.txt`,notes 记下打包器 SHA
   与 Go 版本,所以「字节变了」可被发现。抬打包器 = 改 `PACKER_CORE_SHA` + 重新发版
   (一次显式的跨仓变更)。这条边只住本仓 `release.yml`;主仓 `files/scripts/cross-repo-pins.env`
   只钉 SDK 与 plugins 两条边,不重复钉。

4. **主仓取料**: 主仓 CI build job 按**钉死的 tag**取料(`scripts/fetch-plugins.sh:PLUGINS_VERSION` ↔ `build.yml` 的 `--tag`),再通配解包全部 zip 到 `files/system/opt/daedalus/plugins/<id>`(解压即 `-verify --keep`,checksum 不符 fail-closed)。本机离线腿是主仓 `just plugin-pack`(构建 Go 二进制 → 同步 `<cap>/bin/` → 打 zip → 解压安装态)与 `just fetch-plugins --local-zip-dir`;注意 `scripts/fetch-plugins.sh` 的解包腿已与 CI 通配腿同源(同样通配 release 里的全部 `*.plugin.zip`,名单的唯一事实源是 release 资产集)。**取料不再取 latest** —— 主仓升插件版本是一次显式的 pin 变更,不是"自动跟最新";

   **门禁**: `test.yml` 的 `release-sync` job 会在 main 领先 latest release 时变红。
   判据是 git 祖先关系 `main ⊆ release.targetCommitish`,不是时间戳。所以改动插件源码
   合并后**必须发版**,否则 CI 红;这也解释了为什么"修复合了但实机门禁还在 FAIL"——
   镜像取的是 release 资产,不是 main 源码。
5. **构建期自校验**: `76-daedalus-plugin-gen.sh`(主仓)从 manifest + policy.toml 渲染 systemd ExecStart,交叉核对 `tools` 与二进制 stdio `tools/list`、`resources[].kind` ⊆ `[objectmodel].enabled_kinds`,漂移即拒构建;
6. **镜像出口**: 主仓 `just build` (sync + podman build)。

**必须重新发版的改动**: 插件二进制内嵌 SDK `policy` 包的 struct 形状,而该包对 TOML 未知键 fail-closed(整份策略拒加载)。凡让主仓 `policy.toml` 新增键的 SDK / 主仓改动,都要在本仓发一次新 release —— 否则 latest zip 里的旧二进制会在 76 的 `tools/list` 握手处拒启动,镜像构建整体失败,且失败点看起来像"插件没应答"而非策略不兼容。**任何插件修复合并进 main 后都必须发版** —— 否则 `test.yml` 的 `release-sync` 门禁会红,主仓镜像也仍会取到旧二进制。

## ANTI-PATTERNS (THIS REPO)
- **NEVER** 改插件目录名 / manifest `id` — 被 systemd 单元 / copilot 硬编码锁定;改名即破坏全链路,只能改 `name` 显示字段。
- **NEVER** 手改 `bin/daedalus-*` 二进制 — `just plugin-pack` 重建产物,手改会被下次构建覆盖。
- **NEVER** 在本仓加跨插件共享 Go 子包 — 提 SDK,根模块独立是不变约束。
- **NEVER** `shell=True` / `bash -c` / `sh -c` — 直 argv exec 经 `daedalus-sdk/shellpolicy` 校验,无 shell 包装。
- **NEVER** 接受相对路径 / 空字节 / realpath 逃逸 — 必经 `daedalus-sdk/pathguard`。
- **NEVER** 在 `service` 插件内改 systemd 单元状态 — 状态变更一律经 `daedalus-tx` (`service.set`),绕行破坏审计链。
- **NEVER** 手改 `cmd/daedalus-blueprint/blueprints/` — 数据源是 `blueprint/blueprints/`,`just blueprint-embed` 复制,不入库。
- **NEVER** 在 manifest `resources[].kind` 加新 Kind 而不同步 `daedalus-sdk/objectmodel/` + `policy.toml` — `76-daedalus-plugin-gen.sh` 拒构建。
- **NEVER** 只改本仓源码就认为"发布完成" — 主仓取的是 latest release zip;不发版,改动就到不了镜像。
- **NEVER** 手工往 release 上传 zip — 由 `release.yml` 构建并打包,手传的产物无流水线溯源。

## COMMANDS
```bash
# 单插件构建/测试
cd fs && go build ./... && go test ./...
cd shell && go build ./... && go test ./...
cd blueprint && go build ./... && go test ./...

# 全仓构建/测试 (仓根不是模块,必须逐 cap 独立跑;与 CI test.yml 同款循环)
for cap in fs shell pkg sysinfo service blueprint dupe diskclean organize trace proc osstate snapshot tx; do
    (cd "$cap" && go build ./... && go test ./...)
done

# 单仓 clone(只有插件仓 + 平级的 SDK 仓):逐 cap 启用 go.work
# 仓根没有 go.work.example;cap 的 example 用 `use ../../daedalus-sdk`,故 SDK 必须与本仓平级
cd fs && cp go.work.example go.work   # 各 cap 独立可工作,用完 rm go.work

# 三仓平级 clone (推荐): 由 ../daedalus-core/go.work 桥接,无需本仓 go.work
# 仓名必须为 daedalus-core / daedalus-sdk / daedalus-plugins (与 go.work 路径对应)

# 打包 (主仓驱动,本仓只演进源码)
cd ../daedalus-core && just plugin-pack        # 构建 Go + 同步 bin/ + 打 zip + 解压安装态
cd ../daedalus-core && just blueprint-embed    # rsync blueprints/* → cmd/.../blueprints/ (//go:embed 源)

# 验证 manifest + checksums
daedalus-host -dir <unpacked-plugin-dir> verify daedalus.fs
```

## NOTES
- **跨仓契约钉子**: Go↔Deno 跨语言契约 (`tests/deno/shellpolicy_contract.test.ts` 在主仓) + 各仓漂移测试 (三点防漂移链) 是 SDK / Copilot / 插件三方同步的强制约束。
- **Blueprint 数据双源陷阱**: 源码侧 `blueprint/blueprints/` 与构建侧 `cmd/daedalus-blueprint/blueprints/` (//go:embed 目标) **同名目录**但职责不同 — 前者是单一事实源,后者是构建期复制产物(不入库);改蓝图**只改前者**,跑 `just blueprint-embed` 重生后者。
- **service 资源范围**: `service` 插件是**唯一**声明 `resources[].kind=service` 的官方插件,作用域 `name=*` 匹配所有 systemd 单元;新增资源 Kind 必经 `daedalus-sdk/objectmodel`。
- **本仓是供料仓,不是终端发布物**: 有版本 tag 与 GitHub release(`release.yml` 出 14 个 zip),但用户可见的发布物仍是主仓镜像;latest zip 一旦落后于主仓 `policy.toml`,镜像构建就会在 76 失败。
- 老仓 `Daedalusys/Daedalusys` 已于 2026-09-21 archived,历史 issue 保留可读;新 issue 一律开在本仓。