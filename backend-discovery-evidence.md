# backend-discovery-evidence.md

> 主题：`wgctrl-go` 控制程序同时装配内核态与用户态 WireGuard 后端时，
> 后端构造、设备发现、配置分派的实际行为；“设备不存在”与“无权操作”
> 两类错误对回退链的不同影响；回复不完整时的成功判定边界；
> 以及一个**保持正常回退顺序**的只读诊断方案与设备身份边界。
>
> 分析对象：仓库 `golang.zx2c4.com/wireguard/wgctrl`（分支 `task/710`，
> HEAD `a9ab227 go.mod: bump dependencies, adjust CI builds`，`go 1.20` 指令）。
> 分析日期：2026-12-02。所有结论以当前工作区源码为准；运行证据均来自
> 本次在本机实际执行的构建/测试/探针，不能在本机验证的平台行为已显式标注。

---

## 0. 证据分级约定

文中每条结论按以下级别标注：

- **[源码]**：直接来自本仓库当前源码，附 `文件:行号`。
- **[构建]**：本次实际执行编译/测试得到的结果。
- **[运行实测]**：本次在本机（Linux x86_64，非特权用户）运行临时探针得到的输出；
  探针代码为分析期间临时创建，取证后已删除，工作区仅保留本报告。
- **[上游源码佐证]**：为解释内核侧行为，核对了 Linux v6.8 标签的
  `drivers/net/wireguard/netlink.c` 与 `net/netlink/genetlink.c`，以及
  模块缓存中 `golang.zx2c4.com/wireguard@v0.0.0-20231211153847-...`
  （wireguard-go）的 UAPI 服务端实现。
- **[缺运行证据]**：仅能由源码推断，本机不具备相应平台/权限/守护进程，
  未做运行验证（汇总见 §10）。

本机环境（`uname -a`、`/proc/self/status`、`ls` 实测）：

- Linux `rl-runner2 6.8.0-151-generic #151-Ubuntu SMP ... x86_64`；
- 内核 WireGuard 模块已加载：`/sys/module/wireguard` 存在，
  `modinfo wireguard` 版本 `1.0.0`（in-tree 模块）；
- 当前**没有任何 WireGuard 接口**（`ip -d link show` 无 wg/wireguard 命中）；
- `/var/run/wireguard` **不存在**；`wg` 用户态工具未安装（仅有 `/usr/sbin/ip`）；
- 执行身份 `uid=1006(u02l-fb)`，`CapEff=0000000000000000`（无 `CAP_NET_ADMIN`）；
- Go 工具链 `go version go1.24.13 linux/amd64`，依赖已在模块缓存中。

---

## 1. 结论摘要（先给判定）

1. **控制程序确实同时持有多个后端，且顺序在编译期由平台文件固定。**
   顶层 `wgctrl.Client` 内部是 `cs []wginternal.Client`（`client.go:15-19`）。
   Linux/Windows/FreeBSD/OpenBSD 的装配顺序一律是
   **内核后端在前、用户态 UAPI 后端在后**；其余 Unix 平台只有用户态后端
   （`os_linux.go:13-36`、`os_windows.go:13-27`、`os_freebsd.go:13-33`、
   `os_openbsd.go:13-33`、`os_userspace.go:13-20`）。

2. **回退只有一个开关：`errors.Is(err, os.ErrNotExist)`。**
   `Client.Device` 与 `Client.ConfigureDevice` 对每个后端的返回做三分支处理
   （`client.go:64-74`、`client.go:88-98`）：
   - `err == nil` → 立即把该结果/成功返回给调用方，**不再询问后续后端**；
   - 错误可被 `errors.Is` 判定为 `os.ErrNotExist` → `continue` 尝试下一个后端；
   - **任何其他错误（EPERM/EACCES、`ErrReadOnly`、`ErrUpdateOnlyNotSupported`、
     用户态 `errno=N` 文本错误、dial/ioctl/netlink 错误等）→ 立即 `return err`
     终止整条链**，后面的后端即使存在且可操作也不会被尝试。
   链全部穷尽后，两个方法最终返回裸哨兵 `os.ErrNotExist`
   （`client.go:76`、`client.go:100`）。

3. **“设备不存在”与“无权操作”对控制结果的影响本质不同。**
   - 设备不存在（或名字对应的不是 WireGuard 设备）被各平台后端**翻译成
     `os.ErrNotExist` 语义**（Linux `ENODEV/ENOTSUP`、FreeBSD `ENXIO/EINVAL`、
     OpenBSD `ENXIO/ENOTTY`、Windows 枚举未命中返回哨兵或
     `ERROR_FILE_NOT_FOUND` 经 `syscall.Errno.Is` 映射），从而驱动回退；
   - 无权操作（Linux 上实测为 `EPERM`，Windows 为 `ERROR_ACCESS_DENIED`，
     Unix socket/管道权限问题等）**不满足 `os.ErrNotExist`**，在第一个返回它的
     后端处终结分派。本次在本机以零能力用户实测：Linux 内核后端的
     `Device`/`ConfigureDevice` 对**任意名字**（含不存在的 `wg-probe-nope-710`
     和已存在的非 WG 接口 `lo`）都返回 `EPERM`，顶层因此直接返回权限错误，
     排在其后的用户态后端（本机扫描目录缺失、本会返回 `ErrNotExist`）
     根本未被到达（[运行实测]，见 §5.3）。

4. **“回复尚未完整”时没有成功依据——但两条读/写路径的严格程度不同。**
   - 配置（SET）的用户态路径只做**一次** `conn.Read`（32 字节缓冲），
     去空白后必须**精确等于 `errno=0`** 才返回 nil（`internal/wguser/parse.go:35-47`）；
     分片首段为 `errno=`、`errno=13`、对端关闭无回复等形态在探针中均返回错误，
     不会误判成功（[运行实测]，§5.4）。但“token 完整但缺少尾部 `\n\n`”会被
     `strings.TrimSpace` 接受为成功。
   - 读取（GET）的用户态解析器以空行或 EOF 结束扫描，**EOF 不算解析错误**
     （`internal/wguser/configure.go:48-72`）；探针证明：回复只含三行有效设备
     字段、没有终止空行/`errno` 状态就关闭连接时，`getDevice` 仍返回
     `err == nil` 的 `*wgtypes.Device`（[运行实测]，§5.4）。即**截断的 GET
     回复可能产生“成功但不完整”的设备对象**，调用方不能把单次 `Device()`
     返回无条件当作权威状态。
   - 内核/Windows/BSD 路径分别有 ACK 校验、`ERROR_MORE_DATA` 扩容循环、
     按 `data.Size` 循环分配与 netlink 多消息合并，帧完整性由平台机制保证
     （[源码]，§5.6）。

5. **调用方认定“目标设备已被操作”的充分依据是分层的。**
   - 库层面唯一的“操作被后端接受”信号是 `wgctrl.Client.ConfigureDevice`
     返回 `nil`；但该 nil 在不同后端的含义不同（netlink 全部批次 ACK、
     `DeviceIoControl(IoctlSet)` 成功、`SIOCSWG` ioctl 成功、或用户态
     `errno=0` 单读），且 Linux 大配置分批发送时**前一批成功、后一批失败会留下
     部分生效**（`internal/wglinux/client_linux.go:128-145`、
     `internal/wglinux/configure_linux.go:82-167`）。
   - 因此生产级确认应像官方集成测试 `testConfigure` 那样：配置后用
     **同一名字回读 `Device(name)` 并比对 `Type` 与关键字段**
     （`client_integration_test.go:144-212`）。同时必须用 `d.Type`
     （`wgtypes.DeviceType`）确认这次操作/回读落在**哪个实现来源**上。

6. **身份边界由“设备命名 + 实现来源（+ 端点路径）”共同决定，名字不是全局唯一键。**
   同一接口名可以同时对应一个内核设备和一个用户态 socket/管道；`Devices()`
   对多后端结果直接 append、**不去重**（`client.go:45-57`；
   `client_test.go:53-54` 注释明示 “Same device retrieved twice, but we don't
   check uniqueness”）。按名调用的命中者由**链顺序 + 仅 NotExist 让渡**隐式决定；
   顶层 `Client` 不向调用方暴露命中的是哪个后端，调用方只能从返回的
   `Device.Type` 推断来源。OpenBSD 还有一个更尖锐的边界：内核 WG 设备存在时，
   其 `ConfigureDevice` 是只读桩、恒返回 `wginternal.ErrReadOnly`，
   顶层据此终止且**不回退用户态**（`internal/wgopenbsd/client_openbsd.go:225-234`）。

7. **推荐的诊断方案是“同序、只读、双视角”的 doctor**：严格复用
   `newClients()` 的构造顺序与 `client.go` 的三分支规则做**路由预测**，
   同时绕过顶层短路、对每个后端独立做只读 `Devices()/Device()` 探针并分类错误，
   输出每条身份的 `(顺序, 实现种类, 名字, Type, 端点)` 与目标名的预测命中点。
   诊断本身不发任何 SET、不改变分派语义；它的价值正是暴露“短路掩盖了什么”
   （例如内核 EPERM 挡住了本可工作的用户态后端、OpenBSD `ErrReadOnly`
   挡住用户态）。设计草案与评估见 §8。

---

## 2. 分析对象、方法与复现实验

### 2.1 代码地图（与本报告直接相关）

| 层 | 文件 | 职责 |
|---|---|---|
| 顶层门面 | `client.go` | `New()`、`Close()`、`Devices()`、`Device()`、`ConfigureDevice()` 与回退分派 |
| 平台装配 | `os_linux.go` / `os_windows.go` / `os_freebsd.go` / `os_openbsd.go` / `os_userspace.go` | 各平台 `newClients()` 与后端顺序 |
| 后端接口 | `internal/wginternal/client.go` | `Client` 接口与 `ErrReadOnly` 哨兵 |
| Linux 内核 | `internal/wglinux/client_linux.go`、`configure_linux.go`、`parse_linux.go` | genetlink/WG 命令、rtnetlink 发现、错误映射、分批 |
| Windows 内核 | `internal/wgwindows/client_windows.go`、`internal/wgwindows/internal/ioctl/` | SetupDi 枚举、WireGuardNT ioctl |
| FreeBSD 内核 | `internal/wgfreebsd/client_freebsd.go`（+ `internal/nv`、`internal/wgh`） | interface group、`SIOCGWG/SIOCSWG` nvlist ioctl |
| OpenBSD 内核 | `internal/wgopenbsd/client_openbsd.go`（+ `internal/wgh`） | group ioctl、只读配置桩 |
| 用户态 UAPI | `internal/wguser/client.go`、`conn_unix.go`、`conn_windows.go`、`parse.go`、`configure.go` | socket/管道发现、UAPI 文本协议、解析 |
| 类型 | `wgtypes/types.go`、`wgtypes/errors.go` | `DeviceType` 枚举、`Device`、`ErrUpdateOnlyNotSupported` |
| 行为契约/测试 | `client_test.go`、`client_integration_test.go`、各 `internal/*_test.go`、`cmd/wgctrl/main.go` | 分派表测试、集成测试的确认模式、只读 CLI |

平台文件的生效机制本次用 `go list` 实测确认 **[构建]**：

- Linux 下根包编译 `client.go doc.go os_linux.go`；`internal/wguser` 编译
  `client.go configure.go conn_unix.go doc.go parse.go`
  （`conn_unix.go` 带 `//go:build !windows`）。
- `GOOS=windows` 下根包编译 `os_windows.go`；wguser 编译 `conn_windows.go`
  ——`conn_windows.go` 本身**没有**显式 build 标签，它依赖 Go 对
  `*_windows.go` 文件名的隐式 `GOOS=windows` 约束。
- `os_userspace.go` 无对应单一 GOOS 后缀，靠显式标签
  `//go:build !linux && !openbsd && !windows && !freebsd` 覆盖其余 Unix。

### 2.2 本次实际执行的验证

```text
$ go build ./...                              # BUILD_OK（linux/amd64）
$ go test ./...                                # 全部 ok（wgctrl / wglinux / wguser / wgtypes）
$ GOOS=windows CGO_ENABLED=0 go build ./...    # OK
$ GOOS=openbsd  CGO_ENABLED=0 go build ./...   # OK
$ GOOS=freebsd  CGO_ENABLED=0 go build ./...   # 失败：os_freebsd.go:18 undefined: wgfreebsd.New
```

FreeBSD 的构建失败原因明确 **[构建]**：`internal/wgfreebsd/client_freebsd.go`
含 `import "C"`（仅用于 `C.free`，`client_freebsd.go:8`、`:187`），
`CGO_ENABLED=0` 时该文件被排除，导致 `wgfreebsd.New` 不存在；
`CGO_ENABLED=1` 交叉编译还需要 FreeBSD 的 C 工具链。这是**构建环境限制，
不是源码逻辑缺陷**（上游在 FreeBSD 原生/cgo 环境构建）。

运行证据分两组临时探针（取证后已删除，`git status` 恢复干净，
删除后重新 `go build ./...` 与 `go test ./...` 仍全部通过）：

- **探针 A（真实后端链）**：在工作区临时目录写一个 `package main`，
  直接调用 `wglinux.New()`、`wguser.New()` 与顶层 `wgctrl.New()`，
  对 `wg-probe-nope-710`（不存在）与 `lo`（存在但非 WG）做只读
  `Device` 与空配置 `ConfigureDevice`，并用 `errors.Is` 分类。
  该探针同时在默认沙箱与 `dangerouslyDisableSandbox` 下运行，结果一致。
  （对不存在名与 `lo` 的 SET 都会被内核在权限门/设备查找处拒绝，不产生
  设备创建或配置变更；wgctrl 本身也不具备创建设备能力，见 `doc.go:5-8`。）
- **探针 B（UAPI 回复形态）**：在 `internal/wguser` 下临时加一个
  `package wguser` 测试，用 `net.Pipe()` 构造可控回复的对端，
  直接驱动未导出的 `configureDevice/getDevice`。

---

## 3. 后端构造：平台装配与构造期错误

### 3.1 顶层 `New()` 只是装配器

`wgctrl.New()` 调用平台相关的 `newClients()`，成功后返回
`&Client{cs: cs}`（`client.go:22-31`）。`Client` 不做任何网络/设备探测；
真正的构造在各后端的 `New()` 中完成。`Close()` 依次关闭所有后端，
但**遇到第一个 `Close` 错误即返回，不再关闭其余后端**（`client.go:34-42`）
——诊断工具若长生命周期运行需留意（进程退出通常可回收）。

### 3.2 各平台构造对照表 **[源码]**

| 平台 | 装配文件 | 内核后端构造与“是否可用”判定 | 用户态后端 | 链顺序（`cs`） |
|---|---|---|---|---|
| Linux | `os_linux.go:13-36` | `wglinux.New() (*Client, bool, error)`（`client_linux.go:32-47`）：`genetlink.Dial(nil)` 后 `GetFamily(unix.WG_GENL_NAME)`；若家族查询错误满足 `errors.Is(err, os.ErrNotExist)`（内核返回 `ENOENT`，经 `*netlink.OpError.Unwrap` 到 `syscall.Errno`，再由 `Errno.Is` 映射），关闭连接并返回 `nil,false,nil`——**内核 WG 族不存在则静默不入链**（`client_linux.go:50-61`）；`ok=true` 才 append（`os_linux.go:18-24`） | `wguser.New()`，**恒返回非 nil 与 nil error**（`client.go:23-31`），仅注入默认 `dial/find` | `[wglinux?, wguser]`；内核可用时内核在前（注释：“Kernel devices seem to appear first in wg(8).” `os_linux.go:33`） |
| Windows | `os_windows.go:13-27` | `wgwindows.New() *Client`（`client_windows.go:131-133`）**无 error、无可用性探测，无条件 append**（`os_windows.go:17-18`） | 同左 `wguser.New()`（named pipe 实现，`conn_windows.go`） | `[wgwindows(WireGuardNT ioctl), wguser(named-pipe UAPI)]` |
| FreeBSD | `os_freebsd.go:13-33` | `wgfreebsd.New() (*Client,bool,error)`（`client_freebsd.go:43-61`）：仅创建 `AF_INET/SOCK_DGRAM` socket；代码内 TODO 明确**没有探测 WG ioctl 是否可用**，只要 socket 成功就 `ok=true`（`:50-54`） | `wguser.New()`（Unix socket，`conn_unix.go`，扫描 `/var/run/wireguard`） | `[wgfreebsd, wguser]` |
| OpenBSD | `os_openbsd.go:13-33` | 与 FreeBSD 同构：`wgopenbsd.New()` 只建 AF_INET socket，TODO 明示不探测，恒 `ok=true`（`client_openbsd.go:38-56`） | `wguser.New()` | `[wgopenbsd, wguser]` |
| 其他 Unix（如 darwin） | `os_userspace.go:13-20` | 无内核后端 | `wguser.New()` | `[wguser]`（唯一） |

### 3.3 构造期错误会让整个 `wgctrl.New()` 失败——包括“连累”用户态后端

`newClients()` 对构造错误的处理是 `return nil, err`（如 `os_linux.go:19-21`
对 `wglinux.New` 的错误、`os_linux.go:29-31` 对 `wguser.New` 的错误）。
这意味着 Linux 上：

- 若 WireGuard  genetlink 家族**不存在**（`GetFamily` 返回 NotExist），
  内核后端被优雅跳过，链中只有 wguser —— 这是设计内的“可用才入链”；
- 但若 `genetlink.Dial(nil)` 本身失败（例如极端沙箱禁止 netlink socket），
  或 `GetFamily` 返回**非 NotExist** 错误，则 `wglinux.New` 返回 error，
  `newClients` 直接失败，**后面的 `wguser.New()` 根本不会执行**，
  `wgctrl.New()` 整体报错。也就是说“内核构造硬错误”不是回退条件，
  而是构造级终止。

本次本机实测中 `wglinux.New()` 返回 `client!=nil=true ok=true err=nil`
**[运行实测]**：genetlink socket 与 WG 家族解析对非特权用户可用
（家族查询本身不受 `CAP_NET_ADMIN` 门控，见 §5.3）。

---

## 4. 设备发现：命名、枚举与身份字段

### 4.1 顶层 `Devices()` 是“顺序聚合、遇错即败”，与按名方法不同

`Client.Devices()` 遍历 `c.cs`，把每个后端的设备 append 到同一切片；
**任一后端 `Devices()` 返回错误就整体 `return nil, err`**
（`client.go:45-57`）。这里没有 `NotExist` 特判——因为各后端的
`Devices()` 本身负责枚举，空列表是正常结果而非错误。因此：

- 多后端结果中**同名设备会重复出现且不去重**（单测用两个返回相同
  `okDevice` 的假客户端断言产出 2 条，`client_test.go:46-67`）；
- 若第一个（内核）后端的 `Devices()` 在枚举到接口后逐名查询时遇到权限错误，
  顶层 `Devices()` 直接失败，不会再取用户态列表
  （Linux 上该路径见 §4.2 与 §5.3 的预测）。

仓库自带命令 `cmd/wgctrl/main.go` 只是“testing utility”（`main.go:2`），
且**只调用 `Device/Devices` 做只读展示**（`main.go:26-46`），不涉及配置；
`ConfigureDevice` 的真实调用方是库的外部使用者（控制程序/集成测试）。

### 4.2 Linux 内核：rtnetlink 按 link kind 过滤，再按名查 genetlink **[源码]**

发现分两步（`internal/wglinux/client_linux.go`）：

1. **枚举所有链路并过滤 WG**：`rtnlInterfaces()` 用
   `syscall.NetlinkRIB(RTM_GETLINK, AF_UNSPEC)` 取全量接口
   （`:183-197`）；`parseRTNLInterfaces` 遍历 `RTM_NEWLINK`，从
   `IFLA_IFNAME` 取名、从 `IFLA_LINKINFO` 内的 `IFLA_INFO_KIND`
   判断是否等于常量 `wgKind = "wireguard"`（`:201-245`、`:248`、
   `isWGKind` `:252-272`）。只有 kind 为 `wireguard` 的接口名进入列表。
2. **逐名获取设备详情**：`Client.Devices()` 对每个名字调用
   `c.Device(ifi)`，任一失败即返回（`:89-97`）。
   `Client.Device(name)` 对空名直接返回 `os.ErrNotExist`（`:104-107`）；
   否则构造只含 `WGDEVICE_A_IFNAME` 的属性，发
   `WG_CMD_GET_DEVICE`，flags 为 `netlink.Request|netlink.Dump`
   （`:111-122`）；回复由 `parseDevice` 解析，设备对象
   `Type: wgtypes.LinuxKernel`，`Name` 取自回复中的
   `WGDEVICE_A_IFNAME`（`parse_linux.go:59`、`:65-66`），
   多消息（dump 分片）按公钥合并 peer（`parse_linux.go:21-50`）。

错误统一在 `execute` 解包（`client_linux.go:149-180`）：

```go
oerr, ok := err.(*netlink.OpError)
if !ok { return nil, fmt.Errorf("wglinux: netlink operation returned non-netlink error ...") }
switch oerr.Err {
case unix.ENODEV, unix.ENOTSUP:   // 内核 lookup_interface 对“不存在”(-ENODEV)
                                 // 与“非 wireguard kind”(-EOPNOTSUPP，Linux 上与 ENOTSUP 同值)
    return nil, os.ErrNotExist
default:
    return nil, oerr.Err           // 例如 syscall.EPERM 原样上抛
}
```

依赖层机制已核对 **[源码]**：`*netlink.OpError` 实现 `Unwrap() error`
返回内部 `Err`（模块缓存 `github.com/mdlayher/netlink@v1.7.2/errors.go:103-104`）；
Unix 上 `syscall.Errno.Is` 只把 `ENOENT` 映射到 `os.ErrNotExist`，
**`ENODEV/ENOTSUP` 并不靠标准库映射**（GOROOT `src/syscall/syscall_unix.go:120-131`，
本次小程序实测 `errors.Is(ENODEV, os.ErrNotExist)=false`、
`errors.Is(ENOTSUP, os.ErrNotExist)=false` **[运行实测]**）。
所以 wglinux 在 `execute` 里的**显式转换是 Linux 回退能成立的关键**；
而 `EPERM` 经 `Errno.Is` 满足 `errors.Is(err, os.ErrPermission)`
（实测 `true`），但不满足 `os.ErrNotExist`。

### 4.3 用户态（Unix）：扫描 socket 目录，名字来自文件名去后缀 **[源码]**

`internal/wguser/conn_unix.go`：

- 默认 `find()` 只扫描一个目录 `/var/run/wireguard`（注释说明 Linux 上
  `/var/run` 是指向 `/run` 的符号链接，BSDs 同样常见，`:20-26`）；
- `findUNIXSockets` 对每个目录 `os.ReadDir`：
  - 目录不存在（`errors.Is(err, os.ErrNotExist)`）→ **`continue` 跳过**
    （`:33-36`）；
  - 其他读目录错误（如 `EACCES`）→ **直接返回错误**（`:37-39`）；
  - 仅收集 `f.Type()&fs.ModeSocket != 0` 的条目，路径为
    `filepath.Join(d, f.Name())`（`:41-47`）。普通文件、目录被忽略
    （单测 `TestUNIX_findUNIXSockets` 覆盖：临时目录里的普通文件不入列，
    `testwg0.sock` 监听 socket 入列，不存在的目录被容忍，
    `conn_unix_test.go:15-51`）。

`wguser.Client.Device/ConfigureDevice` 先 `c.find()`，再在路径列表中按
`name != deviceName(d)` 匹配（`client.go:57-90`）：

```go
// deviceName infers a device name from an absolute file path with extension.
func deviceName(sock string) string {
    return strings.TrimSuffix(filepath.Base(sock), filepath.Ext(sock))
}
```

即约定端点文件名为 `<接口名>.sock`（与 wireguard-go UAPI 监听器的
`<dir>/<name>.sock` 约定一致；测试夹具也用 `filepath.Join(tmp, device+".sock")`，
`conn_unix_test.go:62-84`）。匹配失败返回裸 `os.ErrNotExist`
（`client.go:71`、`:89`）；匹配成功后 `getDevice` 会**用路径派生名覆盖**
`d.Name` 并强制 `d.Type = wgtypes.Userspace`（`configure.go:40-43`）。

本机实测 **[运行实测]**：`/var/run/wireguard` 不存在，`find` 吞掉
`ENOENT` 返回空切片与 nil；`wguser.Device("任意名")` 与
`wguser.ConfigureDevice("任意名", …)` 均返回
`*errors.errorString{file does not exist}`——这正是 Go 1.24 中
`os.ErrNotExist` 的动态类型（`os.ErrNotExist = fs.ErrNotExist`，
而 `io/fs.ErrNotExist = errNotExist()` 最终返回 `internal/oserror` 的
`*errors.errorString`；已用最小程序验证 `%T`），
`errors.Is(err, os.ErrNotExist)=true`。

### 4.4 Windows 内核：SetupDi 枚举 `SWD\WireGuard` + 自定义属性取名 **[源码]**

`internal/wgwindows/client_windows.go`：

- 枚举器 `enumerator = \`SWD\\WireGuard\``；`init()` 中对
  `maj==6 && min<=1`（Vista/2008）或更老系统回退为 `ROOT\WIREGUARD`
  （`:33-39`）。设备类 GUID 为网卡类 `deviceClassNetGUID`，
  设备接口类为 `deviceInterfaceNetGUID`（`:25-26`）。
- `refreshInterfaceCache`（`:41-85`）：
  `SetupDiGetClassDevsEx(..., DIGCF_PRESENT, ...)`；枚举每个 devinfo，
  读自定义设备属性 `devpkeyWgName`（FmtID
  `{0x65726957,0x7547,0x7261,...}` 即 ASCII “WireGuardKey”，
  PID `DEVPROPID_FIRST_USABLE+1`，`:27-30`）得到**适配器名**；
  用 `CM_Get_DevNode_Status` 要求
  `DN_DRIVER_LOADED|DN_STARTED` 同时置位（`:64-68`）；
  再 `SetupDiGetDeviceInstanceId` + `CM_Get_Device_Interface_List`
  拿到设备接口路径，缓存 `cachedInterfaces[adapterName] = interface16`
  （`:69-82`）。枚举中单条 API 失败多为 `continue` 跳过，
  但 `SetupDiGetClassDevsEx` 失败会直接返回错误（`:43-46`）。
- `interfaceHandle(name)`（`:87-111`）实现“缓存未命中→刷新一次→再查”：
  - 缓存命中：`CreateFile(fileName, GENERIC_READ|GENERIC_WRITE,
    FILE_SHARE_..., nil, OPEN_EXISTING, 0, 0)`（`:102`）；
  - 缓存未命中：`refreshInterfaceCache()`，失败即返回；刷新后仍无此名 →
    **返回裸 `os.ErrNotExist`**（`:97-100`）；
  - `CreateFile` 成功则 `break`；若错误恰为
    `windows.ERROR_FILE_NOT_FOUND` → 原样返回该错误（`:106-108`）；
  - 其他 `CreateFile` 错误（典型 `ERROR_ACCESS_DENIED=5`）既不 return
    也不 break，循环条件 `for !hasRefreshed` 此时已为 false，
    退出后以命名返回值 `(handle=0, err=<该错误>)` 返回（`:87-110`）。
- `Device` 用 `DeviceIoControl(handle, IoctlGet=0xb098c506, ...)`，
  收到 `ERROR_MORE_DATA` 就用返回的 `size` 扩容重试
  （`:148-164`）；成功后组装 `wgtypes.Device{Type: wgtypes.WindowsKernel,
  Name: name}`（`:167`）。`ConfigureDevice` 构造 ioctl 缓冲后直接
  `return windows.DeviceIoControl(handle, IoctlSet=0xb098c509, ...)`
  （`:232-307`，常量见 `internal/wgwindows/internal/ioctl/configuration_windows.go:11-12`），
  即 **`DeviceIoControl` 返回 nil 是 Windows 配置成功的唯一依据**。

Windows 错误分类的底层映射已核对 **[源码]**：
`golang.org/x/sys/windows.Errno` 是标准库 `syscall.Errno` 的类型别名
（模块缓存 `golang.org/x/sys@v0.28.0/windows/aliases.go:11`）；
Go 1.24 的 `syscall.Errno.Is`（`src/syscall/syscall_windows.go:170-194`）把
`ERROR_FILE_NOT_FOUND(2)`、`ERROR_PATH_NOT_FOUND(3)`、
`ERROR_BAD_NETPATH(53)`、`ENOENT` 映射到 `os.ErrNotExist`，把
`ERROR_ACCESS_DENIED(5)`/`EACCES`/`EPERM` 映射到 `os.ErrPermission`。
因此 wgwindows 即使把 `ERROR_FILE_NOT_FOUND` **原样**上抛（未转哨兵），
顶层 `errors.Is(err, os.ErrNotExist)` 仍为 true，会继续尝试 wguser；
而 `ERROR_ACCESS_DENIED` 不满足 NotExist，链终止。

### 4.5 Windows 用户态：枚举 `\\.\pipe\*` 并按受保护前缀过滤 **[源码]**

`internal/wguser/conn_windows.go`（仅 Windows 编译）：

- 前缀常量 `pipePrefix = \\.\pipe\`、
  `wgPrefix = ProtectedPrefix\Administrators\WireGuard\`（`:16-19`）；
- `find()` → `findNamedPipes(wgPrefix)`（`:34-36`）：
  `FindFirstFile(pipePrefix+"*", &data)` 后循环 `FindNextFile`，
  把 `data.FileName`（源码按 `UTF16ToString` 直接取用）中
  `strings.HasPrefix(name, search)` 的条目拼成
  `pipePrefix+name` 收入列表（`:40-82`）；`ERROR_NO_MORE_FILES` 正常结束，
  其他 `FindNextFile` 错误或 `FindFirstFile` 错误原样返回。
  按上游实现与代码拼接方式，匹配项的完整管道路径形如
  `\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<接口名>`；
  名字匹配仍走 `deviceName()`，在 Windows 编译下 `filepath.Base`
  以 `\` 为分隔符，取末段 `<接口名>`。
  **该枚举在真实 Windows 上的 `FindFirstFile(\\.\pipe\*)` 返回形态
  本次未运行验证 [缺运行证据]**，结论仅依据源码与上游注释。
- `dial` 不是普通 `net.Dial`：先取 `WinLocalSystemSid`，再用
  `golang.zx2c4.com/wireguard/ipc/namedpipe.DialConfig{ExpectedOwner: localSystem}`
  的 `DialTimeout(device, 0)`（`:22-31`）。依赖源码显示该拨号器在连接后
  读取管道安全描述符的 Owner，若与 `ExpectedOwner`（LocalSystem SID）
  不等则直接返回 `windows.ERROR_ACCESS_DENIED`
  （模块缓存 `wireguard@v0.0.0-.../ipc/namedpipe/namedpipe.go:143`、
  `:171-184`）。这是 Windows 用户态端点**名字前缀之外的第二重身份/信任边界**：
  只有由 LOCAL SYSTEM 拥有的 `ProtectedPrefix\Administrators\WireGuard\`
  管道才会被接受。

### 4.6 FreeBSD/OpenBSD 内核：interface group `wg` + 私有 ioctl **[源码]**

两者发现结构同构：

- 用 `Ifgroupreq{Name: [16]byte{'w','g'}}` 通过 `SIOCGIFGMEMB`
  查询 `wg` 接口组；第一次 ioctl 取 `ifg.Len`，按
  `Len/SizeofIfgreq` 分配 `[]Ifgreq` 并回填 `Groups`，第二次 ioctl
  取成员名；对每个 `Ifgrqu` 用 `bytes.TrimRight(..., "\x00")` 得到接口名，
  再逐名 `c.Device(name)`（FreeBSD `client_freebsd.go:69-114`；
  OpenBSD `client_openbsd.go:64-107`）。
- 按名查询用 `WGDataIO{Name: dname}` + `SIOCGWG`，循环按内核回填的
  `data.Size` 分配缓冲直到足够（FreeBSD `:129-155`；OpenBSD `:123-155`，
  OpenBSD 还校验 `Size >= SizeofWGInterfaceIO`）。
- 错误映射（均通过自写 `ioctl` 包装器返回 `*os.SyscallError`，
  `client_freebsd.go:246-253`、`client_openbsd.go:360-368`）：
  - **FreeBSD**：`err.(*os.SyscallError).Err` 为 `ENXIO`（无此设备）或
    `EINVAL`（设备不是 WireGuard）→ `os.ErrNotExist`（`Device`
    `:137-142`；`ConfigureDevice` 的 `SIOCSWG` 路径 `:206-211`）；
  - **OpenBSD**：映射 `ENXIO` 与 **`ENOTTY`**（ inappropriate ioctl，
    对应“不是 WG 设备”）→ `os.ErrNotExist`（`:131-136`）；
  - 其他 errno（含权限类）原样返回。注意类型断言 `err.(*os.SyscallError)`
    没有 comma-ok，依赖默认 hook 恒为 `os.NewSyscallError`；测试可替换
    hook，若注入其他错误类型会 panic（源码层面的小脆弱点）。
- 设备 `Type` 分别为 `wgtypes.FreeBSDKernel`
  （`client_freebsd.go:424`）与 `wgtypes.OpenBSDKernel`
  （`client_openbsd.go:163-166`）；FreeBSD 在解析后补 `dev.Name = name`
  （`:162`），OpenBSD 在 `parseDevice(name, ...)` 内设置 Name。
- 名字长度校验：`len(name) > unix.IFNAMSIZ` 直接返回
  `fmt.Errorf("wgfreebsd: interface name %q too long", name)`
  （FreeBSD `:219-227`；OpenBSD `:238-246`）——这是一种**与后端无关、
  但只在 BSD 后端触发**的名字边界错误（非 NotExist，顶层会终止）。

### 4.7 命名派生规则汇总（身份的“名字分量”）

| 后端 | 调用方给出的名字 | 发现侧如何得到/校验名字 | 设备对象 Name 来源 |
|---|---|---|---|
| Linux 内核 | 接口名（≤ `IFNAMSIZ` 由内核约束） | rtnetlink `IFLA_IFNAME` + kind 过滤；查询用 `WGDEVICE_A_IFNAME` | 内核回复 `WGDEVICE_A_IFNAME`（`parse_linux.go:66`） |
| Windows 内核 | 适配器名（DEVPKEY WgName 字符串） | SetupDi 属性缓存键 | 入参 `name`（`client_windows.go:167`） |
| FreeBSD/OpenBSD 内核 | 接口名（>16 字节报 too long） | `wg` group 成员 `Ifgrqu` 去 NUL | 入参/组名 |
| 用户态 Unix | 接口名 | 目录中 `*.sock` 文件名 `TrimSuffix(Base, Ext)` | 由 socket 路径重新派生（`configure.go:41`） |
| 用户态 Windows | 接口名 | 管道完整名 `filepath.Base`（Windows 语义） | 同上（`configure.go:41`） |

---

## 5. 配置分派：错误如何决定“继续寻找”还是“终止”

### 5.1 分派算法本身（与单测锁定的行为）

`Client.ConfigureDevice`（`client.go:87-101`）与 `Device`
（`client.go:63-77`）是同一算法。`client_test.go` 的表驱动测试用假客户端
锁定了四种情形（`TestClientDevice` `:69-150`、
`TestClientConfigureDevice` `:152-225`）：

| 场景 | 假后端序列 | 期望 |
|---|---|---|
| 第一个后端返回普通错误 `errFoo` | `[errFoo, willPanic]` | 原样返回 `errFoo`，第二个后端**不得被调用**（`willPanic`） |
| 两个后端都返回 `os.ErrNotExist` | `[notExist, notExist]` | 顶层返回 `os.ErrNotExist`（按 Error 文本比较） |
| 第一个 NotExist、第二个成功 | `[notExist, returnDevice/ok]` | 返回第二个的结果/nil |
| 第一个成功 | `[ok, willPanic]` | 立即返回，后续不调用 |

这正是“**NotExist 是唯一继续信号；其余错误一律短路**”的可执行证据。

### 5.2 跨平台错误影响矩阵（核心）

| 平台/后端 | “设备不存在/非 WG”的错误形态 | 能否通过 `errors.Is(., os.ErrNotExist)` | 权限类错误形态与去向 | 顶层链行为 |
|---|---|---|---|---|
| Linux 内核 `wglinux` | `execute` 把 `ENODEV`/`ENOTSUP` 显式转为**裸 `os.ErrNotExist`**（`client_linux.go:174-175`）；空名同样返回哨兵（`:105-107`） | 是（直接哨兵） | `EPERM`/`EACCES` → 返回 `oerr.Err`（`syscall.Errno`，`:177-178`）；实测零能力用户 GET/SET 均 `EPERM`（§5.3） | NotExist → 继续 wguser；**EPERM 等 → 立即返回，wguser 不执行** |
| Linux 用户态 `wguser`（Unix） | 扫描目录缺失→空列表→裸哨兵（`client.go:71,89`）；名字不匹配→裸哨兵 | 是 | `ReadDir` 目录 `EACCES` → `*os.PathError`（可 `errors.Is Permission`）；`dial` 失败透传；SET 回复 `errno=13` 被包成**通用文本错误**（不映射 errno，`errors.Is Permission=false`，§5.4） | 它是链尾：NotExist → 顶层最终返回 `os.ErrNotExist`；其他错误 → 顶层返回该错误 |
| Windows 内核 `wgwindows` | 缓存/枚举后无名 → 裸 `os.ErrNotExist`（`client_windows.go:99`）；`CreateFile` 的 `ERROR_FILE_NOT_FOUND` 原样返回但经 `syscall.Errno.Is` 可判 NotExist（`:106-108`） | 哨兵直接是；Errno(2) 经 `Is` 也是 | `ERROR_ACCESS_DENIED`（CreateFile/IOCTL）→ `windows.Errno(5)`，`errors.Is Permission=true`、NotExist=false；`SetupDiGetClassDevsEx` 等错误透传 | NotExist 类 → 继续 wguser；ACCESS_DENIED/其他 → 终止 |
| Windows 用户态 `wguser`（named pipe） | 管道枚举无匹配名 → 裸哨兵；dial 时管道消失可能返回 `ERROR_FILE_NOT_FOUND` 类 | 视错误类型 | 管道 Owner 非 LocalSystem → dialer 返回 `windows.ERROR_ACCESS_DENIED`（`namedpipe.go:184`）；FindFirst/NextFile 错误透传；UAPI `errno` 文本错误同 Unix | 链尾；语义同 Linux 用户态 |
| FreeBSD 内核 `wgfreebsd` | `SIOCGWG/SIOCSWG` 的 `ENXIO`/`EINVAL` → 裸 `os.ErrNotExist`（`:138-139,207-208`） | 是 | ioctl 的 `EPERM`/`EACCES` 等 → `*os.SyscallError` 透传（`default: return err`） | NotExist → 继续 wguser；权限/其他 → 终止 |
| FreeBSD `UpdateOnly` 特例 | `ConfigureDevice` 对每个 `UpdateOnly` peer 先 `c.Device(name)`；**用 `err != os.ErrNotExist` 直接相等比较**（`client_freebsd.go:172-180`） | — | 设备存在（err==nil）→ 返回 `wgtypes.ErrUpdateOnlyNotSupported`；Device 返回权限等任意错误时，因 `err != os.ErrNotExist` 也成立，**同样返回 `ErrUpdateOnlyNotSupported`，掩盖真实错误** | 该哨兵不满足 NotExist → 顶层终止；集成测试仅对 `d.Type==FreeBSDKernel && err==wgtypes.ErrUpdateOnlyNotSupported` 跳过（`client_integration_test.go:367-371`） |
| OpenBSD 内核 `wgopenbsd` | `Device` 的 `ENXIO`/`ENOTTY` → 裸 `os.ErrNotExist`（`:132-133`） | 是 | Device 的其他错误透传；但 `ConfigureDevice` 是只读桩：Device 成功 → **恒返回 `wginternal.ErrReadOnly`**（`client_openbsd.go:225-234`；哨兵定义 `internal/wginternal/client.go:13`） | 设备不存在 → NotExist → 继续 wguser；**设备存在（哪怕配置本就不支持）→ `ErrReadOnly` 非 NotExist → 顶层终止，不回退 wguser**；集成测试 `tryConfigure` 遇 `err == wginternal.ErrReadOnly` 跳过（`client_integration_test.go:410-420`） |
| 其他 Unix 上的 `wguser` | 同 Linux 用户态 | 是 | 同用户态行 | 唯一后端；NotExist → 顶层返回哨兵 |

### 5.3 Linux 权限门的运行证据与内核源码佐证

**[运行实测] 探针 A 输出摘录（uid=1006，CapEff=0）：**

```text
== stdlib errno classification (go1.24 linux/amd64) ==
errors.Is(ENOENT, os.ErrNotExist)=true
errors.Is(ENODEV, os.ErrNotExist)=false
errors.Is(ENOTSUP, os.ErrNotExist)=false
errors.Is(EPERM, os.ErrPermission)=true
errors.Is(EACCES, os.ErrPermission)=true

== wglinux.New ==
client!=nil=true ok=true err: nil (success)

[kernel] Device("wg-probe-nope-710"): err: syscall.Errno{operation not permitted}
          | IsNotExist=false IsPermission=true
[kernel] Device("lo"):                  同上 EPERM
[kernel] ConfigureDevice("wg-probe-nope-710", empty): 同上 EPERM
[kernel] ConfigureDevice("lo", empty):               同上 EPERM

[user] Device/ConfigureDevice("wg-probe-nope-710"/"lo"):
       *errors.errorString{file does not exist} | IsNotExist=true

== top-level wgctrl.New == client!=nil=true err=nil
[top] Device("wg-probe-nope-710"):     err: syscall.Errno{operation not permitted}
                                       | IsNotExist=false IsPermission=true
[top] ConfigureDevice("wg-probe-nope-710"): 同上 EPERM
[top] Device("lo") / ConfigureDevice("lo"): 同上 EPERM
[top] Devices(): n=0 err=nil
```

如何解读这组结果：

1. 内核 WG 家族**可发现**（`New ok=true`），但所有 WG 命令在零能力进程下
   都被内核以 `EPERM` 拒绝，且**与目标名是否存在无关**——不存在名与 `lo`
   得到相同错误。这说明权限检查先于设备名查找。
2. 顶层按 `[wglinux, wguser]` 顺序执行：内核返回的 `EPERM` 走
   `client.go:71-72`/`95-96` 的 `default: return err`，因此顶层错误就是
   内核的 `syscall.EPERM`；用户态后端虽然对这些名字会返回 NotExist
   （直接调用已证明），但在顶层流程中**没有被到达**（若被到达且其返回
   NotExist，顶层最终错误会是 `os.ErrNotExist`，与实测不符）。
3. `Devices()` 之所以成功且为 0：Linux 内核 `Devices()` 先做 rtnetlink
   枚举，本机没有 kind=wireguard 的接口，列表为空，**不会触发逐名
   `WG_CMD_GET_DEVICE`**（`client_linux.go:89-97`）；随后 wguser 扫描
   缺失目录也得到空。源码可预测：若本机存在一个内核 wg 接口，非特权
   `Devices()` 会在逐名 GET 处收到 EPERM 并使顶层 `Devices()` 整体失败
   （官方集成测试对 “UNIX socket dialing 错误不一定符合 os.IsPermission”
   采取宽松 skip，`client_integration_test.go:26-32`，也侧面说明非特权
   枚举/访问的错误形态不稳定）。

**[上游源码佐证] 权限门位置（Linux v6.8，与本机 6.8.0-151 同属 6.8 系列；
Ubuntu 内核可能含补丁，但实测行为与该源码一致）：**

- `drivers/net/wireguard/netlink.c:610-622`：GET 与 SET 两个 genl op
  都带 `.flags = GENL_UNS_ADMIN_PERM`：

  ```c
  static const struct genl_ops genl_ops[] = {
      { .cmd = WG_CMD_GET_DEVICE, .start = wg_get_device_start,
        .dumpit = wg_get_device_dump, .done = wg_get_device_done,
        .flags = GENL_UNS_ADMIN_PERM },
      { .cmd = WG_CMD_SET_DEVICE, .doit = wg_set_device,
        .flags = GENL_UNS_ADMIN_PERM }
  };
  ```

- `net/netlink/genetlink.c:1176-1194`：`genl_family_rcv_msg` 在解析出 op 后、
  **分派 dumpit/doit 之前**做权限检查：

  ```c
  if ((op.flags & GENL_ADMIN_PERM) && !netlink_capable(skb, CAP_NET_ADMIN))
      return -EPERM;
  if ((op.flags & GENL_UNS_ADMIN_PERM) &&
      !netlink_ns_capable(skb, net->user_ns, CAP_NET_ADMIN))
      return -EPERM;
  ```

  该函数是 `genl_rcv_msg` 的唯一下游（`genetlink.c:1197-1208`），
  对 GET 所用的 dump 路径同样生效。
- 设备查找在权限门之后：`lookup_interface` 对找不到的
  `dev_get_by_name/index` 返回 `-ENODEV`，对 `rtnl_link_ops->kind`
  不是 `KBUILD_MODNAME`（"wireguard"）的接口返回 `-EOPNOTSUPP`
  （`netlink.c:54-70`）——正是 wgctrl 映射为 `os.ErrNotExist` 的两个码。
- 另有一处**设备内**的特权检查：`wg_set_device` 仅在配置携带
  `LISTEN_PORT` 或 `FWMARK` 时，检查创建设备所在 user namespace 的
  `CAP_NET_ADMIN`，不足返回 `-EPERM`（`netlink.c:513-521`）。本次探针
  使用空 `Config{}`（不含 port/fwmark/key/peers），所以命中的是 genl 层
  的统一权限门，而非这处细粒度检查。

> 对控制程序的含义：在 Linux 上以非特权身份运行时，**只要内核 WG 家族存在，
> 按名操作几乎必然先得到 EPERM 并终止回退**；“设备不存在”的 NotExist
> 回退在非特权场景下对内核后端不可达（权限门在先）。要让 NotExist 回退
> 正常工作，进程需要对该网络命名空间具备 `CAP_NET_ADMIN`（或在拥有该能力
> 的 user/net namespace 中运行）。

### 5.4 用户态协议：回复完整性与 errno 不映射 **[源码]+[运行实测]**

**SET 路径**（`internal/wguser/parse.go:15-50`）的成功判定非常具体：

```go
res := make([]byte, 32)
n, err := conn.Read(res)
if err != nil { return err }
str := strings.TrimSpace(string(res[:n]))
if str != "errno=0" {
    return os.NewSyscallError("read", fmt.Errorf("wguser: %s", str))
}
return nil
```

- 只读一次、不循环读满、不等待协议约定的结尾空行；缓冲区固定 32 字节
  （成功状态 `errno=0\n\n` 仅 9 字节，错误状态 `errno=-?\n\n` 也很短）。
- 成功判据是“**第一次读返回的字节去空白后恰好是 `errno=0`**”。

探针 B（`net.Pipe` 可控对端，临时测试，已删除）实测 **[运行实测]**：

| 服务端回复形态 | `configureDevice` 结果 |
|---|---|
| 一次写入 `errno=0\n\n`（标准完整帧） | `err=<nil>`（成功） |
| 只写 `errno=0`（无换行/无结尾空行），连接保持 | `err=<nil>`（`TrimSpace` 后相等，**缺终止符仍判成功**） |
| 分两次写 `errno=` 与 `0\n\n`，首读只拿到前缀 | `err=read: wguser: errno=`（错误，未误判成功） |
| `errno=13\n\n`（对应 EACCES） | `err=read: wguser: errno=13`；`errors.Is(err, os.ErrPermission)=false`、`IsNotExist=false` |
| 只写 `errno=` 后关闭 | `err=read: wguser: errno=` |
| 无回复直接关闭 | `err=EOF`（来自 `conn.Read`） |

两个关键结论：

1. **不完整/分片/错误码回复不会被当成成功**（唯一宽松点是 token 本身完整、
   仅缺空白终止符）；但错误被包装成
   `*os.SyscallError{Op:"read", Err:*errors.errorString("wguser: errno=…")}`，
   内部数字 errno **没有还原为 `syscall.Errno`**——源码中留有
   `// TODO(mdlayher): return actual errno on Linux?`
   （`parse.go:45`；GET 解析器里同样的 TODO 在 `configure.go:104`）。
   因此调用方**不能**用 `errors.Is(err, os.ErrPermission)` 识别用户态
   守护进程返回的 `errno=13`；顶层分派也只认 NotExist，这类错误会终止链。
2. 与参考实现对照 **[上游源码佐证]**：wireguard-go 的 UAPI 服务端
   `Device.IpcHandle`（模块缓存 `.../device/uapi.go:408-456`）对每个请求
   处理后都写状态帧 `errno=0\n\n`（成功，`:453`）或
   `errno=<ErrorCode()>\n\n`（失败，`:451`）并 `Flush()`；
   `IpcGetOperation` 逐行写 `key=value\n`（`uapi.go:51-111`），
   结尾状态帧的第二个 `\n` 即解析器依赖的空行。真实 wireguard-go 本地
   Unix socket 上 9 字节状态通常一次读全，因此单读实现对参考后端是安全的；
   但对其他 UAPI 实现、流分片或异常对端，客户端没有完整性收敛逻辑。

**GET 路径**（`internal/wguser/configure.go:22-72`）：

- `getDevice` 写 `get=1\n\n` 后调用 `parseDevice(conn)`；
- `parseDevice` 用 `bufio.Scanner` 逐行解析，遇到**空行** `break`
  （`:53-56`）；`s.Err()` 非 nil 才返回错误（`:67-69`）。
  注意 `bufio.Scanner` 在 **EOF 时正常结束、`Err()` 返回 nil**——
  所以“没有空行就断开”不会被当作传输错误；
- 解析器对畸形 `key=value`、坏 hex key、坏整数、坏地址/CIDR、非零
  `errno` 会设置 `dp.err` 并最终由 `Device()` 返回
  （`:86-95`、`:100-107` 等）；但**字段缺失/回复截断本身不产生错误**。

探针 B 实测 **[运行实测]**：服务端只发送

```text
private_key=e84b5a6d…52027a
listen_port=12912
fwmark=1
```

随后关闭连接（无空行、无 `errno=0`），`getDevice` 返回
`err=<nil>` 且设备对象 `Name="zzdiag" Type=userspace Port=12912 Mark=1
PrivLen=32`；而完整参考形态（`parse_test.go` 的 `okGet` 夹具，含 3 个
peer 与结尾 `errno=0`）正确解析出 3 个 peer。

这正是题目所述“**回复尚未完整时也没有成功依据**”在读取侧的体现：
对用户态 GET，库可能把截断回复包装成“成功的 Device”；调用方若据此认定
设备状态（进而决定是否配置/报告），缺乏协议完整性保证。缓解手段是：
( a ) 配置后回读并与预期做字段比对（§6）；( b ) 诊断工具用带超时的
完整帧读取并检查终止空行/`errno=0`（§8）；( c ) 对关键操作优先依赖
内核后端的 ACK/结构化 ioctl。

### 5.5 两个平台特有的“非 NotExist 终止”陷阱

- **OpenBSD 只读**：`wgopenbsd.ConfigureDevice` 不执行任何写 ioctl，
  而是先 `Device(name)` 探测设备归属：探测出错则把错误上交（NotExist 可
  回退）；探测成功即返回 `wginternal.ErrReadOnly`
  （`client_openbsd.go:226-234`）。由于 `ErrReadOnly` 是
  `errors.New("driver is read-only")`（`wginternal/client.go:13`），
  不包装 `os.ErrNotExist`，顶层循环在 `client.go:95-96` 的 default 分支
  终止。**结果：OpenBSD 上一个真实存在的内核 wg 设备名永远不会触发
  wguser 回退配置**，即使系统里同时存在同名用户态 socket。README 也明确
  OpenBSD 内核后端 “read-only”（`README.md:17`）。
- **FreeBSD UpdateOnly 掩盖错误**：见 §5.2 表中该行。调用方若对 FreeBSD
  内核设备使用 `UpdateOnly` peer，可能在设备其实因权限等原因不可查时
  收到 `ErrUpdateOnlyNotSupported` 而非真实根因；集成测试以类型+哨兵
  双重条件 skip（`client_integration_test.go:367-371`）。

### 5.6 各后端 `ConfigureDevice` 返回 nil 的准确含义（成功语义清单）

| 后端 | nil 的精确含义 | 原子性/完整性边界 |
|---|---|---|
| Linux 内核 | `buildBatches(cfg)` 产生的**每一批** `WG_CMD_SET_DEVICE` 都通过 `execute(..., Request\|Acknowledge, ...)` 收到 netlink ACK（`client_linux.go:130-142`）；netlink 包校验内核错误码，非 0 会以 `*netlink.OpError` 返回 | 大配置（>256 IP/peer 等，`ipBatchChunk=256`，`configure_linux.go:60-79,82-167`）拆成多条 SET；**中途批次失败则前序批次可能已生效**，且失败错误通常不是 NotExist，不会触发其他后端 |
| Windows 内核 | `DeviceIoControl(IoctlSet)` 返回无错误（`client_windows.go:306`） | 单次 ioctl 提交完整 `Interface+Peers+AllowedIPs` 缓冲；是否内核全部接受取决于 WGNT，库不回读 |
| FreeBSD 内核 | `SIOCSWG` nvlist ioctl 返回 0（`client_freebsd.go:200-214`） | 单次 ioctl；`UpdateOnly` 可能在真正下发前被预检哨兵拦截 |
| OpenBSD 内核 | **永远不会对存在的设备返回 nil**（返回 `ErrReadOnly`）；设备不存在时返回 NotExist 以交给 wguser | 该后端无写能力 |
| 用户态（Unix/Windows） | 单次读缓冲去空白后精确等于 `errno=0`（`parse.go:43-47`） | 参考守护进程在同一连接内处理请求并回状态帧；库每调用新建连接并 `defer Close`（`parse.go:16-20`）；无读满/帧结束校验（§5.4） |

---

## 6. 调用方凭哪些返回值才能认定“目标设备已被操作”

### 6.1 返回值证据分级

1. **`ConfigureDevice` 返回 `nil`** —— 库给出的“配置请求已被链上某个
   后端接受/完成”的**唯一直接信号**。但如 §5.6 所述，它不等价于
   “目标名字对应的设备已按预期改变”：
   - 顶层不告诉你命中了哪个后端（`Client.cs` 私有）；
   - Linux 分批可能部分生效；
   - 用户态 nil 只证明首读 token 为 `errno=0`；
   - OpenBSD 对内核设备根本不可能返回 nil（只会 `ErrReadOnly` 或 NotExist）。
2. **`errors.Is(err, os.ErrNotExist)` 为 true** —— 链上所有后端都未认领
   该名字（或某个后端 NotExist 后链尾仍 NotExist）。可认定**本次没有任何
   后端对该名字执行配置**；注意在 Linux 非特权场景下该结论通常以
   EPERM 形式出现而非 NotExist（§5.3），所以“没拿到 NotExist”不等于
   “设备存在且被操作”。
3. **其他错误**（`errors.Is(err, os.ErrPermission)`、
   `err == wginternal.ErrReadOnly`、`err == wgtypes.ErrUpdateOnlyNotSupported`、
   含 `wguser: errno=` 的错误、netlink/ioctl/pipe 错误）—— 链已在某后端
   终止。多数权限/拒绝类错误表示请求被内核或守护进程拒绝（未生效）；
   但 Linux 分批中途错误存在部分生效可能；`ErrReadOnly` 表示名字被只读
   内核来源认领且配置未下发、也未尝试用户态。**这类返回值既不能证明成功，
   也不能简单证明“完全未变”。**
4. **回读比对成功** —— 最强证据：配置后 `d, err := c.Device(name)`
   成功且 `d.Type` 为预期来源、字段与配置一致。官方集成测试的
   `testConfigure` 正是“配置 → 回读 → 用期望 `wgtypes.Device` 做
   `cmp.Diff`”的闭环（`client_integration_test.go:144-212`），
   大批量用例还回读计数 peer/IP（`:214-391`）。

### 6.2 推荐的确认流程（控制程序应采用）

1. 启动后先 `devs, err := c.Devices()`，建立 `(Name, Type)` 清单；
   对同名多条记录显式保留来源，不假设名字唯一（§7）。
2. 对目标 `name` 调用 `ConfigureDevice`；
   - `err == nil`：记录“库报告成功”，并记录无法从顶层得知的命中来源
     （用下一步回读的 `Type` 近似确认）；
   - `errors.Is(err, os.ErrNotExist)`：判定所有后端均无此设备，
     按“设备不存在”处理（本库不创建设备，`doc.go:5-8`）；
   - 权限类错误：按凭证/能力问题处理，**不要**通过反复换名或重试规避；
   - `ErrReadOnly`：在 OpenBSD 上应改走用户态后端的**独立客户端**
     （直接 `wguser.New()` 或诊断指定来源），而不是期待顶层回退；
   - 其他错误：保留 `%T` 与完整文本用于诊断。
3. 配置后立即 `d, err := c.Device(name)` 回读，核对：
   `d.Type`（期望的实现来源）、`d.Name`、`PrivateKey/PublicKey`
   （注意回读私钥仅内核/特定后端返回；用户态 GET 参考实现会回私钥）、
   `ListenPort`、`FirewallMark`、peer 公钥集合、`ReplacePeers` 语义下的
   peer 数量与各 `AllowedIPs`（顺序可能不同，需排序比较，
   `client_integration_test.go:192-199` 已有范例）。
4. 对关键变更可在配置前后各做一次 `Devices()` 快照对比，确认变化发生在
   **同一个 `(Name, Type)` 身份**上，避免同名异源导致“配置了 A 回读 B”。
5. 给所有 UAPI 调用加超时/上下文边界：本库方法无 `context.Context`，
   Unix `dial` 是无超时 `net.Dial("unix", ...)`（`conn_unix.go:15-17`），
   用户态 SET/GET 的读也没有 deadline；控制程序应在自己的外层用
   goroutine+timer 或诊断探针设置 deadline，避免对端异常时长阻塞。

### 6.3 应当避免的判定方式

- 用 `err == os.ErrNotExist` 直接相等比较代替 `errors.Is`
  （包文档承诺的是 `errors.Is`，`client.go:61-62,85-86`；Windows
  `ERROR_FILE_NOT_FOUND`、`*netlink.OpError` 包装等都需要 `Is` 穿透）。
  FreeBSD `ConfigureDevice` 内部的直接相等是其特例代码（§5.5），
  调用方不应模仿。
- 把 `ConfigureDevice == nil` 当作“已核验生效”而不回读。
- 看到 `EPERM` 就认为“用户态后端也许能用，应该再试一次”——顶层语义下
  不会自动试；调用方若要跨来源尝试，必须显式构造/选择后端并清楚身份边界
  （§7、§8），不能让隐式顺序在同名设备间漂移。
- 把用户态 `errno=13` 文本错误用 `errors.Is(err, os.ErrPermission)`
  判定（实测不成立，§5.4）；应匹配文本或等待库改进 errno 还原。

---

## 7. 身份边界：设备命名与实现来源共同决定

### 7.1 三维身份模型

一个可被控制的 WireGuard 目标在本库中由三个分量共同确定：

1. **名字 `Name`**：调用方使用的接口/适配器名（受各平台长度与字符约束，
   见 §4.7）。它是分派的查找键，但只是**后端内**的键。
2. **实现来源 `Type`**：`wgtypes.DeviceType` 五值
   （`wgtypes/types.go:17-24`）：`LinuxKernel`、`OpenBSDKernel`、
   `FreeBSDKernel`、`WindowsKernel`、`Userspace`；各后端在构造
   `wgtypes.Device` 时写入（§4.4–4.6）。`String()` 分别为
   “Linux kernel”/“OpenBSD kernel”/“FreeBSD kernel”/
   “Windows kernel”/“userspace”（`types.go:27-42`），
   `cmd/wgctrl` 打印 `interface: %s (%s)` 即同时展示名字与来源
   （`cmd/wgctrl/main.go:49-63`）。
3. **端点路径/控制接口 `Endpoint`**（诊断中建议显式化）：
   - Linux 内核：genetlink family `wg` + 接口名/ifindex
     （rtnetlink 侧 ifindex 被解析但 `Device` 不暴露，`parse_linux.go:62-64`）；
   - Windows 内核：SetupDi 设备接口路径（`cachedInterfaces[name]`，
     `client_windows.go:81`）+ WGNT ioctl；
   - BSD 内核：AF_INET socket 上的 `SIOCGWG/SIOCSWG` + group `wg` 成员名；
   - 用户态 Unix：`/var/run/wireguard/<name>.sock` 绝对路径；
   - 用户态 Windows：`\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<name>`
     且 Owner 必须为 LocalSystem。

**身份键因此是 `(Name, Type[, Endpoint])`，而不是 `Name`  alone。**

### 7.2 同名共存是被设计允许的，命中规则是“顺序优先 + NotExist 让渡”

- Linux 注释明确用户态实现“虽然不推荐在 Linux 上使用，但可以使用，
  集成测试也用它”，因此内核与用户态客户端**无条件同时入链**
  （`os_linux.go:26-34`）。这意味着同一主机上 `wg0` 完全可能同时是
  内核接口（kind=wireguard）和 `/var/run/wireguard/wg0.sock`
  （wireguard-go 实例）。Windows/BSD 同理装配双后端。
- `Devices()` 不去重（§4.1），调用方可能看到两条 `Name="wg0"`、
  `Type` 分别为 `LinuxKernel` 与 `Userspace` 的记录。
- 按名 `Device/ConfigureDevice` 的选择规则等价于：

  ```text
  for backend in fixed_order:          # 内核在前，用户态在后
      result = backend.<Op>(name)
      if result == success: 选择该 backend；返回
      if errors.Is(result, os.ErrNotExist): continue
      else: 终止并返回该错误            # 不选择任何 backend 继续
  返回 os.ErrNotExist
  ```

  所以“操作落在谁身上”由**顺序与错误类型**隐式决定：内核后端对该名
  返回成功（或非 NotExist 错误）时，用户态永远不会被触及；只有内核
  明确说“不存在/不是 WG”时才让渡给用户态。
- 顶层 `Client` 没有“返回命中后端”的 API，`Client.cs` 为私有字段
  （`client.go:18`）；外部调用方只能通过成功回读的 `Device.Type`
  间接判断来源，而回读走同一规则，通常与配置命中者一致——但在
  权限门、设备竞态创建/删除、后端状态变化时可能不一致。

### 7.3 身份混淆的具体场景（源码可推出）

1. **非特权 Linux 控制程序**：内核 WG 族存在但所有命令 EPERM（§5.3）。
   操作者以为“`wg0` 不存在所以走用户态”，实际顶层直接把 EPERM 抛给调用方，
   用户态 socket 即使存在也未被尝试；错误文本里没有任何“已尝试/未尝试
   哪个后端”的信息。
2. **OpenBSD 同名双后端**：内核 `wg0` 存在但库的 OpenBSD 内核后端只读
   → 配置返回 `ErrReadOnly`，用户态 `wg0.sock` 同名实例不会被顶层命中
   （§5.5）。调用方若只处理 NotExist/权限，会卡在只读错误上。
3. **`Devices()` 重复名**：列表里两条 `wg0`；调用方若用
   `map[name]Device` 去重或只取第一条，可能把用户态设备的状态当成内核
   设备（或反之）。集成测试按 `d.Name` 分子测试并保留 `d.Type`
   （`client_integration_test.go:78-88`），正是因为每个 `(Name,Type)`
   都是独立驱动、只读驱动会 skip。
4. **用户态名字派生偏差**：`deviceName` 只剥离最后一个扩展名。若 socket
   文件名为 `wg0.conf.sock`，派生出的名字是 `wg0.conf`；若管道枚举返回
   的路径段在不同 Go 平台 `filepath` 语义下解释不同（`conn_windows.go`
   无显式 tag、靠文件名约束在 Windows 编译，但 `deviceName` 是跨平台
   共享代码），名字分量可能与操作者预期不一致。诊断应同时展示原始
   端点路径与派生名。
5. **Windows 管道仿冒/错主**：`ProtectedPrefix\Administrators\WireGuard\`
   前缀本身只是名字；真正的来源信任还包括管道 Owner=LocalSystem 校验
   （§4.5）。诊断把“发现管道”与“可安全拨号”分开报告，才能界定身份。
6. **配置成功但来源不明**：`ConfigureDevice` nil 后若不回读 `Type`，
   调用方无法向审计/上层说明变更发生在内核还是用户态——而这两者的
   持久性、重启行为、权限要求完全不同。

---

## 8. 保留正常回退顺序的诊断方案评估

### 8.1 设计目标与不变量

建议提供一个**只读诊断（doctor/discovery）**能力，满足：

1. **同序**：后端集合与顺序必须与 `newClients()` 完全一致
   （Linux/Win/BSD：内核→用户态；其他 Unix：仅用户态），
   否则诊断结论不能解释生产 `ConfigureDevice` 的行为。
2. **同规则预测**：路由预测严格复制 `client.go:64-74/88-98` 的三分支
   与 `errors.Is(os.ErrNotExist)` 判定，包括“任何其他错误即终端”。
3. **只读**：只调用各后端的 `New()`（构造）、`Devices()`、`Device(name)`
   以及用户态的 `get=1` 原始探针；**绝不调用 `ConfigureDevice`/SET/
   ioctl set**。注意空 `Config{}` 的 `ConfigureDevice` 在 Linux 仍会发
   SET 事务（虽近似 no-op 且在权限门后被拒），不能作为诊断探针。
4. **双视角**：既给出“按生产分派目标名会命中谁/在哪终止”的**路由预测**，
   又绕过短路、逐后端独立报告其发现与探针结果——后者用于暴露被短路
   掩盖的备选后端（§1 结论 3、§7.3 场景 1/2）。
5. **身份显式化**：每条发现输出 `Order / Kind / Name / Type / Endpoint`，
   同名不同源分别成行。
6. **带超时与完整性检查**：所有原始 socket/管道读取设置 deadline；
   用户态 GET 额外记录是否读到终止空行与 `errno=0`、字节数、是否 EOF
   截断（把 §5.4 的探针结论产品化）。
7. **只报告、不改路由**：诊断不得顺手把“权限错误也继续尝试”做成新默认
   行为——那会在同名异源时把配置写到非预期实现（§7）。若未来要增强
   回退策略，应新增“显式指定来源/允许权限错误继续”的 API 与调用方确认，
   而不是改变现有 `Client` 语义。

### 8.2 推荐落地形态

**方案 A（推荐）：在 `wgctrl` 包内新增只读诊断 API + 一个 `cmd/wgctrl-doctor`
命令。** 因为 `Client.cs` 是私有字段、`newClients()` 是包内函数，放在
包内可零漂移复用装配与顺序；`wginternal.Client` 接口已含
`Devices()/Device()`，足够做逐后端探针。示意（设计草图，本任务未落地代码）：

```go
// in package wgctrl
type BackendDiagnostic struct {
    Order        int
    Kind         string // "linux-kernel-genetlink" | "windows-kernel-ioctl" |
                         // "freebsd-kernel-ioctl" | "openbsd-kernel-ioctl" |
                         // "userspace-uapi"
    ConstructOK  bool
    ConstructErr string

    Identities []Identity          // 该后端 Devices() 的全部发现
    Target     *TargetProbe        // 对目标名的只读 Device() 探针与分类

    // 按 client.go 同一规则对目标名做的路由预测
    Route RouteDecision            // "hit" | "continue-not-exist" | "terminal-error"
    Hit   bool                     // 预测中顶层 Device/Configure 会命中本后端
}

type Identity struct {
    Name     string
    Type     wgtypes.DeviceType
    Endpoint string // 可选：需要后端实现可选接口暴露 socket/pipe 路径
}

type TargetProbe struct {
    Found          bool
    DeviceType     wgtypes.DeviceType
    ErrText        string
    IsNotExist     bool
    IsPermission   bool
    IsReadOnly     bool // errors.Is(err, wginternal.ErrReadOnly) 或 == 哨兵
    ErrUpdateOnly  bool
}

type RouteDecision struct {
    Outcome      string // "success-hit:<order>" | "all-not-exist" | "terminal-error-at:<order>"
    TerminalErr  string
    SkippedLater []int  // 因短路未被生产分派到达的后端序号
}

func (c *Client) Diagnose(target string) []BackendDiagnostic { /* 遍历 c.cs */ }
```

`Kind` 可在 `newClients()` 装配时把后端包装成带元数据的结构
（例如 `type namedClient struct { wginternal.Client; kind string }`），
或由平台命令按 `runtime.GOOS` 标注；`Endpoint` 可定义可选接口
`interface{ EndpointHint() string }` 由 `wguser.Client` 增加一个返回
当前发现路径的只读方法（其 `find` 结果已含路径，只是 `Device` 匹配后
未保留）。

命令输出建议：人类可读表格到 stdout，`--json` 输出结构化报告；
退出码建议：

- `0`：目标名至少在一个后端可读且路由预测为 hit（身份明确）；
- `2`：所有后端均 NotExist（设备确实不存在）；
- `3`：在某后端遇到权限/只读/不支持等终端错误（报告根因与未到达的后端）；
- `4`：`wgctrl.New()` 构造失败或诊断自身异常。

**方案 B（轻量、不改库）：** 在同模块新增独立命令，直接按各 `os_*.go`
相同顺序调用 `wglinux.New()` / `wgwindows.New()` / `wgfreebsd.New()` /
`wgopenbsd.New()` / `wguser.New()`（同模块可导入 `internal/...`），
自行复刻路由判定。优点是零侵入；缺点是顺序与三分支规则重复实现，
后续 `client.go`/`os_*.go` 演进时容易漂移，需要在报告/CI 中加一致性检查。

本次的临时探针 A 实际上就是方案 B 的最小原型，已验证其能在本机一次性
产出 §5.3 的关键证据；探针 B 则验证了回复完整性检查的可行性。

### 8.3 诊断算法（与生产分派逐行对齐的伪代码）

```text
reports := []
for i, bc := range clients:                 # clients 来自 newClients()，顺序不变
    r := probe construction + bc.Devices() + bc.Device(target)   # 全只读
    classify(r.err)                          # errors.Is NotExist/Permission；
                                             # 识别 wginternal.ErrReadOnly、
                                             # wgtypes.ErrUpdateOnlyNotSupported
    reports = append(reports, r)

# 路由预测：严格复制 client.go 的 switch
outcome = "all-not-exist"
for i, r := range reports:
    if r.targetErr == nil:
        outcome = "hit at backend#" + i; r.predictedHit = true; break
    if r.isNotExist:
        continue
    outcome = "terminal-error at backend#" + i + ": " + r.errText
    r.predictedTerminal = true
    mark j>i as "not-reached-by-dispatch"
    break

# 附加：对每个 Userspace 身份，可选做带 deadline 的 get=1 完整帧检查
# （读取直到空行/EOF；记录 sawBlankTerminator、sawErrnoZero、truncated）
```

诊断输出中最有操作价值的三行是：

- `route=terminal-error@kernel#0: EPERM` 且
  `userspace#1: target=NotExist (scan dir missing)` —— 告诉操作者：
  顶层控制当前会因权限失败而终止，用户态侧也没有该设备；要让内核路径
  可用需 `CAP_NET_ADMIN`，或先部署/启动用户态后端（但注意即使部署了
  同名 socket，**非特权顶层仍会先被内核 EPERM 短路**——这是现状语义，
  诊断只如实呈现）。
- `route=terminal-error@openbsd-kernel#0: driver is read-only` 且
  `userspace#1: hit` —— 明确指出顶层 `ConfigureDevice` 不会回退，
  若目标是用户态设备需直接使用 wguser 客户端。
- `route=hit@linux-kernel#0 type=LinuxKernel` 且列表中另有
  `userspace#1 name=wg0` —— 警告同名双身份，所有按名配置都落在内核，
  用户态实例不会被操作。

### 8.4 方案评估

| 维度 | 评价 |
|---|---|
| 与现有架构契合度 | 高。`wginternal.Client` 四方法已覆盖只读探针所需；分派规则简单，易复制/复用 |
| 证据价值 | 高。把“错误文本 + errors.Is 分类 + 每后端独立真相 + 预测路由”一次齐活，直接对应本报告 §5/§7 的所有歧义点 |
| 安全性 | 只读、无 SET；需对 UAPI 原始读取设 deadline，避免异常对端挂住 |
| 权限局限 | 诊断进程与控制程序受相同权限门约束：非特权运行时 Linux 内核探针会复现 EPERM——这本身就是要展示的证据；要观察特权路径需以具备 `CAP_NET_ADMIN` 的身份运行诊断 |
| 跨平台 | 逻辑全平台通用；Windows/BSD 的专属错误分类需复用标准库 `errors.Is` 与哨兵比较，不能硬编码 errno 数字 |
| 维护风险 | 方案 A 需给 `wgctrl` 包增加公开 API（后续要维护兼容承诺）；方案 B 有顺序漂移风险。建议方案 A 以 `Diagnose` 只读方法落地，doctor 命令作为其消费者 |
| 不应做的事 | 不在诊断中自动改派、不自动提权、不代发配置、不把截断 GET 当成功；诊断结论只驱动人工/上层决策 |

---

## 9. 跨平台结论总表（以源码为依据）

| 维度 | Linux | Windows | FreeBSD | OpenBSD | 其他 Unix |
|---|---|---|---|---|---|
| 内核后端 | wglinux（genetlink WG 族） | wgwindows（WireGuardNT ioctl） | wgfreebsd（group+nvlist ioctl） | wgopenbsd（group+二进制 ioctl） | 无 |
| 内核构造可用性探测 | 有：家族 NotExist→不入链（`client_linux.go:55-58`） | 无：`New()` 无条件入链 | 无实质探测，socket 成功即入链（TODO 明示） | 同 FreeBSD | — |
| 发现机制 | rtnetlink `IFLA_INFO_KIND=wireguard` 过滤 + 按名 GET | SetupDi `SWD\WireGuard` 枚举 + DEVPKEY 名 + 接口路径 | `SIOCGIFGMEMB` 查 `wg` group | 同左 | — |
| 用户态后端 | wguser：`/var/run/wireguard/*.sock` | wguser：`\\.\pipe\ProtectedPrefix\Administrators\WireGuard\*`，Owner=LocalSystem | wguser：同 Linux Unix 扫描 | 同左 | wguser：同左（唯一后端） |
| 链顺序 | 内核→用户态 | 内核→用户态 | 内核→用户态 | 内核→用户态 | 仅用户态 |
| 不存在→NotExist 映射 | `ENODEV/ENOTSUP` 显式转哨兵 | 枚举未命中返回哨兵；`ERROR_FILE_NOT_FOUND` 经 `Errno.Is` 映射 | `ENXIO/EINVAL`→哨兵 | `ENXIO/ENOTTY`→哨兵 | 用户态扫描/匹配失败→哨兵 |
| 无权错误（典型） | `EPERM`（实测；内核 `GENL_UNS_ADMIN_PERM` 门在先） | `ERROR_ACCESS_DENIED`（CreateFile/IOCTL/管道 Owner 校验） | ioctl errno 透传（如 EPERM/EACCES） | ioctl errno 透传；**配置恒 `ErrReadOnly`（设备存在时）** | socket 目录 `EACCES`/dial 错误 |
| 权限错误是否继续找下一后端 | **否，顶层终止** | **否** | **否**（UpdateOnly 还可能被归一为 `ErrUpdateOnlyNotSupported`） | **否**（`ErrReadOnly` 终止，不回退用户态） | 链尾，直接返回 |
| 配置成功依据 | 全部分批 netlink ACK nil（可能部分生效） | `IoctlSet` DeviceIoControl nil | `SIOCSWG` ioctl nil | 对内核设备无成功路径 | 用户态单读 `errno=0` |
| 回复完整性保障 | netlink ACK + dump 合并 | `ERROR_MORE_DATA` 扩容循环 | 按 `data.Size` 循环 | 按 `data.Size` 循环 + 结构校验 | 依赖 UAPI 帧；SET 单读 token 判定，GET EOF 可截断 |
| 本次运行证据 | 构建/单测通过；非特权探针实测 EPERM 链行为与用户态 NotExist；内核源码佐证 | 仅交叉编译通过（`GOOS=windows build` OK） | 仅交叉编译尝试（cgo 限制）；无运行 | 无运行；源码+单测编译 | Linux 上 wguser 单测/探针覆盖协议 |

---

## 10. 运行证据清单与未获证据项

### 10.1 本次已获得的运行/构建证据

1. **[构建]** 本机 Go 1.24.13：`go build ./...` 通过；`go test ./...`
   全部通过（`wgctrl`、`internal/wglinux`、`internal/wguser`、
   `wgtypes` 等；集成测试因未设 `WGCTRL_INTEGRATION=yesreallydoit`
   自动 skip，`client_integration_test.go:102-113`）。
2. **[构建]** `GOOS=windows`、`GOOS=openbsd` 纯 Go 交叉编译通过；
   `GOOS=freebsd CGO_ENABLED=0` 因 cgo 文件被排除而报
   `wgfreebsd.New` 未定义（环境工具链限制，非代码问题）。
3. **[运行实测]** 非特权（uid 1006，CapEff=0）Linux 主机上探针 A 的
   完整输出见 §5.3：`wglinux.New` 成功且 `ok=true`；内核
   `Device/ConfigureDevice` 对不存在名与 `lo` 均返回 `EPERM`
   （`errors.Is Permission=true`、`NotExist=false`）；wguser 对所有名字
   返回 `os.ErrNotExist`（`/var/run/wireguard` 缺失）；顶层
   `Device/ConfigureDevice` 原样返回内核 EPERM；`Devices()` 返回 0 设备、
   nil 错误。默认沙箱与关闭沙箱两次结果一致。
4. **[运行实测]** 探针 B（`net.Pipe` 临时测试）证实用户态 SET 的六种
   回复形态与 GET 截断被当作成功的行为（§5.4 表格）；完整 `okGet`
   形态解析出 3 个 peer，与 `parse_test.go` 期望一致。
5. **[上游源码佐证]** 核对 Linux v6.8 `netlink.c`/`genetlink.c`
   （权限门与 ENODEV/EOPNOTSUPP 路径，§5.3）与 wireguard-go
   `device/uapi.go`（UAPI 状态帧，§5.4）、`ipc/namedpipe/namedpipe.go`
   （Windows 管道 Owner 校验，§4.5）、`golang.org/x/sys@v0.28.0` 与
   Go 1.24 标准库的错误映射（§4.4）。
6. 取证用临时文件（`scratch-diag/`、
   `internal/wguser/zz_diag_probe_test.go`）已删除；删除后
   `git status` 仅显示本报告为新增，构建与测试复跑通过。

### 10.2 缺少运行证据、需在相应环境补测的部分 **[缺运行证据]**

- **Windows 全链路**：SetupDi 枚举/DEVPKEY 取名、WireGuardNT
  `IoctlGet/IoctlSet`、`CreateFile` 的 `ERROR_ACCESS_DENIED`/
  `ERROR_FILE_NOT_FOUND` 实际分类、命名管道枚举返回形态与
  LocalSystem Owner 校验，均只有源码与交叉编译证据；需在 Windows
  （分别以普通用户/管理员）与安装 WireGuard 或 wireguard-go 的环境验证。
- **FreeBSD/OpenBSD**：`SIOCGIFGMEMB` group 枚举、`SIOCGWG/SIOCSWG`
  的 `ENXIO/EINVAL/ENOTTY/EPERM` 实际 errno、OpenBSD 只读桩
  `ErrReadOnly` 的端到端行为、FreeBSD `UpdateOnly` 预检分支，均未在
  BSD 内核上运行；需 FreeBSD/OpenBSD 虚拟机或对应平台 CI
  （仓库 `.github/workflows/` 下仅有 `linux-test.yml`（`go test -race ./...`）、
  `linux-integration-test.yml`、`static-analysis.yml`，均为 Linux 任务，
  不覆盖 Windows/BSD 运行；本次仅做了 Windows/OpenBSD 交叉编译与
  FreeBSD 的 cgo 构建受限验证）。
- **特权 Linux 路径**：本机无 `CAP_NET_ADMIN`、无真实 wg 接口，未以
  root/能力身份验证“内核 NotExist 回退到 wguser”的完整成功链，也未做
  真实配置下发与回读比对（官方集成测试需
  `WGCTRL_INTEGRATION=yesreallydoit` 且会重置/重配所有检测到的设备，
  不宜在共享 runner 上贸然运行）。
- **真实用户态守护进程双后端共存**：未启动真实 wireguard-go
  （需创建 socket 目录与接口权限）验证 `/var/run/wireguard/<name>.sock`
  的真实帧时序、以及“内核 + 用户态同名”时顶层命中内核的实际效果；
  用户态协议行为目前由单元测试的临时 socket/`net.Pipe` 夹具与上游
  服务端源码佐证。
- **Ubuntu 6.8.0-151 与 torvalds v6.8 源码的逐补丁差异**未比对；
  但实测 EPERM 行为与 v6.8 权限门源码一致，结论不受影响。

### 10.3 审阅者可复现的最小步骤

```bash
# 1) 基线构建与单测（不需要特权）
go build ./...
go test ./...

# 2) 跨平台编译
GOOS=windows CGO_ENABLED=0 go build ./...
GOOS=openbsd  CGO_ENABLED=0 go build ./...

# 3) 非特权观察 Linux 分派（思路；本次探针已删除，可按 §2.2 重建）
#    程序内调用 wglinux.New()/wguser.New()/wgctrl.New()，
#    对 "wg-not-exist" 分别调用 Device/ConfigureDevice，
#    用 errors.Is(err, os.ErrNotExist|os.ErrPermission) 分类并打印 %T。
id; grep CapEff /proc/self/status; ls -ld /var/run/wireguard 2>&1

# 4) 协议解析/回复形态：仓库自带测试
go test ./internal/wguser/ -v
go test . -run 'TestClientDevice|TestClientConfigureDevice' -v

# 5) 受控的 UAPI 回复边界（本次探针 B 的形态）：
#    在 package wguser 临时测试中用 net.Pipe 服务端写
#    "errno=0\n\n" / "errno=0" / "errno=" 分片 / "errno=13\n\n"，
#    驱动 c.configureDevice(name, wgtypes.Config{}) 观察返回。

# 6) 可选：上游内核源码核对
curl -s https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/drivers/net/wireguard/netlink.c?h=v6.8
curl -s https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/net/netlink/genetlink.c?h=v6.8
```

---

## 11. 给控制程序（调用方）的落地建议

1. **把 `(Name, Type)` 作为设备身份主键**；`Devices()` 结果按来源保留，
   不要用名字去重；日志/审计同时记录 `d.Type.String()`。
2. **配置闭环用“Configure nil + Device 回读比对”**，并在回读中校验
   `Type` 与预期来源一致；大批量配置按集成测试方式回读计数。
3. **错误处理三分支**：`errors.Is(err, os.ErrNotExist)` → 设备不存在
   （本库不创建）；`errors.Is(err, os.ErrPermission)` 或平台权限文本 →
   凭证/能力问题，终止并告警；`err == wginternal.ErrReadOnly` →
   OpenBSD 内核只读，若目标是用户态需直接使用 `wguser`；其余错误保留
   类型与文本。不要依赖用户态 `errno=N` 的 `errors.Is` 权限映射。
4. **理解非特权 Linux 的现状**：内核权限门在先，EPERM 会短路用户态回退；
   控制程序应以具备 `CAP_NET_ADMIN` 的身份运行内核路径，或在明确需要
   用户态后端时**显式**构造 `wguser.Client`（或未来使用 §8 的诊断/
   来源选择 API），而不是依赖顶层隐式回退。
5. **上线前运行只读 doctor**（§8 方案 A）：在目标主机上留存
   “后端构造、身份清单、路由预测、错误分类、回复完整性”证据，
   尤其在同时存在内核与用户态 WireGuard 的主机上，用它确认
   `ConfigureDevice` 实际会命中的身份。
6. **为所有无 context 的库调用加外层超时**；对用户态关键读取考虑
   自行做完整帧校验（读到终止空行/`errno=0`）。

---

## 附录 A：关键源码位置索引

- 顶层分派：`client.go:22-31`（New）、`client.go:34-42`（Close）、
  `client.go:45-57`（Devices 聚合）、`client.go:63-77`（Device 回退）、
  `client.go:87-101`（ConfigureDevice 回退）。
- 平台装配：`os_linux.go:13-36`、`os_windows.go:13-27`、
  `os_freebsd.go:13-33`、`os_openbsd.go:13-33`、`os_userspace.go:13-20`。
- 后端接口/哨兵：`internal/wginternal/client.go:10-21`。
- Linux 内核：`internal/wglinux/client_linux.go:32-70`（New/家族探测）、
  `:78-100`（Devices）、`:103-125`（Device）、`:128-145`（Configure）、
  `:149-180`（execute 错误映射）、`:183-272`（rtnetlink 发现/kind 过滤）；
  `internal/wglinux/configure_linux.go:20-47`（属性编码）、
  `:60-167`（分批）；`internal/wglinux/parse_linux.go:21-100`。
- 用户态：`internal/wguser/client.go:23-31`（New）、`:37-54`（Devices）、
  `:57-72`（Device）、`:75-90`（Configure）、`:93-95`（deviceName）；
  `internal/wguser/conn_unix.go:15-51`（dial/find/socket 扫描）；
  `internal/wguser/conn_windows.go:16-82`（管道前缀/dial  Owner/find）；
  `internal/wguser/parse.go:15-50`（configureDevice 单读 errno 判定）、
  `:53-101`（writeConfig）；`internal/wguser/configure.go:22-45`
  （getDevice 来源标记）、`:48-72`（parseDevice EOF/空行结束）、
  `:98-136`（errno/字段解析）。
- Windows 内核：`internal/wgwindows/client_windows.go:33-39`（enumerator）、
  `:41-85`（缓存刷新）、`:87-111`（interfaceHandle/错误）、
  `:114-128`（Devices）、`:141-229`（Device/IoctlGet）、
  `:232-307`（Configure/IoctlSet）。
- FreeBSD：`internal/wgfreebsd/client_freebsd.go:43-61`（New）、
  `:69-114`（Devices/group）、`:117-165`（Device/映射）、
  `:168-215`（Configure/UpdateOnly 特例/映射）、`:219-253`（名长/ioctl）。
- OpenBSD：`internal/wgopenbsd/client_openbsd.go:38-56`（New）、
  `:64-107`（Devices）、`:110-158`（Device/映射）、
  `:225-234`（Configure 只读 ErrReadOnly）、`:238-268`（名长/ioctl）。
- 类型/错误：`wgtypes/types.go:17-24`（DeviceType）、`:45-69`（Device）；
  `wgtypes/errors.go:7-9`（ErrUpdateOnlyNotSupported）。
- 契约与确认模式：`client.go:59-86`（文档契约）、
  `client_test.go:69-225`（分派表）、
  `client_integration_test.go:22-129`（集成客户端/NotExist 测试）、
  `:144-212`（配置+回读比对）、`:334-391`（UpdateOnly 平台 skip）、
  `:410-420`（ErrReadOnly skip）；`cmd/wgctrl/main.go`（只读 CLI）。
- 依赖/上游：`github.com/mdlayher/netlink@v1.7.2/errors.go:50-104`
  （OpError/Unwrap）；`golang.org/x/sys@v0.28.0/windows/aliases.go:11`
  （Errno 别名）；Go 1.24 `src/syscall/syscall_unix.go:120-131`、
  `src/syscall/syscall_windows.go:170-194`（Errno.Is 映射）；
  `golang.zx2c4.com/wireguard@v0.0.0-20231211153847-12269c276173/device/uapi.go:51-111,408-456`
  （UAPI GET/SET 帧）、`/ipc/namedpipe/namedpipe.go:143-184`
  （管道 Owner 校验）。
- 内核：Linux v6.8 `drivers/net/wireguard/netlink.c:54-70`
  （lookup_interface ENODEV/EOPNOTSUPP）、`:513-521`（set 特权检查）、
  `:610-634`（genl ops `GENL_UNS_ADMIN_PERM`/family）；
  `net/netlink/genetlink.c:1154-1195`（权限门先于分派）。

## 参考来源

- Linux 内核 v6.8 源码（git.kernel.org 官方仓库，本次 curl 核对）：
  - <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/drivers/net/wireguard/netlink.c?h=v6.8>
  - <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/net/netlink/genetlink.c?h=v6.8>
- Linux Kernel documentation — WireGuard netlink specification：
  <https://docs.kernel.org/7.2/netlink/specs/wireguard.html>
- WireGuard 跨平台用户态配置协议说明：
  <https://www.wireguard.com/xplatform/>
- 本仓库 README（平台后端矩阵，OpenBSD read-only 说明）：
  `README.md:10-30`
