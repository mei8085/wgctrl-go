# WireGuard 多后端遥测一致性诊断报告

**文件**：`wireguard-telemetry-evidence.md`
**诊断对象**：`golang.zx2c4.com/wireguard/wgctrl`（任务分支 `task/795`）
**基线修订**：`a9ab2273dd1075ea74b88c76f8757f8b4003fcbf`（`a9ab227 go.mod: bump dependencies, adjust CI builds`，工作区起始为 clean）
**诊断时间**：2026-12-04（UTC）
**诊断环境**：Linux 6.8.0-151-generic x86_64；`go1.24.13 linux/amd64`；模块依赖见 `go.mod`（`golang.org/x/sys v0.28.0`、`github.com/mdlayher/netlink v1.7.2`、`golang.zx2c4.com/wireguard v0.0.0-20231211153847-12269c276173`）
**结论性质**：静态源码诊断 + 可执行边界复算 + 对真实解析函数的探针验证；未连接真实 WireGuard 设备（环境内无设备/无容器），设备侧协议事实以仓库内解析代码、系统 UAPI 头文件 `/usr/include/linux/wireguard.h` 与依赖中的 wireguard-go 输出端源码为权威依据。

---

## 1. 结论摘要

WireGuard 监控把五个后端（Linux 内核 netlink、用户态 UAPI 文本、FreeBSD nvlist、OpenBSD ioctl 结构、Windows WireGuardNT IOCTL）的计数器与最近握手时间放进同一个 `wgtypes.Device/Peer` 视图。诊断确认：

1. **所有后端的计数器在协议/ABI 层都是无符号 64 位**（范围 `[0, 2^64-1]` = `[0, 18446744073709551615]`），但公共类型 `wgtypes.Peer.ReceiveBytes/TransmitBytes` 是**有符号 `int64`**（范围 `[-2^63, 2^63-1]`）。
2. 四个二进制后端（Linux/FreeBSD/OpenBSD/Windows）用 `int64(uint64)` 直接做位重解释：计数器 ≥ `2^63` 时公共字段变成**负数**（`2^63 → -9223372036854775808`，`2^64-1 → -1`）。这不是负流量，而是同一 64 位位模式的有符号解释；转换是双射，**原始无符号值可由 `uint64(legacy)` 精确还原**。
3. 用户态文本后端（`internal/wguser/parse.go`）用 `strconv.ParseInt(..., 64)` 解析十进制计数器：≥ `2^63` 的合法 UAPI 输出会**解析报错并设置 `dp.err`，导致整个 `parseDevice` 失败、该设备的全部 peer 从视图中消失**（fail-closed 到设备级，而不是给出负值）。已用真实 `parseDevice` 探针复现。
4. 握手时间的"未知/从未握手"在各后端都有零值编码（`(0,0)`、缺失属性、`FILETIME==0`、全零 timespec），转换后统一落到 `time.Time{}` 零值——**在"从未握手"这一正常编码上五后端一致**。但用户态与 OpenBSD 解析器使用 `sec>0 && nsec>0` 谓词，会把**恰好落在整秒边界（`nsec==0`）的真实握手**错误塌缩为零时间（误报"从未握手"）；Linux（`sec>0 || nsec>0`）与 FreeBSD（仅 `secs==0 && nsecs==0` 才为零）能正确保留。已用真实解析函数探针复现用户态与 Linux 两条路径。
5. 本仓库的解析/转换代码中**没有任何地方把缺失时间替换成 `time.Now()`**，因此库本身不会产生"刚完成握手"的假阳性；`cmd/wgctrl` 参考视图直接打印 `time.Time.String()`，零值会显示为 `0001-01-01 00:00:00 +0000 UTC`，而朴素 `time.Since(zero)` 会饱和到约 292 年——"刚握手"式误读只可能发生在不区分零值状态的监控呈现层。报告第 7 节给出的 `wgtelemetry` 诊断呈现层把 `valid / absent / collapse-risk` 做成显式状态，从类型上杜绝此类冒充。
6. 缺陷可清晰分为两类：
   - **实现缺陷**（解析器谓词/有符号解析/错误粒度/忽略读错误/呈现层直接打印）：可在不改变 `wgtypes` 公共 API 的前提下修复，第 7.3 节给出兼容补丁片段。
   - **接口表达能力限制**（`wgtypes.Peer` 用 `int64` 承载 u64 计数器、用单个零值 `time.Time` 承载多种"无时间"语义）：这是公共类型契约的表达力边界；好在计数器位信息在重解释中未丢失，新增的 `wgtelemetry` 适配层可在**完全不动现有调用**的前提下恢复真值并标注状态。

**已交付的可执行方案**：新增纯增量包 [`wgtelemetry/`](wgtelemetry)（`telemetry.go` + `telemetry_test.go`，全部测试通过），提供 `Counter`（u64 真值 + legacy int64 + `Wide` 标记）、`Handshake`（三态 + 后端塌缩风险）、`Finding`（缺陷/限制分类）与 JSON DTO `PeerTelemetry`，以及安全渲染器 `RenderDevice`。未修改任何既有文件（`git status` 仅新增 `wgtelemetry/` 与 `scripts/`），现有调用方兼容性不受影响。

### 关键判定一览

| 后端 | 计数器原始类型/范围 | 计数器进入公共类型的方式 | 越界（≥2^63）后的表现 | 握手时间原始表示 | "无握手"语义 | 整秒握手(nsec=0) |
|---|---|---|---|---|---|---|
| Linux 内核 netlink | `NLA_U64`，u64 `[0,2^64-1]`（`/usr/include/linux/wireguard.h`） | `int64(ad.Uint64())`（`parse_linux.go:119-121`） | 静默变负；探针实测 MaxU64→`-1`、2^63→`-9223372036854775808` | `struct __kernel_timespec`（16B，两个 int64） | 属性缺失或全零 → 零 `time.Time`（两种均实测） | **正确**：`||` 谓词，探针实测 `2023-11-14T22:13:20Z` |
| 用户态 UAPI（wireguard-go 等） | 文本十进制，输出端 `atomic.Uint64` 的 `%d`，域 u64（依赖源码 `device/uapi.go:119-120`） | `strconv.ParseInt(,10,64)`（`wguser/parse.go:164-166,216-228`） | **解析错误 → `dp.err` → 整个设备解析失败**；探针实测两条边界均报错 | `last_handshake_time_sec/nsec` 十进制；输出端来自 `atomic.Int64` 的 UnixNano 拆分 | 输出 `(0,0)` → 零时间 | **被塌缩为零**：`&&` 谓词，探针实测整秒输入 → `IsZero=true` |
| FreeBSD 内核 nvlist | nv 数字解码为 `uint64`（`nv/decode.go:45-47`），域 u64 | `int64(v.(uint64))`（`client_freebsd.go:404,408`） | 静默变负（同一位重解释表达式，边界脚本复算） | binary blob：两个小端 int64（sec,nsec）（`parseTimestamp`，`:359-373`） | `secs==0 && nsecs==0` → 零时间；键缺失则保持零值 | **正确**（仅双零才判无；但读错误被忽略、硬编码小端/16B） |
| OpenBSD 内核 ioctl | `struct wg_peer_io` 中 `Txbytes/Rxbytes uint64`（生成绑定 `defs_openbsd_amd64.go:59-60`、`defs_openbsd_386.go`） | `int64(pio.Rxbytes/Txbytes)`（`client_openbsd.go:251-252`） | 静默变负（同上） | `struct timespec`：amd64 两个 int64；386 `Sec int64, Nsec int32` | 零 timespec 时 `&&` 谓词为假 → 零时间 | **被塌缩为零**：`client_openbsd.go:258` 的 `&&` 谓词（注释自称与 Linux 一致，实际相反） |
| Windows WireGuardNT | `ioctl.Peer.TxBytes/RxBytes uint64`（`configuration_windows.go:43-44`） | `int64(p.TxBytes/RxBytes)`（`client_windows.go:200-201`） | 静默变负（同上） | `LastHandshake uint64` FILETIME（100ns tick，1601 纪元） | `p.LastHandshake != 0` 守卫；0 → 保持零时间 | **正确**（不经过 sec/nsec 谓词；FILETIME 在 100ns 网格上精确） |
| 公共类型 `wgtypes.Peer` | `ReceiveBytes/TransmitBytes int64`（`wgtypes/types.go:188-191`） | — | 类型契约只能表达 `[-2^63,2^63-1]` | `LastHandshakeTime time.Time`，零值=无握手（`types.go:180-185`） | 单哨兵承载"从未/未知/缺失" | 取决于后端转换，见上 |

---

## 2. 诊断对象与统一视图数据流

### 2.1 仓库内的"同一视图"

顶层 `wgctrl.Client` 在每个操作系统上注册一个或多个后端，`Devices()` 把各后端结果**拼接进同一个 `[]*wgtypes.Device`**：

- `client.go:45-57`：`for _, wgc := range c.cs { devs, err := wgc.Devices(); ... out = append(out, devs...) }`——任一后端返回错误，整个聚合调用直接失败。
- `os_linux.go:18-35` / `os_freebsd.go` / `os_openbsd.go` / `os_windows.go`：每个平台都先注册内核后端，再注册 `wguser`（用户态 UAPI）客户端。也就是说，即便在生产 Linux 主机上，视图也可能同时包含 `LinuxKernel` 与 `Userspace` 两类行；Windows 上同时有 `WindowsKernel` 与 `Userspace`。
- 仓库自带的统一呈现参考 `cmd/wgctrl/main.go:65-84` 对所有后端使用同一个 `printPeer`：

```go
fmt.Printf(f, p.PublicKey.String(), p.Endpoint.String(), ipsString(p.AllowedIPs),
    p.LastHandshakeTime.String(),   // 零值 -> "0001-01-01 00:00:00 +0000 UTC"
    p.ReceiveBytes, p.TransmitBytes) // int64 直接 %d -> 越界时打印负数
```

监控系统若以 `wgctrl.Devices()` + `wgtypes.Peer` 为数据源，就正好处于题目描述的"不同后端计数器和最近握手时间放进同一视图"的位置。

### 2.2 数据流与转换点

```
设备/内核 ABI 事实 (u64 计数器; timespec/FILETIME/UAPI sec+nsec)
        │  各后端解析器（internal/wglinux|wguser|wgfreebsd|wgopenbsd|wgwindows）
        ▼
wgtypes.Device / wgtypes.Peer   ← 公共类型：int64 计数器 + time.Time 零值哨兵
        │  wgctrl.Client.Devices() 聚合（client.go）
        ▼
监控视图 / cmd/wgctrl / 外部仪表盘（%d 直印、time.Since、速率差分）
        │  本报告新增的可选诊断层
        ▼
wgtelemetry.PeerReport / PeerTelemetry（u64 真值 + Wide 标记 + 时间三态 + Findings）
```

本次诊断覆盖了上图中每一个转换点的实际代码，并对边界算术用独立程序复算、对两个可在本机运行的解析器（`wguser`、`wglinux`）做了真实函数探针。

---

## 3. 各后端解析与转换的逐项诊断

### 3.1 公共类型：表达能力的源头

`wgtypes/types.go:180-191`：

```go
// LastHandshakeTime ... A zero-value time.Time indicates that no handshake
// has taken place with this peer.
LastHandshakeTime time.Time

// ReceiveBytes indicates the number of bytes received from this peer.
ReceiveBytes int64

// TransmitBytes indicates the number of bytes transmitted to this peer.
TransmitBytes int64
```

两个关键事实：

- WireGuard 全部后端的计数器都是**无符号 64 位**（见 3.2–3.6 的 ABI/源码证据）。`int64` 的正数域只到 `2^63-1`，协议域的上半段 `[2^63, 2^64-1]` 在类型层面无法以"正字节数"表达。
- `time.Time` 本身能表达的时间范围远超需求（内部为 int64 纳秒），但公共契约只用**零值一个哨兵**表示"没有握手"。它无法区分：后端明确报告"从未握手"（零编码）、属性缺失、解析器把真实时间塌缩成零、或数据损坏。这是接口表达能力限制，而非 `time.Time` 类型本身的限制。

### 3.2 Linux 内核 netlink（`internal/wglinux`）

**协议事实依据**（系统 UAPI 头，SDK 证据）`/usr/include/linux/wireguard.h` 的 `WG_CMD_GET_DEVICE` 文档树明确：

```
WGPEER_A_LAST_HANDSHAKE_TIME: NLA_EXACT_LEN, struct __kernel_timespec
WGPEER_A_RX_BYTES: NLA_U64
WGPEER_A_TX_BYTES: NLA_U64
```

`struct __kernel_timespec` 为两个 64 位整数（`tv_sec`、`tv_nsec`），16 字节；头文件同时说明 dump 可能把同一 peer 的 allowed-IPs 片段拆到后续消息、接收方需合并——`parseDevice/mergeDevices`（`parse_linux.go:21-50,293-303`）正是为此设计，且合并时只补 `AllowedIPs`，计数器/时间以首个完整 peer 消息为准（符合 UAPI"续片只含 public_key + allowedips"的约定）。

**转换代码** `parse_linux.go:116-121`：

```go
case unix.WGPEER_A_LAST_HANDSHAKE_TIME:
    ad.Do(parseTimespec(&p.LastHandshakeTime))
case unix.WGPEER_A_RX_BYTES:
    p.ReceiveBytes = int64(ad.Uint64())
case unix.WGPEER_A_TX_BYTES:
    p.TransmitBytes = int64(ad.Uint64())
```

`parseTimespec`（`:256-289`）同时接受 8 字节（两个 int32）与 16 字节（两个 int64）布局，核心谓词为（`:283`）：

```go
// Only set fields if UNIX timestamp value is greater than 0, so the
// caller will see a zero-value time.Time otherwise.
if sec > 0 || nsec > 0 {
    *t = time.Unix(sec, nsec)
}
```

该 `||` 谓词正确处理 `(sec>0,nsec=0)`（整秒握手）。仓库自有测试 `Test_parseTimespec`（`parse_linux_test.go:534-540`）显式断言 `timespec64{Sec:1}`（即 `(1,0)`）→ `time.Unix(1,0)`，并覆盖全零 → 零值、坏长度 → 错误。

**实测探针**（临时测试驱动真实 `parseDeviceLoop`，日志保存于 `scripts/scratch-wglinux-output.txt`）：

```
Linux maxUint64 RX -> ReceiveBytes=-1 (raw uint64=18446744073709551615)
Linux 2^63   TX -> TransmitBytes=-9223372036854775808 (raw uint64=9223372036854775808)
Linux whole-second hs (1700000000,0) -> 2023-11-14T22:13:20Z IsZero=false
Linux omitted handshake attribute -> 0001-01-01T00:00:00Z IsZero=true RX=7
Linux zeroed timespec attr -> 0001-01-01T00:00:00Z IsZero=true
```

即：时间路径在三种"无/有"输入下都正确；计数器路径的负数重解释被真实代码确认。注意 `ad.Uint64()` 自身会校验属性长度为 8（`netlink/attribute.go`），长度异常会进入 `ad.Err()` 并使整个设备返回错误（如现有 `TestLinuxClientDevicesError/"bad peer last handshake time"` 用 1 字节 timespec 触发）。

### 3.3 用户态 UAPI 文本（`internal/wguser` + wireguard-go 输出端）

`wguser` 通过 Unix socket 发送 `get=1\n\n`，按 `key=value` 解析（`parse.go:48-72`）。**输出端权威类型**来自依赖中的参考实现 wireguard-go（`golang.zx2c4.com/wireguard@v0.0.0-20231211153847-.../device/uapi.go:113-120`）：

```go
nano := peer.lastHandshakeNano.Load()      // peer.go:26: lastHandshakeNano atomic.Int64
secs := nano / time.Second.Nanoseconds()
nano %= time.Second.Nanoseconds()
sendf("last_handshake_time_sec=%d", secs)
sendf("last_handshake_time_nsec=%d", nano)
sendf("tx_bytes=%d", peer.txBytes.Load())  // peer.go:24-25: txBytes/rxBytes atomic.Uint64
sendf("rx_bytes=%d", peer.rxBytes.Load())
```

握手时间在握手完成时由 `peer.lastHandshakeNano.Store(time.Now().UnixNano())`（`device/timers.go:183`）写入；无握手时为零，输出 `sec=0,nsec=0`。计数器是 `atomic.Uint64`，`%d` 输出完整 u64 十进制。

**接收端转换** `parse.go:151-166`：

```go
case "last_handshake_time_sec":
    dp.hsSec = dp.parseInt(value)
case "last_handshake_time_nsec":
    dp.hsNano = dp.parseInt(value)
    // ... if both fields were set to 0, assume ... never had a successful handshake
    if dp.hsSec > 0 && dp.hsNano > 0 {
        p.LastHandshakeTime = time.Unix(int64(dp.hsSec), int64(dp.hsNano))
    }
case "tx_bytes":
    p.TransmitBytes = dp.parseInt64(value)
case "rx_bytes":
    p.ReceiveBytes = dp.parseInt64(value)
```

其中 `parseInt64`（`:216-228`）是 `strconv.ParseInt(s, 10, 64)`；`parseInt`（`:201-213`）是 `strconv.Atoi`，结果存入 `int`（在 `GOARCH=386` 上为 32 位）。解析器把错误存入 `dp.err`，而 `Device()`（`:86-95`）在 `dp.err != nil` 时返回 `nil, dp.err`；`wguser.Client.Devices`（`client.go:31-43`）遇到任一设备错误即 `return nil, err`。

**真实 `parseDevice` 探针结果**（`scripts/scratch-wguser-output.txt`）：

```
CASE counter-2p63 (tx=9223372036854775808, rx=1, hs=(1700000000,0))
  parseDevice err = strconv.ParseInt: parsing "9223372036854775808": value out of range
CASE counter-maxuint64 (tx=rx=18446744073709551615, hs=(...,123456789))
  parseDevice err = strconv.ParseInt: parsing "18446744073709551615": value out of range
CASE whole-second-handshake-nsec0 (hs=(1700000000,0), tx=42, rx=7)
  parseDevice err = <nil>
  Peer ReceiveBytes=7 TransmitBytes=42 LastHandshakeTime=0001-01-01T00:00:00Z IsZero=true
CASE ordinary-handshake (hs=(1700000000,123456789))
  parseDevice err = <nil>
  Peer ... LastHandshakeTime=2023-11-14T22:13:20.123456789Z IsZero=false
```

这直接证实了两个缺陷：合法 u64 边界计数器使**整个设备解析失败**；整秒真实握手被报成"从未握手"。

另有两个次要健壮性问题：

- `dp.hsSec/hsNano` 是 `deviceParser` 级累积字段（`parse.go:81`），不在 peer 间重置。当前协议保证每个 peer 都按 sec→nsec 成对输出，故正常流不受影响；但对乱序/缺字段的畸形流，存在用上一 peer 残留值组合的风险。
- 32 位构建上 `Atoi` 对 `last_handshake_time_sec ≥ 2147483648`（2038-01-19 之后的秒值）会失败并置 `dp.err`（见 4.3 的 386 实跑）。当前年代秒值约 1.78e9 尚在 int32 内。

### 3.4 FreeBSD 内核 nvlist（`internal/wgfreebsd`）

nv 解码把 `NV_TYPE_NUMBER` 统一转为 Go `uint64`（`internal/wgfreebsd/internal/nv/decode.go:45-47`：`value = uint64(C.nvlist_get_number(...))`）。`parsePeer`（`client_freebsd.go:376-419`）：

```go
if v, ok := v["last-handshake-time"]; ok {
    p.LastHandshakeTime = parseTimestamp(v.([]byte))
}
...
if v, ok := v["rx-bytes"]; ok {
    p.ReceiveBytes = int64(v.(uint64))
}
if v, ok := v["tx-bytes"]; ok {
    p.TransmitBytes = int64(v.(uint64))
}
```

计数器与 Linux 相同的 u64→int64 重解释。时间解析（`:359-373`）：

```go
func parseTimestamp(b []byte) time.Time {
    var secs, nsecs int64
    buf := bytes.NewReader(b)
    // TODO(stv0g): Handle non-little endian machines
    binary.Read(buf, binary.LittleEndian, &secs)
    binary.Read(buf, binary.LittleEndian, &nsecs)
    if secs == 0 && nsecs == 0 {
        return time.Time{}
    }
    return time.Unix(secs, nsecs)
}
```

语义评价：双零→零时间（与"从未握手"一致）；`(sec>0,nsec=0)` 会正确构造整秒时间（无 `&&` 塌缩）。风险点是 `binary.Read` 的错误被忽略、布局硬编码为两个小端 int64（16 字节）；若 blob 长度不足或运行在大端架构，会得到部分/字节交换的时间且无错误上抛。FreeBSD 主流 amd64/arm64 上该布局与内核 `struct timespec` 一致，当前无实际故障。该包依赖 cgo 与 `-lnv`，本 Linux 环境无法编译运行其测试，故 FreeBSD 结论基于源码 + 同一转换表达式的独立复算（第 4 节）+ 纯 Go 包跨目标构建。

### 3.5 OpenBSD 内核 ioctl（`internal/wgopenbsd`）

生成绑定 `internal/wgopenbsd/internal/wgh/defs_openbsd_amd64.go:51-63`：

```go
type Timespec struct {
    Sec  int64
    Nsec int64
}
type WGPeerIO struct {
    ...
    Txbytes          uint64
    Rxbytes          uint64
    Last_handshake   Timespec
    Aips_count       uint64
}
```

386 变体（`defs_openbsd_386.go`）中 `Timespec{Sec int64; Nsec int32}`、`WGPeerIO.Txbytes/Rxbytes` 仍为 `uint64`。转换在 `client_openbsd.go:249-264`：

```go
p := wgtypes.Peer{
    ReceiveBytes:    int64(pio.Rxbytes),
    TransmitBytes:   int64(pio.Txbytes),
    ProtocolVersion: int(pio.Protocol_version),
}
// Only set last handshake if a non-zero timespec was provided, matching
// the time.Time.IsZero() behavior of internal/wglinux.
if pio.Last_handshake.Sec > 0 && pio.Last_handshake.Nsec > 0 {
    p.LastHandshakeTime = time.Unix(
        pio.Last_handshake.Sec,
        int64(pio.Last_handshake.Nsec), // Conversion required for GOARCH=386.
    )
}
```

两处问题：

- 计数器同样是 u64→int64 重解释（越界变负）。
- 握手谓词是 `&&`，与 `wguser` 相同的整秒塌缩缺陷；而注释声称"matching ... internal/wglinux"，但 wglinux 实际使用 `||` 且有 `(1,0)` 测试——注释与代码事实不符，属于跨后端不一致的直接证据。

OpenBSD 包带 `//go:build openbsd` 约束，本机无法执行其测试；`GOOS=openbsd GOARCH=amd64 go build ./...` 交叉编译通过（见第 8 节）。

### 3.6 Windows WireGuardNT IOCTL（`internal/wgwindows`）

`internal/wgwindows/internal/ioctl/configuration_windows.go:35-48` 的线结构：

```go
type Peer struct {
    Flags               PeerFlag
    ProtocolVersion     uint32
    PublicKey           [32]byte
    PresharedKey        [32]byte
    PersistentKeepalive uint16
    _                   uint16
    Endpoint            RawSockaddrInet
    TxBytes             uint64
    RxBytes             uint64
    LastHandshake       uint64   // Windows FILETIME: 100ns ticks since 1601-01-01 UTC
    AllowedIPsCount     uint32
    _                   [4]byte
}
```

转换在 `client_windows.go:200-204`：

```go
peer.TransmitBytes = int64(p.TxBytes)
peer.ReceiveBytes = int64(p.RxBytes)
if p.LastHandshake != 0 {
    peer.LastHandshakeTime = time.Unix(0, int64((p.LastHandshake-116444736000000000)*100))
}
```

- 计数器同样的 u64→int64 重解释。
- 时间是规范的 FILETIME→Unix 纳秒换算：`116444736000000000` 是 1601→1970 的 100ns tick 偏移；先减偏移、再 `×100` 把 100ns tick 换成纳秒，交给 `time.Unix(0, nsec)`。`LastHandshake==0` 守卫保证"无握手"保持零时间，不会变成当前时间。
- 边界复算（第 4.4）：现代时间范围内换算精确（2024-03-15T12:00:00Z ↔ FILETIME `133549776000000000` 往返一致）；但表达式的乘法/减法在 **uint64** 域进行、最后把纳秒转 **int64**，当真实时间晚于约 **2262-04-11T23:47:16Z**（纳秒值越过 `2^63`）时结果会被重解释为 1970 年前的错误时间。这是"int64 纳秒公共时间表示"的远期表达限制，对当前所有真实握手无影响。

### 3.7 后端数值范围与未知时间语义（汇总判定）

**计数器可表达范围**（协议事实域 → 公共视图实际承载）：

| 后端 | 源头类型 | 源头可表达范围 | 到达 `wgtypes` 后的实际有效范围 | 信息是否可恢复 |
|---|---|---|---|---|
| Linux | `__u64` 属性 | `0 .. 2^64-1` | 数值字段按位解释为 `int64`；`[0,2^63-1]` 为正确正计数，`[2^63,2^64-1]` 显示为 `[-2^63,-1]` | 可：`uint64(p.ReceiveBytes)` 精确还原 |
| 用户态 | UAPI 十进制文本（u64 `%d`） | `0 .. 2^64-1`（线格式为任意十进制整数） | `ParseInt(64)` 只接受 `0 .. 2^63-1`；越界即错误，**无 Peer 产出** | 当前调用路径不可恢复（设备级失败）；改为 `ParseUint`+重解释后可恢复 |
| FreeBSD | nv number `uint64` | `0 .. 2^64-1` | 同 Linux 重解释 | 可 |
| OpenBSD | C `uint64_t` 结构字段 | `0 .. 2^64-1` | 同 Linux 重解释 | 可 |
| Windows | IOCTL `uint64` 字段 | `0 .. 2^64-1` | 同 Linux 重解释 | 可 |

**未知/缺失握手时间的语义**：

- **明确"从未握手"**：Linux（属性缺失或全零 timespec）、用户态（`(0,0)`）、FreeBSD（blob 双零或键缺失）、OpenBSD（零 timespec）、Windows（FILETIME=0）——全部映射为 `time.Time{}`，与 `wgtypes` 文档契约一致。
- **"有时间但表示在转换中受损"**：用户态/OpenBSD 的 `nsec==0` 整秒握手被误判为零（实现缺陷，假阴性）；Windows 在 2262 年后可能失真（类型限制，远期）；FreeBSD 短/非 LE blob 可能产生垃圾时间且无错误（健壮性缺陷）。
- **监控层必须自行区分的第三种状态**：抓取失败/后端不可用（此时根本没有 `Peer`，不能用零值行补齐）。

---

## 4. 可复算的边界依据

所有边界算术由仓库内新增的标准库程序 [`scripts/telemetry_boundary_check.go`](scripts/telemetry_boundary_check.go) 复算，它逐字复制各后端的转换表达式（不导入模块，避免循环依赖），可在任意架构运行：

```bash
go run scripts/telemetry_boundary_check.go                     # amd64，输出存 scripts/boundary-output-amd64.txt
GOARCH=386 CGO_ENABLED=0 go run scripts/telemetry_boundary_check.go  # 真实 32 位运行，输出存 scripts/boundary-output-386.txt
```

以下为关键输出（完整日志见上述 `.txt`，含 md5 校验）。

### 4.1 u64 → int64 重解释边界（四个二进制后端的同一表达式）

```
raw uint64             int64 cast             negative?  note
0                      0                      false
9223372036854775807    9223372036854775807    false      largest representable int64
9223372036854775808    -9223372036854775808   true       boundary: bit reinterpretation begins
9223372036854775809    -9223372036854775807   true
18446744073709551614   -2                     true
18446744073709551615   -1                     true       all-ones -> -1
protocol counter domain: [0, 18446744073709551615] (2^64-1)
common int64 domain:      [-9223372036854775808, 9223372036854775807]
```

依据：Go 规范中整数转换保留位模式；`int64(uint64(x))` 对无法表示的值按二补码重解释（gc 编译器行为，已由 Go 1.24.13 实际运行确认）。反解 `uint64(cast)` 与原 u64 严格相等——这正是 `wgtelemetry.CounterFromLegacy` 的实现与测试依据。

### 4.2 用户态文本解析边界（`wguser.parseInt64`）

```
emit 9223372036854775807    ParseInt -> 9223372036854775807
emit 9223372036854775808    ParseInt -> ERROR: strconv.ParseInt: parsing "9223372036854775808": value out of range
emit 18446744073709551615   ParseInt -> ERROR: ... value out of range
```

`strconv.ParseInt(s, 10, 64)` 的位宽 64 指**有符号** 64 位，上限 `2^63-1`；而 wireguard-go 用 `atomic.Uint64.Load()` + `%d` 输出的是无符号十进制。真实 `parseDevice` 探针证明该错误会使整个设备解析失败（第 3.3 节日志）。

### 4.3 握手谓词真值表与 32 位 `int` 宽度

```
input (sec,nsec)                         | wguser & wgopenbsd: sec>0 && nsec>0 | wglinux & wgfreebsd: sec>0 || nsec>0
(0,0)                                    | time.Time{} (zero = 'never')        | time.Time{} (zero = 'never')
(1700000000,0) 整秒真实握手               | time.Time{} (zero = 'never')  ❌    | 2023-11-14T22:13:20Z          ✅
(1700000000,123456789) 普通握手          | 2023-11-14T22:13:20.123456789Z       | 同左
(0,1)                                    | time.Time{}                          | 1970-01-01T00:00:00.000000001Z
```

`GOARCH=386` 实跑（`scripts/boundary-output-386.txt`）确认 `wguser.parseInt` 的 `Atoi` 宽度：

```
Atoi(2147483648) amd64: v=2147483648 err=<nil> | 386: v=2147483647 err=strconv.ParseInt: parsing "2147483648": value out of range
int32 max seconds = 2147483647 -> 2038-01-19T03:14:07Z (2038 boundary for 32-bit builds)
```

### 4.4 Windows FILETIME 换算边界

```
sample instant 2024-03-15T12:00:00Z
FILETIME ticks                = 133549776000000000
repo expression result        = 2024-03-15T12:00:00Z
round-trip exact              = true (100ns grid)
LastHandshake=0 -> guard skips conversion -> zero time: true

int64-ns reinterpret boundary:
  d(ticks since 1970)         = 92233720368547759
  true wall date at boundary  = 2262-04-11T23:47:16Z
  int64(product)              = -9223372036854775716
  repo time.Unix result       = 1677-09-21T00:12:43.145224284Z (distorted: pre-1970)
```

偏移常量 `116444736000000000` 与仓库 `client_windows.go:203` 完全一致；样例往返证明现代区间公式正确，越界点证明其远期表达限制。

### 4.5 零值时间的呈现危害

```
time.Time{}.String() = "0001-01-01 00:00:00 +0000 UTC"
time.Time{}.IsZero() = true
time.Since(zero)     = 2562047h47m16.854775807s (~292.3 years)   # Go Duration 饱和值
```

即：把零值当墙钟时间打印会得到公元 1 年；朴素年龄计算得到饱和的约 292 年（既不是"刚握手"也不是真实年龄）。正确做法是先 `IsZero()`/状态判断。

### 4.6 真实解析器探针日志（已保存）

- `scripts/scratch-wguser-output.txt`（md5 `63eea7e0…`）：临时测试调用真实 `wguser.parseDevice`，4 个用例（2^63 计数器、MaxU64 计数器、整秒握手、普通握手）。
- `scripts/scratch-wglinux-output.txt`（md5 `c2f9a673…`）：临时测试构造真实 netlink 属性报文调用 `wglinux.parseDeviceLoop`，5 个观测。
- 探针测试文件在取证后已删除（避免向任务分支引入一次性测试）；上述 `.txt` 为原始 `go test -v` 日志，第 3.2/3.3 节给出了完整输入报文/字符串，可用第 8 节命令或按相同输入重建。
- 边界程序输出校验：`boundary-output-amd64.txt` md5 `220eec4a…`；`boundary-output-386.txt` md5 `8121ea3a…`；演示输出 `demo-output.txt` md5 `12863766…`。

---

## 5. 同一协议事实在转换后是否仍一致

**结论：在"安全值域 + 常规时间编码"内完全一致；越过两个边界后不一致或失真，且不一致的方向因后端转换策略而异。**

### 5.1 计数器一致性矩阵（同一事实投影到公共视图）

| 协议事实 C | Linux/FreeBSD/OpenBSD/Windows（int64 重解释） | 用户态 wguser（ParseInt64） | 监控若直接用 legacy 字段 |
|---|---|---|---|
| `0`（无流量） | `0` | `0` | 正确 |
| `12,345,678,901`（<2^63） | `12345678901` | `12345678901` | 五后端一致、正确 |
| `9,223,372,036,854,775,807`（MaxInt64） | `9223372036854775807` | 同左 | 一致 |
| `9,223,372,036,854,775,808`（2^63） | `-9223372036854775808`（负） | **设备解析错误，无视图行** | 内核后端显示"负流量"；用户态后端整设备缺失 |
| `18,446,744,073,709,551,615`（MaxU64） | `-1`（负） | **设备解析错误** | 同上 |

要点：

- 四个二进制后端对同一 u64 事实产生**相同的负 int64 位模式**——它们彼此"一致地错误"，且错误可逆（适配层 `uint64(legacy)` 还原）。
- 用户态后端的失败模式是**拒绝服务式的整设备丢失**（`dp.err` 上抛到 `Client.Devices` 并被顶层 `client.go:48-51` 放大为整个聚合视图错误），与二进制后端的"带负值的行"在同一监控视图中表现为两种截然不同的失真。
- 计数器是各实现维护的**本地累计线速字节计数**（wireguard-go 在发送成功后累加各 buffer 长度、接收路径累加报文长度，见依赖 `device/peer.go:134-140`、`device/receive.go:380,408,517`；内核 ABI 同理为 per-peer `u64 rx_bytes/tx_bytes`）。它们不是 WireGuard 协议线上交换的字段，跨实现的字节口径（是否含 WG 头/MAC、握手包是否计入）可能有细微差别，但**本次诊断发现的范围/转换不一致是主导问题**，且与口径无关。

### 5.2 握手时间一致性矩阵

| 协议事实 | Linux | 用户态 | FreeBSD | OpenBSD | Windows | 公共视图是否一致 |
|---|---|---|---|---|---|---|
| 从未握手 `(0,0)`/零值/属性缺省/FILETIME=0 | 零时间 | 零时间 | 零时间 | 零时间 | 零时间 | ✅ 一致（均为"从未"） |
| 普通握手 `(1700000000,123456789)` | 正确 | 正确 | 正确 | 正确 | 正确（FILETIME 100ns 网格） | ✅ 一致 |
| 整秒握手 `(1700000000,0)` | ✅ `2023-11-14T22:13:20Z` | ❌ 零时间 | ✅ 正确 | ❌ 零时间 | ✅ 正确 | ❌ 两个后端假阴性 |
| 1970 附近 `(0,1)` 这类非现实值 | 映射 1970（测试固化） | 零时间 | `time.Unix(0,1)` | 零时间 | 不适用 | 边缘差异，无现实触发 |
| 2262 年后的时间 | int64 秒本身可表达至约 2262（`time.Unix` 用 int64 sec） | 同左（Atoi 在 64 位平台） | int64 sec 同左 | 同左（386 上 Sec 仍为 int64） | ❌ 纳秒乘积转 int64 失真（4.4） | 远期限制 |

时间精度差异（Unix 秒+纳秒 vs FILETIME 100ns）在现代区间经 `time.Time` 统一后无损于监控用途（Windows 分辨率 100ns 远高于握手观测需求）。

### 5.3 对"负流量 / 刚完成握手"两种误读的归因

- **负流量**：有确定的代码路径——`int64(uint64)` 重解释（D4）+ 呈现层 `%d` 直印（D5）；用户态则是更严重的整设备错误（D1）。二者都不是协议真的出现了负计数。
- **刚完成握手**：wgctrl 全部解析代码无 `time.Now()` 注入（全仓 grep 仅 `time.Unix` 构造），所以库不会把缺失时间写成当前时刻。风险在监控/前端：若把零值时间或缺失字段在展示侧 `new Date()`/`time.Now()` 兜底、或用"当前时间−缺失时间"得到 0 年龄，就会制造"刚握手"假象。第 7 节的显式状态 DTO 要求消费方对 `handshake_state != "valid"` 一律显示未知/从未，禁止新鲜度推断。

---

## 6. 缺陷定性：实现缺陷 vs 接口表达能力限制

| ID | 位置（本仓库） | 问题与触发输入 | 观测后果 | 定性 | 可否在不改公共 API 下修复 |
|---|---|---|---|---|---|
| D1 | `internal/wguser/parse.go:164-166,216-228`；错误传播 `:86-95`、`internal/wguser/client.go:31-43`、`client.go:45-57` | 用有符号 `ParseInt(64)` 解析 u64 十进制计数器；`C≥2^63` 即 `value out of range`，`dp.err` 使整设备解析失败并向上放大 | 合法高计数器设备从整个监控视图消失（已实测） | **实现缺陷**（未按协议无符号域解析；错误粒度过粗） | 是：改 `ParseUint` 后 `int64(u)` 重解释，与其他后端对齐；进一步可字段级容错 |
| D2 | `internal/wguser/parse.go:160` | `hsSec>0 && hsNano>0`；真实整秒握手 `nsec=0` | 真实握手被写成零时间，误报从未握手（已实测） | **实现缺陷**（谓词逻辑错误；与同仓 Linux 解析器及其 `zero nanoseconds` 测试矛盾） | 是：`&&`→`||`（建议同时把 sec/nsec 按 int64 解析并按 peer 复位） |
| D3 | `internal/wgopenbsd/client_openbsd.go:258-264` | 同样的 `&&` 谓词；注释错误声称与 wglinux 一致 | OpenBSD 整秒握手被塌缩为零 | **实现缺陷** | 是：`&&`→`||` |
| D4 | `parse_linux.go:119-121`、`wgfreebsd/client_freebsd.go:404,408`、`wgopenbsd/client_openbsd.go:251-252`、`wgwindows/client_windows.go:200-201` | `int64(u64)` 静默重解释，无标记 | `C≥2^63` 时公共字段为负；默认 `%d`/绘图得到负流量（探针实测 Linux） | **转换卫生缺陷 + 公共类型表达限制的交汇点**：转换本身可逆且与各后端 ABI 一致，但缺少"宽值"状态 | 呈现层可立即绕过（`wgtelemetry` 反解+标记）；库内可在后续版本增补 u64 字段（第 7.4） |
| D5 | `cmd/wgctrl/main.go:80-82` | 参考视图直接 `%d` 打印 int64 计数器、`Time.String()` 打印零时间 | 显示负字节数与 `0001-01-01` 时间 | **呈现层实现缺陷**（仓库自带 CLI 未做遥测状态区分） | 是：改用 `wgtelemetry.RenderDevice` |
| D6 | `wgfreebsd/client_freebsd.go:362-366` | `binary.Read` 错误被忽略；硬编码小端与 16B 双 int64（源码 TODO 自承） | 畸形/短/大端 blob 产生失真时间且无错误 | **实现健壮性缺陷**（主流 FreeBSD 架构不触发） | 是：检查 Read 错误、按长度/字节序解析 |
| D7 | `wgwindows/client_windows.go:203` | FILETIME→ns 的 uint64 乘积再转 int64，2262 年后越界重解释 | 远期时间失真（复算见 4.4） | **接口表达能力限制**（int64 纳秒时间的远期边界） | 短期无需动；可改用 `time.Unix` 按秒/纳秒或 `windows.Filetime` 转换 |
| L1 | `wgtypes/types.go:188-191` | 计数器公共类型为 signed `int64`，协议域 u64 | 类型契约无法以正数表达上半域；消费方容易误读负值 | **接口表达能力限制** | 新增适配层即可保持兼容；根治需 additive 新字段 |
| L2 | `wgtypes/types.go:180-185` | 单个零值 `time.Time` 哨兵承载"从未/缺失/塌缩/未知" | 状态不可区分；监控易把零值当异常时间或被前端兜底成当前时间 | **接口表达能力限制** | 同上：`wgtelemetry.Handshake` 三态 + JSON 指针字段 |
| L3 | `client.go:45-57` 及各 `Devices` | 多后端聚合"一错全败"；同构视图不携带后端级健康状态 | 单个后端解析异常拖垮整份监控数据 | **架构/呈现限制** | 监控侧按后端/设备隔离错误（第 7.5）；库可后续返回 per-device 诊断 |

**判定原则**：凡是"协议事实本身明确、代码却在边界上算错或丢失"的，归为实现缺陷（D1/D2/D3/D5/D6），应修代码并加边界测试；凡是"公共类型的位宽/哨兵设计在原理上无法承载全部协议域或全部未知语义"的，归为接口表达能力限制（L1/L2/L3、D7 的远期部分），应通过**新增可选类型/显式状态**解决，而不是篡改既有字段语义。D4 是两者的交界：转换表达式符合 Go 位重解释且可逆，但既有类型没有表达"这是宽值"的渠道。

---

## 7. 保留现有调用兼容性的诊断呈现方案

### 7.1 设计原则

1. **纯增量、不改既有契约**：不修改 `wgtypes.Peer` 字段类型与零值语义，不修改任何后端解析器的既有返回路径；现有 `c.Device(name)`、`c.Devices()`、`p.ReceiveBytes`、`p.LastHandshakeTime` 调用全部继续编译、行为不变。
2. **真值优先、状态显式**：计数器以 u64 原值为唯一绘图/聚合口径；legacy int64 仅作兼容回退并附带 `Wide` 标记；握手以 `valid / absent_zero_sentinel / absent_zero_sentinel_collapse_risk` 显式区分，DTO 中有效时间用 `*time.Time` 指针，缺失即省略/null。
3. **失真不冒充有效遥测**：任何越界重解释、塌缩风险、解析错误都产出 `Finding`（分类为 `interface-limitation` 或 `implementation-defect`），渲染层显式输出 `DIAG` 行；监控可以选择"显示未知/降级"，但不能把负值当流量、把零时间当刚握手。
4. **后端感知**：同样的零时间，在 Linux/FreeBSD/Windows 上是可靠的"从未握手"，在 Userspace/OpenBSD 上要附带"整秒握手可能被解析器塌缩"的风险标记——因为转换后的公共结构本身无法区分这两种情况。

### 7.2 已随报告交付的参考实现：`wgtelemetry` 包

新增目录 [`wgtelemetry/`](wgtelemetry)（纯 Go、仅依赖 `wgtypes`，全平台可编译）：

- `CounterFromLegacy(int64) Counter`：以 `uint64(legacy)` 精确反解四个二进制后端的原始计数器；`Counter{Value uint64; Legacy int64; Wide bool}`，`String()` 在宽值时先给无符号真值并声明 legacy 负值是重解释。
- `HandshakeFromPeer(deviceType, peer) Handshake`：`State`（`HandshakeValid/HandshakeAbsent`）+ `WholeSecondCollapsePossible`（仅 `Userspace`/`OpenBSDKernel` 为 true）+ 后端感知的 `Label(now)`，绝不渲染公元 1 年、绝不把负年龄当正常年龄（`FormatAge` 对负时长标注 clock skew/越界）。
- `Finding{Severity, Code, Backend, Peer, Field, Detail}`：`Severity` 序列化为稳定字符串（`info`/`interface-limitation`/`implementation-defect`）。
- `PeerReport` / `PeerTelemetry`（JSON DTO，字段 `rx_bytes_u64`、`tx_bytes_u64`、`rx_counter_wide_int64`、`..._int64_legacy`、`last_handshake_rfc3339,omitempty`、`handshake_state`、`findings`）。
- `DeviceReport(*wgtypes.Device) []PeerReport`、`RenderPeerLine`、`RenderDevice(d, now)`：可直接替代 `cmd/wgctrl` 的裸打印作为诊断视图。
- 测试 [`wgtelemetry/telemetry_test.go`](wgtelemetry/telemetry_test.go) 覆盖全部边界（MaxU64↔-1、2^63↔MinInt64、七个后端/时间组合、Finding 与 JSON DTO、渲染内容、年龄格式化）。`go test -count=1 ./wgtelemetry/` 通过。

演示程序 [`scripts/telemetry_demo.go`](scripts/telemetry_demo.go)（`go run scripts/telemetry_demo.go`，输出存 `scripts/demo-output.txt`）构造混合视图（Linux 宽计数器+整秒握手、Linux 普通 peer、Userspace 零握手 peer），实际渲染效果节选：

```
interface: wg-kernel (Linux kernel)
peer: ERER...ERE= (Linux kernel)
  rx: 18446744073709551615 B (uint64 wide; legacy int64=-1 is a bit reinterpretation, not negative traffic)
  tx: 9223372036854775808 B (uint64 wide; legacy int64=-9223372036854775808 is a bit reinterpretation, not negative traffic)
  handshake: 2023-11-14 22:13:20.000000000 UTC (age 1115d 18h46m40s)
  DIAG [interface-limitation] ... rx_bytes: backend counter is 18446744073709551615 (>= 2^63); ...
peer: IiIi...II= (Linux kernel)
  rx: 1929999999 B
  tx: 1212111 B
  handshake: no handshake

interface: wg-userspace (userspace)
peer: MzMz...MzM= (userspace)
  rx: 0 B
  tx: 0 B
  handshake: no handshake reported (zero time; this backend parser may also have collapsed a whole-second handshake)
  DIAG [implementation-defect] userspace/... last_handshake_time: parser requires sec>0 && nsec>0; ...
```

JSON DTO 中宽值 peer 的关键形态（`severity` 已序列化为字符串）：

```json
{
  "backend": "Linux kernel",
  "rx_bytes_u64": 18446744073709551615,
  "tx_bytes_u64": 9223372036854775808,
  "rx_counter_wide_int64": true,
  "tx_counter_wide_int64": true,
  "rx_bytes_int64_legacy": -1,
  "tx_bytes_int64_legacy": -9223372036854775808,
  "last_handshake_rfc3339": "2023-11-14T22:13:20Z",
  "handshake_state": "valid",
  "findings": [ { "severity": "interface-limitation", "code": "counter-uint64-beyond-int64-rx", ... } ]
}
```

### 7.3 监控侧接入方式（不改动 wgctrl 调用）

```go
import "golang.zx2c4.com/wireguard/wgctrl/wgtelemetry"

devs, err := c.Devices()
if err != nil {
    // 设备/后端级抓取失败：标记整个采集周期 degraded，保留上一次有效快照并标 stale；
    // 绝不用零值构造"健康行"。
    return snapshotWithFetchError(err)
}
for _, d := range devs {
    for _, r := range wgtelemetry.DeviceReport(d) {
        dto := r.Telemetry()
        // 绘图/聚合只用 dto.RxBytes / dto.TxBytes（uint64 真值）；
        // dto.RxWide/dto.TxWide 可在 UI 上提示"legacy 字段越界"；
        // switch dto.HandshakeState:
        //   "valid"                                   -> 显示 dto.LastHandshake 与年龄
        //   "absent_zero_sentinel"                    -> 显示"从未握手"
        //   "absent_zero_sentinel_collapse_risk"      -> 显示"未知（后端整秒握手可能丢失）"
        // dto.Findings 进入诊断事件流/告警，不进入有效遥测数值。
    }
}
```

速率差分必须在 u64 域做并允许 2^64 回绕（`delta := cur - prev` 的 uint64 减法天然回绕；若当前值小于上次且差值异常大应结合设备重启/peer 重建判断）；**禁止**对 legacy int64 负值做差分。跨后端不要仅按公钥合并 peer——同一公钥可能存在于不同接口/后端，视图应以 `(device name, backend, peer key)` 为行键。

### 7.4 建议的库内最小修复（保持 `wgtypes` API 不变，供后续提交）

以下补丁只修正第 6 节的实现缺陷，既有字段与调用签名不变，且与仓库已有测试语义一致：

**修复 1：用户态计数器按无符号 64 位解析（D1）**——`internal/wguser/parse.go`，新增/替换：

```go
// parseInt64U parses an unsigned 64-bit counter as emitted by the UAPI
// protocol (wireguard-go formats atomic.Uint64 with %d). The value is then
// stored in the legacy int64 field using the same bit reinterpretation as
// the binary backends; wgtelemetry.CounterFromLegacy recovers the exact u64.
func (dp *deviceParser) parseInt64U(s string) int64 {
    if dp.err != nil {
        return 0
    }
    v, err := strconv.ParseUint(s, 10, 64)
    if err != nil {
        dp.err = err
        return 0
    }
    return int64(v)
}
```

并把 `peerParse` 中 `tx_bytes/rx_bytes` 改调 `dp.parseInt64U(value)`。这样 `2^63..2^64-1` 不再使设备解析失败，且五后端的 legacy 位模式完全一致（均可被适配层还原）。建议同时把单字段解析错误改为收集到 `dp.warnings`，避免一个畸形字段丢弃整设备（需要给 `deviceParser` 增加诊断切片，`Device()` 仍返回设备 + 可选诊断；这属于内部重构，不影响公共 API）。

**修复 2：整秒握手谓词对齐 Linux（D2/D3）**：

```go
// internal/wguser/parse.go:160
- if dp.hsSec > 0 && dp.hsNano > 0 {
+ if dp.hsSec > 0 || dp.hsNano > 0 {
      p.LastHandshakeTime = time.Unix(int64(dp.hsSec), int64(dp.hsNano))
  }
```

```go
// internal/wgopenbsd/client_openbsd.go:258
- if pio.Last_handshake.Sec > 0 && pio.Last_handshake.Nsec > 0 {
+ if pio.Last_handshake.Sec > 0 || pio.Last_handshake.Nsec > 0 {
```

并在两个包各补一个 `(Sec:1700000000, Nsec:0)` 用例（Linux 包已有等价测试可作范式）；更正 OpenBSD 处"matching internal/wglinux"的注释。

**修复 3：FreeBSD 时间解析校验（D6）**：检查两次 `binary.Read` 的错误、按 `len(b)` 选择 8/16 字节布局、字节序按 `runtime.GOARCH`/内核 ABI 处理（或直接用 `encoding/binary` 显式解码），失败时返回错误而非产出垃圾时间。

**修复 4：参考 CLI 接入诊断层（D5）**：`cmd/wgctrl/main.go` 的 `printPeer` 改为 `wgtelemetry.RenderPeerLine(wgtelemetry.NewPeerReport(d, p), time.Now())`（或保留原格式但计数器改 `wgtelemetry.CounterFromLegacy` 输出 u64、时间先判 `IsZero`）。

**可选的公共类型演进（L1/L2，向后兼容的 additive 方案）**：未来可在 `wgtypes.Peer` 增加不破坏既有字段的显式遥测，例如：

```go
// ReceiveBytesU64/TransmitBytesU64 为后端原始无符号计数；
// CountersReported 为 false 时表示后端未提供，禁止用 0 冒充。
ReceiveBytesU64   uint64
TransmitBytesU64  uint64
CountersReported  bool
// LastHandshakeAt 为 nil 表示没有任何可用握手时间（从未或未知）；
// 与既有 LastHandshakeTime 零值并存，新代码优先使用指针。
LastHandshakeAt   *time.Time
HandshakeStatus   HandshakeStatus // wgtypes 新增枚举：Unknown/Never/Valid
```

所有后端解析器在填充旧字段的同时填充新字段；旧调用方不受影响，新监控无需 `wgtelemetry` 反解即可获得显式状态。在该演进落地前，`wgtelemetry` 适配层是等价的、已可使用的兼容方案。

### 7.5 监控视图的展示/采集规则（运维口径）

- 行渲染三要素：计数器显示 **u64 原值 + 单位**，宽值可附小字"legacy int64 已越界"；握手显示**状态文案 + 时间 + 年龄**，未知态使用中性灰色/"未知"，不得显示 `0001-01-01` 或"刚刚"。
- 采集管线保留每轮原始 `PeerTelemetry`（含 `findings` 与 `handshake_state`），便于事后审计；诊断事件与遥测数值分通道。
- 后端抓取错误按设备/后端隔离（题目要求"不同后端同一视图"，但错误不能互相拖垮）：顶层 `wgctrl.Client.Devices()` 当前一错全败（`client.go:48-51`），监控可改为分别持有 `wginternal.Client`（`wgctrl` 内部包不对外，可在监控侧直接依赖各 `internal` 包或推动库暴露 per-client 聚合），或在调用失败时降级展示上次快照并标注来源健康度。
- 对"计数器长期不变但握手在更新"等组合做合理性校验时，把 `findings` 作为数据质量维度，而不是把异常值静默归一化。

---

## 8. 复现实验步骤与本次验证结果

在仓库根目录 `/srv/fb2/mei8085/0795-wgctrl-go-8-6502a918` 执行：

```bash
# 1) 边界算术复算（amd64 与真实 386 二进制）
go run scripts/telemetry_boundary_check.go | tee scripts/boundary-output-amd64.txt
GOARCH=386 CGO_ENABLED=0 go run scripts/telemetry_boundary_check.go | tee scripts/boundary-output-386.txt

# 2) 诊断呈现方案演示
go run scripts/telemetry_demo.go | tee scripts/demo-output.txt

# 3) 全量单元测试（含新增 wgtelemetry 边界测试与既有 wguser/wglinux 解析测试）
go test -count=1 ./...

# 4) 静态检查与格式
go vet ./...
gofmt -l wgtelemetry scripts        # 无输出即干净（注：wgtypes/errors.go 为仓库既有格式问题，未触碰）

# 5) 其他后端交叉编译（验证新增包与既有平台代码可编译）
GOOS=openbsd GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64  go build ./...
GOOS=linux   GOARCH=386   CGO_ENABLED=0 go build ./wgtelemetry ./wgtypes
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./wgtelemetry ./wgtypes
```

本次实际结果（2026-12-04）：

- `go test -count=1 ./...`：`wgctrl`、`wgtypes`、`internal/wguser`、`internal/wglinux`、新增 `wgtelemetry` 全部 `ok`；其余平台包在 Linux 上按构建约束无测试文件（正常）。
- `go vet ./...` 退出码 0；新增文件 `gofmt` 干净。
- OpenBSD/Windows 全量交叉构建成功；linux/386 与 freebsd 目标的纯 Go 包构建成功；边界程序在 `GOARCH=386` 下作为真实 32 位二进制运行成功（确认 `int` 宽度差异）。
- 对 `wguser.parseDevice` 与 `wglinux.parseDeviceLoop` 的临时边界探针均按预期输出（日志见 `scripts/scratch-wguser-output.txt`、`scripts/scratch-wglinux-output.txt`），探针测试文件取证后已删除，工作区仅保留报告、`wgtelemetry/` 与 `scripts/` 证据工件。
- 未在本机执行 FreeBSD（需 cgo + `libnv` 与 FreeBSD 工具链）、OpenBSD/Windows 的平台测试；这些后端的结论来自仓库内生成的结构体定义、转换源码逐行核对，以及与平台无关的同一表达式复算和交叉编译。

---

## 9. 证据清单与参考来源

**本报告新增工件**（均在任务工作区内）：

| 路径 | 作用 |
|---|---|
| `wireguard-telemetry-evidence.md` | 本报告 |
| `wgtelemetry/telemetry.go` | 兼容现有调用的诊断呈现参考实现（Counter/Handshake/Finding/PeerReport/PeerTelemetry/Render） |
| `wgtelemetry/telemetry_test.go` | 边界与语义测试（全部通过） |
| `scripts/telemetry_boundary_check.go` | 可复算边界计算器（`//go:build ignore`，`go run` 运行） |
| `scripts/telemetry_demo.go` | 混合后端安全视图演示 |
| `scripts/boundary-output-amd64.txt` / `boundary-output-386.txt` | 边界程序实跑输出（含 md5 见 4.6） |
| `scripts/demo-output.txt` | 诊断渲染与 JSON DTO 实跑输出 |
| `scripts/scratch-wguser-output.txt` / `scripts/scratch-wglinux-output.txt` | 真实解析器边界探针原始日志 |

**仓库内被诊断的代码**（引用以基线 `a9ab227` 为准）：

- 公共类型：`wgtypes/types.go:157-205`（`Peer`，计数器 `:187-191`，握手 `:180-185`）。
- 聚合与 CLI：`client.go:45-77`；`os_linux.go`、`os_freebsd.go`、`os_openbsd.go`、`os_windows.go`；`cmd/wgctrl/main.go:65-84`。
- Linux：`internal/wglinux/parse_linux.go:103-130,256-303`；测试 `internal/wglinux/parse_linux_test.go:494-568`。
- 用户态：`internal/wguser/parse.go:48-258`；`internal/wguser/client.go:31-60`；测试 `internal/wguser/parse_test.go`。
- FreeBSD：`internal/wgfreebsd/client_freebsd.go:359-419`；`internal/wgfreebsd/internal/nv/decode.go:37-67`。
- OpenBSD：`internal/wgopenbsd/client_openbsd.go:249-283`；`internal/wgopenbsd/internal/wgh/defs_openbsd_amd64.go:25-63`、`defs_openbsd_386.go`。
- Windows：`internal/wgwindows/client_windows.go:177-229`；`internal/wgwindows/internal/ioctl/configuration_windows.go:35-48`。

**外部权威依据**（已安装依赖/SDK，仅作协议事实核对）：

- 系统 UAPI 头 `/usr/include/linux/wireguard.h`：`WGPEER_A_LAST_HANDSHAKE_TIME` 为 `struct __kernel_timespec`、`WGPEER_A_RX/TX_BYTES` 为 `NLA_U64`，以及 dump 分片/合并约定。
- 依赖 `golang.zx2c4.com/wireguard@v0.0.0-20231211153847-12269c276173/device/uapi.go:100-127`（UAPI 输出字段与 `atomic.Uint64`/`atomic.Int64` 类型）、`device/peer.go:24-26,134-140`、`device/timers.go:183`。
- Go 语言整数转换语义与 `strconv.ParseInt/ParseUint` 位宽约束（Go 1.24 工具链实跑验证）。

---

## 10. 最终判断

- 题目担心的两类误读在代码中**都有确定的产生路径**：越界计数器经 `int64(uint64)` 变成负值（四个二进制后端，可逆）或经有符号文本解析导致整个用户态设备视图丢失；缺失/零值时间经零值哨兵与两个后端的 `&&` 谓词，要么被朴素呈现成公元 1 年/约 292 年年龄，要么把真实整秒握手误判为"从未握手"。代码中不存在把缺失时间伪造成"刚握手"的 `time.Now()` 路径，但监控呈现层若不区分状态，该误读随时可能在消费侧发生。
- 各后端的**协议事实域一致地是 u64 计数器 + 绝对时间戳**；转换后在 `[0,2^63-1]` 与常规时间范围内保持同一事实一致，越界后一致性被破坏，且失败模式分"静默负值"与"设备级失败"两种。
- 责任划分清晰：解析谓词/解析位宽/错误粒度/裸打印是**实现缺陷**，应按 7.4 的最小补丁修复并补边界测试；`int64` 计数器与单零值时间哨兵是**公共接口表达能力限制**，应通过 `wgtelemetry` 这类纯增量诊断层（已实现并测试）或未来 additive 字段解决，而不是改动既有字段语义。
- 诊断呈现的唯一可信口径是：**u64 原值 + 显式时间状态 + 诊断 Findings**；未知与失真材料必须以"未知/降级/诊断"呈现，不能进入有效遥测数值，更不能被解释成负流量或刚完成的握手。
