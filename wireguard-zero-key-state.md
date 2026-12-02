# WireGuard 私钥被清除后仍显示"可用公钥"的诊断分析

## 摘要（结论先行）

当设备私钥被清除后，**Linux/OpenBSD/FreeBSD/Windows 四个内核后端都正确地把
`Device.PublicKey` 留为零值 `Key{}`，唯独 userspace 后端（wireguard-go 等 UAPI
实现）会从全零私钥派生出一个确定的、非零的、看起来完全合法的公钥**：

```
L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q=
（hex: 2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74）
```

这个字节串在代数上确实是曲线 25519 上的一个合法点，但它**不是任何被配置身份的
公钥**——它只是"零标量经 X25519 基点点乘"这一纯函数的确定输出。诊断方若仅凭
`Device.PublicKey != 零值` 就声称隧道具有可用身份，在 userspace 后端上会得到假阳性。

本报告把三类语义严格区分：

1. **通用密钥字节**：`wgtypes.Key` 只是 32 字节定长数组，零值在类型层面没有
   "不存在"的特殊含义；
2. **曲线运算输入**：`Key.PublicKey()` 对任意 32 字节（含全零）都执行
   `curve25519.ScalarBaseMult`，结果可代数计算且确定；
3. **配置中的清除标记**：`Config.PrivateKey` 是 `*Key`，`nil` 表示"不改动"，
   非 nil 的零值 `Key{}` 表示"清除私钥"——零值在配置层是显式的清除信号。

---

## 1. 三个层面的语义区分

### 1.1 通用密钥字节：`wgtypes.Key`

`wgtypes/types.go:71-77`：

```go
const KeyLen = 32
type Key [KeyLen]byte
```

`Key` 是一个值类型定长数组，被复用于私钥、公钥、预共享密钥三种用途。Go 没有
"可选数组"，因此**零值 `Key{}`（32 个 0x00）与"字段缺失"在内存表示上不可区分**。
库靠各后端自己的"字段是否存在"信号（属性存在性、flag 位、键存在性）来区分，
而不是靠字节内容。

### 1.2 曲线运算输入：`Key.PublicKey()`

`wgtypes/types.go:134-148`：

```go
// PublicKey should only be called when k is a private key.
func (k Key) PublicKey() Key {
	var (
		pub  [KeyLen]byte
		priv = [KeyLen]byte(k)
	)
	curve25519.ScalarBaseMult(&pub, &priv)
	return Key(pub)
}
```

注意两点：

- 文档只说"应当只在 k 是私钥时调用"，但**没有任何运行时校验**，对全零 Key 调用
  完全合法；
- X25519 在 `ScalarBaseMult` 内部对标量做 clamp（`2^254` 置位、低位清零）。
  全零标量 clamp 后变成 `2^254`（字节表示 `00…0040`），所以
  `Key{}.PublicKey() == (2^254)·B`，其中 B 是标准基点。

这是一个**纯代数事实**：任何机器、任何时刻、用任何 X25519 实现计算，全零输入都
得到同一个输出。它与"设备上配置了什么身份"毫无关系。

### 1.3 配置中的清除标记：`*Key` 指针协议

`wgtypes/types.go:212-216`：

```go
type Config struct {
	// PrivateKey specifies a private key configuration, if not nil.
	//
	// A non-nil, zero-value Key will clear the private key.
	PrivateKey *Key
	...
}
```

写入侧的三态协议（`PeerConfig.PresharedKey` 同理，见 `types.go:254-257`）：

| 表达式 | 语义 |
|---|---|
| `PrivateKey == nil` | 本次配置不涉及私钥，保留设备现状 |
| `PrivateKey != nil && *PrivateKey != Key{}` | 安装该私钥作为设备身份 |
| `PrivateKey != nil && *PrivateKey == Key{}` | 显式清除私钥，设备回到无身份状态 |

各后端的写入代码都忠实执行该协议，例如 userspace 的
`internal/wguser/configure.go:54-56` 会把零值 Key 序列化成
`private_key=0000…0000`（测试 `configure_test.go:92-98` 的 "ok, clear key"
用例明确锁定了这一行为）；Linux 的 `configure_linux.go:24-26` 则把 32 个零字节
作为 `WGDEVICE_A_PRIVATE_KEY` 属性发给内核，内核见到全零私钥即清除静态身份。

---

## 2. 各后端如何表达"无密钥"状态

读取侧的关键问题是：后端用什么信号区分"该字段不存在"和"字段值为零"。

### 2.1 Linux 内核（netlink）—— 属性存在性

`internal/wglinux/parse_linux.go:67-70`：

```go
case unix.WGDEVICE_A_PRIVATE_KEY:
	ad.Do(parseKey(&d.PrivateKey))
case unix.WGDEVICE_A_PUBLIC_KEY:
	ad.Do(parseKey(&d.PublicKey))
```

netlink 是属性流，属性不出现就不赋值，`Device` 保持 Go 零值。内核 WireGuard
驱动在无私钥时**同时省略** `WGDEVICE_A_PRIVATE_KEY` 和 `WGDEVICE_A_PUBLIC_KEY`
两个属性（公钥由内核从私钥派生，私钥被全零值清除后公钥一并消失）。

结果：私钥清除后 `PrivateKey == Key{}` 且 `PublicKey == Key{}`。

### 2.2 OpenBSD 内核（ioctl 结构体）—— flag 位

`internal/wgopenbsd/client_openbsd.go:170-176`：

```go
if ifio.Flags&wgh.WG_INTERFACE_HAS_PRIVATE != 0 {
	d.PrivateKey = wgtypes.Key(ifio.Private)
}
if ifio.Flags&wgh.WG_INTERFACE_HAS_PUBLIC != 0 {
	d.PublicKey = wgtypes.Key(ifio.Public)
}
```

显式的 presence flag。无身份时两个 flag 都不置位，两个字段保持零值。

### 2.3 Windows 内核（WireGuardNT ioctl）—— flag 位

`internal/wgwindows/client_windows.go:168-173`，flag 定义见
`internal/wgwindows/internal/ioctl/configuration_windows.go:52-57`
（`InterfaceHasPublicKey = 1<<0`、`InterfaceHasPrivateKey = 1<<1`）。模式与
OpenBSD 相同：无身份时 flag 不置位，两个 Key 保持零值。

### 2.4 FreeBSD 内核（nvlist）—— 键存在性

`internal/wgfreebsd/client_freebsd.go:432-440`：

```go
if v, ok := m["public-key"]; ok {
	pk := (*wgtypes.Key)(v.([]byte))
	dev.PublicKey = *pk
}
if v, ok := m["private-key"]; ok {
	sk := (*wgtypes.Key)(v.([]byte))
	dev.PrivateKey = *sk
}
```

nvlist 是名称-值映射，靠 map 的 `ok` 判断键是否存在。无身份时两个键都不出现，
字段保持零值。

### 2.5 Userspace（UAPI 文本协议）—— 缺陷所在

参考实现 wireguard-go 的导出端是正确的。其 UAPI `get` 处理
（`golang.zx2c4.com/wireguard/device/uapi.go:88-90`）：

```go
if !device.staticIdentity.privateKey.IsZero() {
	keyf("private_key", (*[32]byte)(&device.staticIdentity.privateKey))
}
```

`IsZero()` 即与全零数组常量时间比较（`device/noise-types.go:39-42`）。无身份时
**`private_key=` 行整个不输出**，协议里也没有设备级 `public_key` 行（UAPI 中的
`public_key=` 只用于开启一个 peer 段）。

但本库的 userspace 解析器在收尾时无条件派生公钥。
`internal/wguser/parse.go:86-95`：

```go
func (dp *deviceParser) Device() (*wgtypes.Device, error) {
	if dp.err != nil {
		return nil, dp.err
	}
	// Compute remaining fields of the Device now that all parsing is done.
	dp.d.PublicKey = dp.d.PrivateKey.PublicKey()
	return &dp.d, nil
}
```

`dp.d.PrivateKey` 在无 `private_key=` 行时保持 `Key{}`，于是：

```
dp.d.PublicKey = Key{}.PublicKey()
              = ScalarBaseMult(2^254)
              = 2fe57da3…3b74   （非零、确定、看似合法的公钥）
```

这就是"私钥已清除、公钥仍显示可用"的直接根因。`cmd/wgctrl/main.go:49-63`
又把 `d.PublicKey.String()` 无条件打印为 `public key: …`，使假阳性在诊断输出中
直接可见。

### 2.6 后端行为对照表

| 后端 | 无密钥的表达方式 | 清除后 `PrivateKey` | 清除后 `PublicKey` | 是否假阳性 |
|---|---|---|---|---|
| Linux 内核 | netlink 属性缺省 | `Key{}` | `Key{}` | 否 |
| OpenBSD 内核 | `WG_INTERFACE_HAS_*` flag | `Key{}` | `Key{}` | 否 |
| Windows 内核 | `InterfaceHas*Key` flag | `Key{}` | `Key{}` | 否 |
| FreeBSD 内核 | nvlist 键缺省 | `Key{}` | `Key{}` | 否 |
| Userspace | UAPI 行缺省，但解析器自行派生 | `Key{}` | **`2fe57da3…3b74`** | **是** |

---

## 3. 代数可算结果与"设备已配置身份"必须分开表述

### 3.1 实测的代数结果（x/crypto v0.31.0，与本库 go.mod 同版本）

用独立程序对 `golang.org/x/crypto/curve25519` 实测：

```
ScalarBaseMult(全零标量) hex : 2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74
ScalarBaseMult(全零标量) b64 : L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q=
确定性（重复计算相同）        : true
全零标量 clamp 后             : 0000…0040（即 2^254）
clamp 后再点乘                : 与上面完全相同
```

解释：X25519 clamp 把标量规约到 `[2^254, 2^255-1)` 区间并清零低 3 位。全零输入
clamp 后恰为 `2^254`，所以输出是曲线上完全有效的点 `(2^254)·B`。它能通过
"32 字节、非全零"这类朴素检查，也能被 base64 正常编码，外观与真实公钥无差。

补充两个容易混淆的边界（同版本实测）：

- `X25519(全零私钥, 正常对等点公钥)` **不报错**，返回一个确定的共享字节串——
  x/crypto 的低阶点检查针对的是**远端输入点**产生全零输出的情形，不检查本方
  标量是否为零；
- `X25519(任意私钥, 全零点)` 报
  `crypto/ecdh: bad X25519 remote ECDH input: low order point`。

即"零私钥不会在本地运算时报错"，进一步说明不能用运算成功与否反推身份有效。

### 3.2 诊断方声称"隧道具有可用身份"所需的信息

仅凭一个非零 `PublicKey` 字节串**不充分**。可信判据必须同时满足：

1. **存在性证据来自后端的 presence 信号，而非字节非零**：
   - Linux：`WGDEVICE_A_PRIVATE_KEY` 属性实际出现；
   - OpenBSD/Windows：`HAS_PRIVATE` flag 置位；
   - FreeBSD：nvlist 含 `private-key` 键；
   - Userspace：UAPI 流中实际出现 `private_key=` 行；
2. **私钥字节本身非全零**（全零是全平台共用的"无身份"哨兵）；
3. 公钥应作为**派生物**与私钥配对呈现，且仅在条件 1、2 成立时才派生。

在当前 wgctrl 的数据模型下，跨后端可移植的最小判据是：

```go
hasIdentity := d.PrivateKey != (wgtypes.Key{})
```

四个内核后端与修正后的 userspace 后端都满足"无身份 ⇒ 两个 Key 均为零值"，
因此该判据在所有后端上一致成立。**诊断输出应把零值公钥渲染为
`(none)` / 空，而不是 base64 形式的 `AAAA…AAAA=`，更不能是派生出来的
`L+V9o0…`。**

### 3.3 两类表述的边界

| 表述 | 性质 | 例子 |
|---|---|---|
| 代数命题：给定 32 字节输入 k，`ScalarBaseMult(k)` 的输出是什么 | 纯函数、可离线复算、与设备无关 | `Key{}.PublicKey() = 2fe57da3…` |
| 配置命题：设备当前是否持有静态身份 | 取决于后端 presence 信号与配置历史 | UAPI 是否输出 `private_key=` 行、flag 是否置位 |

userspace 解析器的错误本质是**用代数命题冒充配置命题**：把"零标量能算出一个
合法点"误呈现为"设备拥有一个公钥"。

---

## 4. 安全随机生成与导入已有字节各自承诺的范围

### 4.1 `GenerateKey()`——仅承诺随机，不承诺曲线合法性

`wgtypes/types.go:84-91`：从 `crypto/rand` 取 32 个均匀随机字节，经 `NewKey`
做长度检查后返回。文档明确"不应作为私钥使用"。它承诺的是：

- 熵来源是密码学安全 RNG；
- 输出 32 字节、长度合法。

它**不做 clamp、不保证标量落在 X25519 合法区间**。定位是对称用途的预共享密钥。

### 4.2 `GeneratePrivateKey()`——承诺一个可直接使用的 X25519 私钥

`wgtypes/types.go:95-108`：先随机生成，再按 https://cr.yp.to/ecdh.html 做
clamp（`key[0] &= 248; key[31] &= 127; key[31] |= 64`）。它承诺：

- 熵来自密码学安全 RNG；
- 标量被钳制到合法区间（高位 `2^254`、`2^255` 处理，低位清零），
  其 `PublicKey()` 输出是一个与该随机身份绑定的、可用于 WireGuard 握手的公钥；
- 概率上不可能产出全零 Key（`2^254` 位被强制置位）。

即：**"安全生成"同时承诺了随机性与曲线域合法性，这是导入路径不提供的。**

### 4.3 `NewKey()` / `ParseKey()`——只承诺长度，不承诺语义

`wgtypes/types.go:112-121` 仅检查 `len(b) == 32` 后逐字节复制。调用方可以导入
任意 32 字节，包括：

- 全零 `Key{}`（在 `Config` 中是合法的**清除标记**，但绝不是可用私钥）；
- 未 clamp 的字节（X25519 运算时内部仍会 clamp，可能与导入者预期不一致）；
- 低阶/特殊标量。

因此导入路径的承诺范围只有"字节长度正确、内容原样保留"；**字节是否构成有效
身份、是否表示清除意图，完全由调用上下文（配置指针协议、后端 presence 信号）
解释**，构造函数不背书。

---

## 5. 修正方案（保持合法密钥配置兼容）

### 5.1 主修复：userspace 解析器按 presence 决定是否派生公钥

修改 `internal/wguser/parse.go` 的 `Device()`，只在确实解析到非零私钥时才派生：

```go
func (dp *deviceParser) Device() (*wgtypes.Device, error) {
	if dp.err != nil {
		return nil, dp.err
	}

	// A zero private key means no private_key= line was present in the UAPI
	// stream (or an explicit clear). Leave PublicKey at its zero value so the
	// userspace backend matches the kernel backends' keyless representation;
	// ScalarBaseMult on a zero scalar yields a fixed, valid-looking point that
	// is not a configured identity.
	if dp.d.PrivateKey != (wgtypes.Key{}) {
		dp.d.PublicKey = dp.d.PrivateKey.PublicKey()
	}

	return &dp.d, nil
}
```

兼容性论证：

- **合法身份路径零影响**：任何非零私钥（无论 `GeneratePrivateKey` 生成还是
  `NewKey` 导入的真实私钥）行为完全不变，公钥照常派生；
- **清除路径被修正**：无 `private_key=` 行时 `PublicKey` 保持 `Key{}`，与
  Linux/OpenBSD/FreeBSD/Windows 四个后端对齐；
- 不改变 `Key`、`Config` 的类型与指针协议，写入侧（含零值清除标记的
  `set` 序列化）一行不动，现有 "ok, clear key" 测试语义保持。

### 5.2 防御性增强：让零值哨兵在 API 层可判定

在 `wgtypes` 增加显式判定（纯新增、不破坏既有 API）：

```go
// IsZero reports whether k is the zero-value Key, which WireGuard uses as the
// "no key configured" sentinel for private and pre-shared keys.
func (k Key) IsZero() bool {
	var zero Key
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}
```

随后把 5.1 的判断、`cmd/wgctrl` 的打印（零值时输出 `(none)` 而非 base64）
统一改用 `IsZero()`，与 wireguard-go `NoisePrivateKey.IsZero()` 的约定同名同义，
降低跨库认知成本。

### 5.3 测试补强

- 在 `internal/wguser/parse_test.go` 增加用例：输入流**不含** `private_key=`
  行时，断言 `PrivateKey` 与 `PublicKey` **均为** `wgtypes.Key{}`；
- 增加对照用例：含非零 `private_key=` 行时，`PublicKey` 等于
  `priv.PublicKey()`（现有 `okGet` 用例已覆盖，保留）；
- 可在 `wgtypes` 层锁定代数事实作为回归文档：
  `Key{}.PublicKey()` 的十六进制值恒为
  `2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74`，
  并断言修复后的设备读取路径不会把它暴露为 `Device.PublicKey`；
- `cmd/wgctrl` 增加无身份设备的输出断言（`public key: (none)`）。

### 5.4 不建议的做法

- **不要**在 `Key.PublicKey()` 内部对零值返回错误或零值：该函数是无返回错误的
  纯算术工具，改签名会波及所有调用方；且代数运算本身没有错，错在把结果当成
  配置身份。问题应在"读取/呈现"层按 presence 解决。
- **不要**把 `Key` 改成指针或在数组内嵌入 presence 标记：这是破坏性 API 变更，
  且内核后端已经有各自可靠的 presence 信号，无需在通用类型上重复编码。
- **不要**在诊断侧用"公钥非零且能通过曲线点检查"作为身份判据——
  `(2^254)·B` 恰好能通过一切这类检查。

---

## 6. 事实溯源清单

| 结论 | 代码位置 |
|---|---|
| `Key` 为 32 字节值数组，零值无内置语义 | `wgtypes/types.go:71-77` |
| `PublicKey()` 无校验、直接点乘 | `wgtypes/types.go:134-148` |
| 非 nil 零值 `Key` 表示清除私钥 | `wgtypes/types.go:212-216`、`254-257` |
| 生成/导入的承诺差异（clamp 仅在 GeneratePrivateKey） | `wgtypes/types.go:84-121` |
| userspace 无条件派生公钥（缺陷点） | `internal/wguser/parse.go:86-95` |
| userspace 清除标记的写入与测试锁定 | `internal/wguser/configure.go:54-56`、`configure_test.go:92-98` |
| Linux 靠 netlink 属性存在性 | `internal/wglinux/parse_linux.go:67-70` |
| OpenBSD 靠 `HAS_*` flag | `internal/wgopenbsd/client_openbsd.go:170-176` |
| Windows 靠 `InterfaceHas*Key` flag | `internal/wgwindows/client_windows.go:168-173`、`ioctl/configuration_windows.go:52-57` |
| FreeBSD 靠 nvlist 键存在性 | `internal/wgfreebsd/client_freebsd.go:432-440` |
| wireguard-go 无身份时不输出 `private_key=` 行 | `device/uapi.go:88-90`、`device/noise-types.go:39-42`（依赖模块内） |
| 诊断 CLI 无条件打印公钥 | `cmd/wgctrl/main.go:49-63` |
| 零标量点乘的确定输出 | 本报告第 3.1 节实测（x/crypto v0.31.0） |
