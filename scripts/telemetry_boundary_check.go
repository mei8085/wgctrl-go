//go:build ignore

// telemetry_boundary_check.go is a reproducible boundary calculator for the
// WireGuard telemetry conversion paths diagnosed in
// wireguard-telemetry-evidence.md. It uses only the Go standard library and
// re-implements the *exact* conversion expressions found in the five backend
// parsers (it does not import the module, so it can be run with any Go tool
// chain and even cross-architecture):
//
//	go run scripts/telemetry_boundary_check.go
//	GOARCH=386 CGO_ENABLED=0 go run scripts/telemetry_boundary_check.go
//
// It prints deterministic tables; paste its output into the report's
// "recomputable evidence" section.
package main

import (
	"fmt"
	"runtime"
	"strconv"
	"time"
)

const (
	maxInt64  = int64(1<<63 - 1)
	minInt64  = int64(-1 << 63)
	maxUint64 = uint64(1<<64 - 1)

	// windowsFiletimeEpochOffset is the number of 100ns FILETIME ticks between
	// 1601-01-01T00:00:00Z and 1970-01-01T00:00:00Z. It is the literal
	// constant used by internal/wgwindows/client_windows.go.
	windowsFiletimeEpochOffset = uint64(116444736000000000)
)

func main() {
	fmt.Printf("== telemetry boundary check ==\n")
	fmt.Printf("go=%s GOOS=%s GOARCH=%s ptrSize=%d bits\n\n",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, strconv.IntSize)

	counterCastTable()
	userspaceTextParse()
	handshakePredicates()
	zeroTimePresentation()
	windowsFiletime()
	intWidthBoundary()
	consistencyMatrix()
}

// counterCastTable reproduces p.ReceiveBytes = int64(pio.Rxbytes) style
// conversions used by wglinux, wgfreebsd, wgopenbsd and wgwindows, where the
// backend field is uint64 (NLA_U64 / nv number / C uint64_t / Go uint64).
func counterCastTable() {
	fmt.Println("--- 1. uint64 counter -> wgtypes.Peer.Receive/TransmitBytes (int64) ---")
	fmt.Printf("%-22s %-22s %-10s %s\n", "raw uint64", "int64 cast", "negative?", "note")
	values := []uint64{
		0,
		1,
		uint64(maxInt64 - 1),
		uint64(maxInt64),
		1 << 63,       // 2^63, first unrepresentable signed value
		1<<63 + 1,     // 2^63+1
		maxUint64 - 1, // 2^64-2
		maxUint64,     // 2^64-1
	}
	for _, x := range values {
		cast := int64(x) // exact expression used by all binary backends
		note := ""
		switch x {
		case uint64(maxInt64):
			note = "largest representable int64"
		case 1 << 63:
			note = "boundary: bit reinterpretation begins"
		case maxUint64:
			note = "all-ones -> -1"
		}
		fmt.Printf("%-22d %-22d %-10v %s\n", x, cast, cast < 0, note)
	}
	fmt.Printf("protocol counter domain: [0, %d] (2^64-1)\n", maxUint64)
	fmt.Printf("common int64 domain:      [%d, %d]\n\n", minInt64, maxInt64)
}

// userspaceTextParse reproduces internal/wguser/parse.go parseInt64, which
// uses strconv.ParseInt(s, 10, 64) on the decimal %d output of wireguard-go's
// atomic.Uint64 counters.
func userspaceTextParse() {
	fmt.Println("--- 2. userspace UAPI text counter parse (wguser.parseInt64) ---")
	for _, x := range []uint64{0, 42, uint64(maxInt64), 1 << 63, maxUint64} {
		s := strconv.FormatUint(x, 10) // wireguard-go uapi.go: sendf("tx_bytes=%d", peer.txBytes.Load())
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			fmt.Printf("emit %-22s ParseInt -> ERROR: %v  (dp.err set; whole parseDevice fails)\n", s, err)
		} else {
			fmt.Printf("emit %-22s ParseInt -> %d\n", s, v)
		}
	}
	fmt.Println()
}

// handshakePredicates compares the three predicates found in the parsers and
// the resulting time.Time for representative (sec, nsec) tuples.
func handshakePredicates() {
	fmt.Println("--- 3. last-handshake (sec, nsec) decoding predicates ---")
	type tuple struct {
		sec, nsec int64
		label     string
	}
	cases := []tuple{
		{0, 0, "backend 'no handshake' encoding"},
		{1, 2, "synthetic fixture (wguser test okGet)"},
		{1700000000, 0, "real handshake exactly on a whole second"},
		{1700000000, 123456789, "ordinary handshake"},
		{0, 1, "zero seconds, nonzero nsec (Linux test case)"},
	}
	fmt.Printf("%-42s | %-28s | %-28s\n", "input (sec,nsec) / fact",
		"wguser & wgopenbsd: sec>0 && nsec>0", "wglinux & wgfreebsd: sec>0 || nsec>0")
	for _, c := range cases {
		andOK := c.sec > 0 && c.nsec > 0
		orOK := c.sec > 0 || c.nsec > 0

		andTime := "time.Time{} (zero = 'never')"
		if andOK {
			andTime = time.Unix(c.sec, c.nsec).UTC().Format(time.RFC3339Nano)
		}
		orTime := "time.Time{} (zero = 'never')"
		if orOK {
			orTime = time.Unix(c.sec, c.nsec).UTC().Format(time.RFC3339Nano)
		}
		fmt.Printf("%-42s | %-28s | %-28s\n",
			fmt.Sprintf("(%d,%d) %s", c.sec, c.nsec, c.label), andTime, orTime)
	}
	fmt.Println()
}

// zeroTimePresentation shows what a consumer of wgtypes.Peer sees for the
// documented "no handshake" sentinel and why naive age formatting is wrong.
func zeroTimePresentation() {
	fmt.Println("--- 4. zero time.Time presentation (wgtypes contract: zero = no handshake) ---")
	var zero time.Time
	fmt.Printf("time.Time{}.String() = %q\n", zero.String())
	fmt.Printf("time.Time{}.IsZero() = %v\n", zero.IsZero())
	fmt.Printf("time.Since(zero)     = %s (~%.1f years)\n",
		time.Since(zero), time.Since(zero).Hours()/24/365.25)
	now := time.Now().UTC()
	fmt.Printf("sample 'now'         = %s\n", now.Format(time.RFC3339Nano))
	fmt.Println("=> a monitor must branch on IsZero(); formatting the zero value")
	fmt.Println("   as a wall-clock timestamp shows year 1, and time.Since shows")
	fmt.Println("   a ~millennia-old age rather than 'no handshake'.")
	fmt.Println()
}

// windowsFiletime reproduces the exact FILETIME conversion expression in
// internal/wgwindows/client_windows.go including uint64 arithmetic and the
// final int64 conversion.
func windowsFiletime() {
	fmt.Println("--- 5. Windows WireGuardNT FILETIME -> time.Time (exact repo expression) ---")

	roundTrip := time.Date(2024, 3, 15, 12, 0, 0, 0, time.UTC)
	ft := uint64(roundTrip.UnixNano()/100) + windowsFiletimeEpochOffset
	got := time.Unix(0, int64((ft-windowsFiletimeEpochOffset)*100))
	fmt.Printf("sample instant %s\n", roundTrip.Format(time.RFC3339Nano))
	fmt.Printf("FILETIME ticks                = %d\n", ft)
	fmt.Printf("repo expression result        = %s\n", got.UTC().Format(time.RFC3339Nano))
	fmt.Printf("round-trip exact              = %v (100ns grid)\n\n", got.Equal(roundTrip))

	// Missing representation: the repo guards with `if p.LastHandshake != 0`.
	fmt.Printf("LastHandshake=0 -> guard skips conversion -> Peer.LastHandshakeTime stays zero: %v\n\n",
		(time.Time{}).IsZero())

	// Boundary where the nanosecond product crosses 2^63 (int64 conversion
	// reinterprets) and where uint64 multiplication itself wraps.
	dInt64Wrap := uint64(1<<63) / 100 // floor; real threshold is ceil
	dInt64Wrap += 1                   // smallest d with d*100 >= 2^63
	ftWrap := windowsFiletimeEpochOffset + dInt64Wrap
	nsProduct := (ftWrap - windowsFiletimeEpochOffset) * 100 // uint64 mul
	gotWrap := time.Unix(0, int64(nsProduct))
	trueBoundary := time.Unix(int64(dInt64Wrap/10_000_000), 0).UTC()
	fmt.Printf("int64-ns reinterpret boundary:\n")
	fmt.Printf("  d(ticks since 1970)         = %d\n", dInt64Wrap)
	fmt.Printf("  true wall date at boundary  = %s\n", trueBoundary.Format(time.RFC3339))
	fmt.Printf("  uint64 ns product           = %d\n", nsProduct)
	fmt.Printf("  int64(product)              = %d\n", int64(nsProduct))
	fmt.Printf("  repo time.Unix result       = %s (distorted: pre-1970)\n", gotWrap.UTC().Format(time.RFC3339Nano))

	ftMax := maxUint64
	nsMax := (ftMax - windowsFiletimeEpochOffset) * 100 // uint64 wrap possible
	gotMax := time.Unix(0, int64(nsMax))
	fmt.Printf("FILETIME=MaxUint64:\n")
	fmt.Printf("  uint64 ns product (wraps)   = %d\n", nsMax)
	fmt.Printf("  repo time.Unix result       = %s\n", gotMax.UTC().Format(time.RFC3339Nano))
	fmt.Println("  (all real WireGuardNT handshakes today are far below the 2262")
	fmt.Println("   int64-ns boundary; the defect is a far-future representation")
	fmt.Println("   limit of the int64-nanosecond common type, not a current bug.)")
	fmt.Println()
}

// intWidthBoundary shows the 32-bit `strconv.Atoi` width used by
// wguser.parseInt on GOARCH=386 (int is 32-bit there).
func intWidthBoundary() {
	fmt.Println("--- 6. int width in wguser.parseInt / handshake seconds on 32-bit arch ---")
	for _, s := range []string{"2147483647", "2147483648", "1700000000"} {
		v64, err64 := strconv.ParseInt(s, 10, 64) // amd64 Atoi equivalent
		v32, err32 := strconv.ParseInt(s, 10, 32) // 386 Atoi equivalent
		fmt.Printf("Atoi(%-12s) amd64: v=%d err=%-4v | 386: v=%d err=%v\n", s, v64, err64, v32, err32)
	}
	epoch2038 := time.Unix(1<<31-1, 0).UTC()
	fmt.Printf("int32 max seconds = 2147483647 -> %s (2038 boundary for 32-bit builds)\n\n",
		epoch2038.Format(time.RFC3339))
}

// consistencyMatrix projects one shared set of protocol facts through every
// backend conversion and the common wgtypes.Peer fields.
func consistencyMatrix() {
	fmt.Println("--- 7. same protocol fact across backends after conversion ---")
	fmt.Println("fact: counter C and handshake (sec,nsec); common view fields")
	fmt.Printf("%-34s %-26s %-26s\n", "protocol fact", "counter in Peer.(Rx|Tx)Bytes", "handshake in Peer.LastHandshakeTime")
	rows := []struct {
		name    string
		counter uint64
		sec     int64
		nsec    int64
		hsStyle string // "and" (wguser/openbsd) or "or" (linux/freebsd) or "filetime" (windows)
	}{
		{"no traffic / no handshake", 0, 0, 0, "and"},
		{"ordinary modern telemetry", 12_345_678_901, 1733700000, 123456789, "and"},
		{"whole-second handshake", 1000, 1733700000, 0, "and"},
		{"counter at 2^63 boundary", 1 << 63, 1733700000, 0, "or"},
		{"counter max uint64", maxUint64, 1733700000, 123456789, "or"},
	}
	for _, r := range rows {
		counterCommon := int64(r.counter) // binary backends; wguser text fails >= 2^63
		var hs string
		switch r.hsStyle {
		case "and":
			if r.sec > 0 && r.nsec > 0 {
				hs = time.Unix(r.sec, r.nsec).UTC().Format(time.RFC3339)
			} else {
				hs = "ZERO (never)"
			}
		default:
			if r.sec > 0 || r.nsec > 0 {
				hs = time.Unix(r.sec, r.nsec).UTC().Format(time.RFC3339)
			} else {
				hs = "ZERO (never)"
			}
		}
		wguserNote := ""
		if _, err := strconv.ParseInt(strconv.FormatUint(r.counter, 10), 10, 64); err != nil {
			wguserNote = " [wguser: ParseInt ERROR -> device dropped]"
		}
		fmt.Printf("%-34s %-26d %-26s%s\n", r.name, counterCommon, hs, wguserNote)
	}
	fmt.Println()
	fmt.Println("done.")
}
