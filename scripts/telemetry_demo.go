//go:build ignore

// telemetry_demo.go renders a synthetic mixed-backend WireGuard view through
// the wgtelemetry diagnostic presentation layer. Run from the repository
// root:
//
//	go run scripts/telemetry_demo.go
package main

import (
	"encoding/json"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtelemetry"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func key(b byte) wgtypes.Key {
	var k wgtypes.Key
	for i := range k {
		k[i] = b
	}
	return k
}

func main() {
	now := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)

	// Values that arrive as uint64 on the wire; the parsers convert them
	// with the non-constant expression int64(u), which reinterprets bits.
	var (
		maxU64  uint64 = ^uint64(0)
		bound2p uint64 = 1 << 63
	)

	// A Linux kernel device whose peer has accumulated past 2^63 bytes and
	// whose most recent handshake landed exactly on a whole second.
	linux := &wgtypes.Device{
		Name: "wg-kernel",
		Type: wgtypes.LinuxKernel,
		Peers: []wgtypes.Peer{
			{
				PublicKey:         key(0x11),
				ReceiveBytes:      int64(maxU64),  // parse_linux.go: int64(ad.Uint64())
				TransmitBytes:     int64(bound2p), // parse_linux.go: int64(ad.Uint64())
				LastHandshakeTime: time.Unix(1700000000, 0).UTC(),
			},
			{
				PublicKey:     key(0x22),
				ReceiveBytes:  1_929_999_999,
				TransmitBytes: 1_212_111,
			},
		},
	}

	// A userspace (wireguard-go UAPI) device whose peer has never completed
	// a handshake; note the parser's && predicate makes a whole-second
	// handshake indistinguishable from this zero encoding.
	userspace := &wgtypes.Device{
		Name: "wg-userspace",
		Type: wgtypes.Userspace,
		Peers: []wgtypes.Peer{
			{PublicKey: key(0x33)},
		},
	}

	fmt.Print("===== diagnostic presentation (wgtelemetry) =====\n\n")
	fmt.Print(wgtelemetry.RenderDevice(linux, now))
	fmt.Println()
	fmt.Print(wgtelemetry.RenderDevice(userspace, now))

	fmt.Println("===== monitoring JSON DTO (first linux wide peer) =====")
	rep := wgtelemetry.NewPeerReport(linux, linux.Peers[0])
	b, err := json.MarshalIndent(rep.Telemetry(), "", "  ")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(b))
}
