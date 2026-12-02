//go:build linux
// +build linux

package wglinux

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// This file protects the Linux generic-netlink protocol codec for
// WireGuard AllowedIPs.  The expectations are the CIDR semantics of the
// public wgtypes.PeerConfig contract:
//
//   - each prefix keeps its address family (AF_INET vs AF_INET6);
//   - its network range (network address + prefix length) round-trips;
//   - every prefix stays nested under the public key of its owning peer;
//   - ReplaceAllowedIPs / ReplacePeers flags preserve append vs replace
//     meaning, including across the batching split;
//   - equivalent IP storage representations converge to identical wire
//     material and never produce an additional route identity;
//   - the caller's address and mask byte material is not mutated.
//
// All protocol material here is constructed and decoded in memory; no
// WireGuard device, netlink socket or external address service is used.

// aipWireEntry is one decoded WGALLOWEDIP nested attribute.
type aipWireEntry struct {
	Family int
	Addr   []byte
	Mask   uint8
}

// aipIdentity is the representation-independent route identity carried by
// the wire protocol: family, prefix length and canonical network bytes.
type aipIdentity struct {
	Family  int
	Ones    int
	Network string
}

// aipPeerWire is the raw protocol material decoded from one peer nested
// attribute.
type aipPeerWire struct {
	PublicKey  []byte
	Flags      uint32
	HasFlags   bool
	AllowedIPs []aipWireEntry
}

// aipDeviceWire is the raw protocol material decoded from a full device
// configuration attribute stream.
type aipDeviceWire struct {
	HasDeviceFlags bool
	DeviceFlags    uint32
	Peers          []aipPeerWire
}

// aipKeyA/B/C are fixed peer public keys reused across the Linux fixtures.
var (
	aipKeyA = wgtest.MustHexKey("b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33")
	aipKeyB = wgtest.MustHexKey("58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376")
	aipKeyC = wgtest.MustHexKey("662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58")
)

// aipV4 builds a 4-byte IPv4 net.IP.
func aipV4(a, b, c, d byte) net.IP { return net.IP{a, b, c, d} }

// aipV4Mapped builds the 16-byte IPv4-mapped IPv6 storage form
// (::ffff:a.b.c.d) of an IPv4 address.
func aipV4Mapped(a, b, c, d byte) net.IP {
	return net.IP{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0xff, 0xff, a, b, c, d,
	}
}

func aipCIDR(s string) net.IPNet { return wgtest.MustCIDR(s) }

// aipCloneIPNets returns a deep copy of in so caller material can be
// compared after a codec call.
func aipCloneIPNets(in []net.IPNet) []net.IPNet {
	out := make([]net.IPNet, len(in))
	for i, n := range in {
		if n.IP != nil {
			out[i].IP = append(net.IP(nil), n.IP...)
		}
		if n.Mask != nil {
			out[i].Mask = append(net.IPMask(nil), n.Mask...)
		}
	}
	return out
}

// aipEncodeAllowedIPs runs the production encoder and returns the encoded
// WGPEER_A_ALLOWEDIPS payload (an array of nested per-prefix attributes).
func aipEncodeAllowedIPs(t *testing.T, ips []net.IPNet) []byte {
	t.Helper()

	ae := netlink.NewAttributeEncoder()
	if err := encodeAllowedIPs(ips)(ae); err != nil {
		t.Fatalf("encodeAllowedIPs failed: %v", err)
	}
	payload, err := ae.Encode()
	if err != nil {
		t.Fatalf("attribute encoder failed: %v", err)
	}
	return payload
}

// aipReadWireEntries decodes an AllowedIPs array payload into the exact
// family/address/mask material present on the wire.
func aipReadWireEntries(t *testing.T, payload []byte) []aipWireEntry {
	t.Helper()

	arr, err := netlink.UnmarshalAttributes(payload)
	if err != nil {
		t.Fatalf("unmarshal AllowedIPs array: %v", err)
	}

	var entries []aipWireEntry
	for _, elem := range arr {
		inner, err := netlink.UnmarshalAttributes(elem.Data)
		if err != nil {
			t.Fatalf("unmarshal allowed IP nested attribute: %v", err)
		}

		var e aipWireEntry
		for _, a := range inner {
			switch a.Type {
			case unix.WGALLOWEDIP_A_FAMILY:
				e.Family = int(nlenc.Uint16(a.Data))
			case unix.WGALLOWEDIP_A_IPADDR:
				e.Addr = append([]byte(nil), a.Data...)
			case unix.WGALLOWEDIP_A_CIDR_MASK:
				e.Mask = nlenc.Uint8(a.Data)
			}
		}
		entries = append(entries, e)
	}
	return entries
}

// aipDecodeAllowedIPs runs the production decoder on an AllowedIPs array
// payload.
func aipDecodeAllowedIPs(t *testing.T, payload []byte) []net.IPNet {
	t.Helper()

	ad, err := netlink.NewAttributeDecoder(payload)
	if err != nil {
		t.Fatalf("new attribute decoder: %v", err)
	}

	var got []net.IPNet
	if err := parseAllowedIPs(&got)(ad); err != nil {
		t.Fatalf("parseAllowedIPs failed: %v", err)
	}
	if err := ad.Err(); err != nil {
		t.Fatalf("attribute decoder error: %v", err)
	}
	return got
}

// aipIdentityOf returns the representation-independent CIDR identity of a
// decoded net.IPNet.
func aipIdentityOf(t *testing.T, n net.IPNet) aipIdentity {
	t.Helper()

	ones, bits := n.Mask.Size()
	if ones == 0 && bits == 0 {
		t.Fatalf("prefix %q has no contiguous mask", n.String())
	}

	masked := n.IP.Mask(n.Mask)
	if masked == nil {
		t.Fatalf("prefix %q has IP/mask length mismatch", n.String())
	}

	if bits == net.IPv4len*8 || (masked.To4() != nil && len(n.Mask) == net.IPv4len) {
		return aipIdentity{
			Family:  unix.AF_INET,
			Ones:    ones,
			Network: hex.EncodeToString(masked.To4()),
		}
	}

	return aipIdentity{
		Family:  unix.AF_INET6,
		Ones:    ones,
		Network: hex.EncodeToString(masked.To16()),
	}
}

// aipIdentities collects route identities for a prefix slice.
func aipIdentities(t *testing.T, ips []net.IPNet) []aipIdentity {
	t.Helper()
	out := make([]aipIdentity, 0, len(ips))
	for _, n := range ips {
		out = append(out, aipIdentityOf(t, n))
	}
	return out
}

// aipWalkDevice decodes the full attribute stream produced by configAttrs
// into the raw peer protocol material.
func aipWalkDevice(t *testing.T, data []byte) aipDeviceWire {
	t.Helper()

	top, err := netlink.UnmarshalAttributes(data)
	if err != nil {
		t.Fatalf("unmarshal device attributes: %v", err)
	}

	var dw aipDeviceWire
	for _, a := range top {
		switch a.Type &^ netlink.Nested {
		case unix.WGDEVICE_A_FLAGS:
			dw.HasDeviceFlags = true
			dw.DeviceFlags = nlenc.Uint32(a.Data)
		case unix.WGDEVICE_A_PEERS:
			arr, err := netlink.UnmarshalAttributes(a.Data)
			if err != nil {
				t.Fatalf("unmarshal peers array: %v", err)
			}
			for _, elem := range arr {
				inner, err := netlink.UnmarshalAttributes(elem.Data)
				if err != nil {
					t.Fatalf("unmarshal peer nested attribute: %v", err)
				}

				pw := aipPeerWire{}
				for _, ia := range inner {
					switch ia.Type &^ netlink.Nested {
					case unix.WGPEER_A_PUBLIC_KEY:
						pw.PublicKey = append([]byte(nil), ia.Data...)
					case unix.WGPEER_A_FLAGS:
						pw.HasFlags = true
						pw.Flags = nlenc.Uint32(ia.Data)
					case unix.WGPEER_A_ALLOWEDIPS:
						pw.AllowedIPs = aipReadWireEntries(t, ia.Data)
					}
				}
				dw.Peers = append(dw.Peers, pw)
			}
		}
	}
	return dw
}

// TestEncodeAllowedIPsRepresentationMatrix pins the exact wire contract and
// CIDR round-trip semantics for the address-family / storage matrix.
func TestEncodeAllowedIPsRepresentationMatrix(t *testing.T) {
	tests := []struct {
		name string
		ips  []net.IPNet
		want []aipWireEntry
	}{
		{
			name: "ipv4 /24 parsed CIDR",
			ips:  []net.IPNet{aipCIDR("192.168.1.0/24")},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24}},
		},
		{
			name: "ipv4 /24 explicit 4-byte storage",
			ips:  []net.IPNet{{IP: aipV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)}},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24}},
		},
		{
			name: "ipv4 /24 16-byte mapped storage normalized to AF_INET",
			ips:  []net.IPNet{{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)}},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24}},
		},
		{
			name: "ipv4 host bits in CIDR text are network-normalized",
			ips:  []net.IPNet{aipCIDR("192.168.1.255/24")},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24}},
		},
		{
			name: "ipv4 default route",
			ips:  []net.IPNet{aipCIDR("0.0.0.0/0")},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{0, 0, 0, 0}, Mask: 0}},
		},
		{
			name: "ipv4 /32 host route",
			ips:  []net.IPNet{aipCIDR("10.20.30.40/32")},
			want: []aipWireEntry{{Family: unix.AF_INET, Addr: []byte{10, 20, 30, 40}, Mask: 32}},
		},
		{
			name: "ipv6 /64",
			ips:  []net.IPNet{aipCIDR("fd00:dead:beef::/64")},
			want: []aipWireEntry{{
				Family: unix.AF_INET6,
				Addr:   []byte{0xfd, 0x00, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				Mask:   64,
			}},
		},
		{
			name: "ipv6 /128 host route",
			ips:  []net.IPNet{aipCIDR("2001:db8::1/128")},
			want: []aipWireEntry{{
				Family: unix.AF_INET6,
				Addr:   []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01},
				Mask:   128,
			}},
		},
		{
			name: "ipv6 default route",
			ips:  []net.IPNet{aipCIDR("::/0")},
			want: []aipWireEntry{{Family: unix.AF_INET6, Addr: make([]byte, net.IPv6len), Mask: 0}},
		},
		{
			name: "mixed families and equivalent storage variants preserve order",
			ips: []net.IPNet{
				aipCIDR("192.168.1.0/24"),
				{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
				aipCIDR("10.0.0.0/8"),
				aipCIDR("fd00:dead:beef::/64"),
				aipCIDR("::/0"),
			},
			want: []aipWireEntry{
				{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24},
				{Family: unix.AF_INET, Addr: []byte{192, 168, 1, 0}, Mask: 24},
				{Family: unix.AF_INET, Addr: []byte{10, 0, 0, 0}, Mask: 8},
				{Family: unix.AF_INET6, Addr: []byte{0xfd, 0x00, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Mask: 64},
				{Family: unix.AF_INET6, Addr: make([]byte, net.IPv6len), Mask: 0},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Snapshot caller material to prove the encoder never mutates it.
			before := aipCloneIPNets(tt.ips)

			payload := aipEncodeAllowedIPs(t, tt.ips)
			if diff := cmp.Diff(tt.want, aipReadWireEntries(t, payload)); diff != "" {
				t.Fatalf("unexpected wire protocol material (-want +got):\n%s", diff)
			}

			// Input address and mask material must be untouched.
			if diff := cmp.Diff(before, tt.ips); diff != "" {
				t.Fatalf("encoder mutated caller IP/mask material (-want +got):\n%s", diff)
			}

			// Linux decode round-trips to the same CIDR route identities.
			got := aipDecodeAllowedIPs(t, payload)
			if len(got) != len(tt.ips) {
				t.Fatalf("decoded %d prefixes, want %d", len(got), len(tt.ips))
			}
			if diff := cmp.Diff(aipIdentities(t, tt.ips), aipIdentities(t, got)); diff != "" {
				t.Fatalf("round-trip changed CIDR route identities (-want +got):\n%s", diff)
			}

			// Every decoded prefix must still satisfy its CIDR range.
			for i, n := range got {
				for _, probe := range aipRangeProbes(tt.ips[i]) {
					if gotContains := n.Contains(net.ParseIP(probe.addr)); gotContains != probe.want {
						t.Errorf("decoded prefix %s: Contains(%s) = %v, want %v", n.String(), probe.addr, gotContains, probe.want)
					}
				}
			}
		})
	}
}

// aipProbe is one CIDR containment expectation.
type aipProbe struct {
	addr string
	want bool
}

// aipRangeProbes derives a small, deterministic range check set for a
// prefix using its canonical CIDR string as the expectation source.
func aipRangeProbes(n net.IPNet) []aipProbe {
	_, cidr, err := net.ParseCIDR(n.String())
	if err != nil {
		return nil
	}
	ones, bits := cidr.Mask.Size()

	probes := []aipProbe{
		{addr: cidr.IP.String(), want: true}, // network address
	}

	if bits == net.IPv4len*8 {
		ip4 := cidr.IP.To4()
		if ones == 32 {
			probes = append(probes, aipProbe{addr: net.IP{ip4[0], ip4[1], ip4[2], ip4[3] + 1}.String(), want: false})
			return probes
		}
		// First host and broadcast-ish last address of the range.
		first := append(net.IP(nil), ip4...)
		first[3]++
		last := append(net.IP(nil), ip4...)
		for i := 0; i < 4; i++ {
			last[i] |= ^cidr.Mask[i]
		}
		probes = append(probes,
			aipProbe{addr: first.String(), want: true},
			aipProbe{addr: last.String(), want: true},
		)
	} else {
		ip16 := cidr.IP.To16()
		if ones == 128 {
			next := append(net.IP(nil), ip16...)
			next[15]++
			probes = append(probes, aipProbe{addr: next.String(), want: false})
			return probes
		}
		first := append(net.IP(nil), ip16...)
		first[15]++
		last := append(net.IP(nil), ip16...)
		for i := 0; i < 16; i++ {
			last[i] |= ^cidr.Mask[i]
		}
		probes = append(probes,
			aipProbe{addr: first.String(), want: true},
			aipProbe{addr: last.String(), want: true},
		)
	}

	return probes
}

// TestEncodeAllowedIPsEquivalentStorageConverges is the security-sensitive
// representation equivalence check: three storage spellings of the same
// IPv4 /24 must produce byte-identical Linux protocol material and a single
// CIDR route identity.  Equivalent representations must not become extra
// authorization (a second family or prefix).
func TestEncodeAllowedIPsEquivalentStorageConverges(t *testing.T) {
	variants := []net.IPNet{
		aipCIDR("192.168.1.0/24"),
		{IP: aipV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
		{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
	}

	var (
		wantPayload []byte
		wantID      aipIdentity
	)
	for i, v := range variants {
		payload := aipEncodeAllowedIPs(t, []net.IPNet{v})
		if i == 0 {
			wantPayload = payload
			wantID = aipIdentityOf(t, v)
		} else if !bytes.Equal(payload, wantPayload) {
			t.Fatalf("storage variant %d produced different wire material\nwant: %x\ngot:  %x", i, wantPayload, payload)
		}

		entries := aipReadWireEntries(t, payload)
		if len(entries) != 1 {
			t.Fatalf("variant %d: expected exactly one wire prefix, got %d", i, len(entries))
		}
		if entries[0].Family != unix.AF_INET || entries[0].Mask != 24 ||
			!bytes.Equal(entries[0].Addr, []byte{192, 168, 1, 0}) {
			t.Fatalf("variant %d: unexpected wire entry %+v", i, entries[0])
		}

		got := aipDecodeAllowedIPs(t, payload)
		if id := aipIdentityOf(t, got[0]); id != wantID {
			t.Fatalf("variant %d route identity %+v, want %+v", i, id, wantID)
		}

		// The Linux round-trip yields native 4-byte IPv4 storage.
		if len(got[0].IP) != net.IPv4len || len(got[0].Mask) != net.IPv4len {
			t.Fatalf("variant %d: round-trip storage ipLen=%d maskLen=%d, want 4/4", i, len(got[0].IP), len(got[0].Mask))
		}
	}

	if wantID != (aipIdentity{Family: unix.AF_INET, Ones: 24, Network: "c0a80100"}) {
		t.Fatalf("unexpected canonical identity: %+v", wantID)
	}

	// Carrying two equivalent spellings in one peer list preserves the
	// caller's two entries on the wire but both resolve to one route
	// identity: the codec invents no additional authorization.
	two := []net.IPNet{variants[0], variants[2]}
	payload := aipEncodeAllowedIPs(t, two)
	got := aipDecodeAllowedIPs(t, payload)
	ids := aipIdentities(t, got)
	if len(ids) != 2 || ids[0] != ids[1] {
		t.Fatalf("equivalent pair must round-trip as two entries with one identity, got %+v", ids)
	}
}

// TestConfigAttrsPeerAllowedIPsCorrespondenceRoundTrip builds a complete
// public wgtypes.Config, encodes it as Linux netlink attributes and parses
// the result back with the device decoder, verifying that each prefix and
// its storage representation remain attached to the correct peer key.
func TestConfigAttrsPeerAllowedIPsCorrespondenceRoundTrip(t *testing.T) {
	cfg := wgtypes.Config{
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:         aipKeyA,
				ReplaceAllowedIPs: true,
				AllowedIPs: []net.IPNet{
					aipCIDR("192.168.1.0/24"),
					{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
					aipCIDR("10.10.0.0/16"),
				},
			},
			{
				PublicKey: aipKeyB, // append semantics (no replace flag)
				AllowedIPs: []net.IPNet{
					aipCIDR("fd00:dead:beef::/64"),
					aipCIDR("::/0"),
				},
			},
			{
				PublicKey: aipKeyC,
				AllowedIPs: []net.IPNet{
					aipCIDR("192.168.4.10/32"),
					aipCIDR("192.168.4.11/32"),
				},
			},
		},
	}

	data, err := configAttrs("wg0", cfg)
	if err != nil {
		t.Fatalf("configAttrs failed: %v", err)
	}

	// Raw protocol material: peer keys and nested prefixes correspond.
	wire := aipWalkDevice(t, data)
	if !wire.HasDeviceFlags || wire.DeviceFlags != unix.WGDEVICE_F_REPLACE_PEERS {
		t.Fatalf("expected REPLACE_PEERS device flag, got %+v", wire)
	}
	if len(wire.Peers) != len(cfg.Peers) {
		t.Fatalf("wire has %d peers, want %d", len(wire.Peers), len(cfg.Peers))
	}
	for i, pc := range cfg.Peers {
		if !bytes.Equal(wire.Peers[i].PublicKey, pc.PublicKey[:]) {
			t.Fatalf("peer %d key mismatch: wire=%x want=%x", i, wire.Peers[i].PublicKey, pc.PublicKey)
		}
		if len(wire.Peers[i].AllowedIPs) != len(pc.AllowedIPs) {
			t.Fatalf("peer %d has %d wire prefixes, want %d", i, len(wire.Peers[i].AllowedIPs), len(pc.AllowedIPs))
		}
	}

	// Full decoder round-trip: parseDeviceLoop reproduces the peer
	// correspondence and CIDR identities.
	dev, err := parseDeviceLoop(genetlink.Message{Data: data})
	if err != nil {
		t.Fatalf("parseDeviceLoop failed: %v", err)
	}
	if dev.Name != "wg0" {
		t.Fatalf("device name = %q, want wg0", dev.Name)
	}
	if dev.Type != wgtypes.LinuxKernel {
		t.Fatalf("device type = %v, want LinuxKernel", dev.Type)
	}
	if len(dev.Peers) != len(cfg.Peers) {
		t.Fatalf("decoded %d peers, want %d", len(dev.Peers), len(cfg.Peers))
	}

	for i, pc := range cfg.Peers {
		if dev.Peers[i].PublicKey != pc.PublicKey {
			t.Fatalf("peer %d public key mismatch", i)
		}
		if diff := cmp.Diff(aipIdentities(t, pc.AllowedIPs), aipIdentities(t, dev.Peers[i].AllowedIPs)); diff != "" {
			t.Fatalf("peer %d (%s) prefix correspondence/network changed (-want +got):\n%s", i, pc.PublicKey, diff)
		}
	}

	// Explicit ownership check: the 192.168.4.10/32 and .11/32 routes must
	// belong only to keyC, and the IPv6 routes only to keyB.
	owner := make(map[aipIdentity]wgtypes.Key)
	for _, p := range dev.Peers {
		for _, id := range aipIdentities(t, p.AllowedIPs) {
			if prev, ok := owner[id]; ok && prev != p.PublicKey {
				t.Fatalf("route %+v attributed to both %s and %s", id, prev, p.PublicKey)
			}
			owner[id] = p.PublicKey
		}
	}
	for _, cidr := range []string{"192.168.4.10/32", "192.168.4.11/32"} {
		id := aipIdentityOf(t, aipCIDR(cidr))
		if owner[id] != aipKeyC {
			t.Fatalf("%s owned by %s, want keyC %s", cidr, owner[id], aipKeyC)
		}
	}
	for _, cidr := range []string{"fd00:dead:beef::/64", "::/0"} {
		id := aipIdentityOf(t, aipCIDR(cidr))
		if owner[id] != aipKeyB {
			t.Fatalf("%s owned by %s, want keyB %s", cidr, owner[id], aipKeyB)
		}
	}
}

// TestEncodePeerAppendReplaceFlags verifies that the protocol flags encode
// append vs replace semantics exactly as the public PeerConfig contract
// documents.
func TestEncodePeerAppendReplaceFlags(t *testing.T) {
	tests := []struct {
		name            string
		cfg             wgtypes.Config
		wantDeviceFlag  uint32
		wantDeviceHas   bool
		wantPeerFlag    uint32
		wantPeerHasFlag bool
		wantIPCount     int
	}{
		{
			name: "append allowed IPs carries prefixes without replace flag",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:  aipKeyA,
				AllowedIPs: []net.IPNet{aipCIDR("192.168.1.0/24")},
			}}},
			wantDeviceHas:   false,
			wantPeerHasFlag: false,
			wantIPCount:     1,
		},
		{
			name: "replace allowed IPs sets WGPEER_F_REPLACE_ALLOWEDIPS",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         aipKeyA,
				ReplaceAllowedIPs: true,
				AllowedIPs:        []net.IPNet{aipCIDR("192.168.1.0/24")},
			}}},
			wantPeerHasFlag: true,
			wantPeerFlag:    unix.WGPEER_F_REPLACE_ALLOWEDIPS,
			wantIPCount:     1,
		},
		{
			name: "remove peer sets WGPEER_F_REMOVE_ME and no allowed IPs",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey: aipKeyA,
				Remove:    true,
			}}},
			wantPeerHasFlag: true,
			wantPeerFlag:    unix.WGPEER_F_REMOVE_ME,
			wantIPCount:     0,
		},
		{
			name: "update only sets WGPEER_F_UPDATE_ONLY",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:  aipKeyA,
				UpdateOnly: true,
			}}},
			wantPeerHasFlag: true,
			wantPeerFlag:    unix.WGPEER_F_UPDATE_ONLY,
			wantIPCount:     0,
		},
		{
			name: "replace allowed IPs plus update only combines flags",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         aipKeyA,
				UpdateOnly:        true,
				ReplaceAllowedIPs: true,
				AllowedIPs:        []net.IPNet{aipCIDR("10.0.0.0/8")},
			}}},
			wantPeerHasFlag: true,
			wantPeerFlag:    unix.WGPEER_F_REPLACE_ALLOWEDIPS | unix.WGPEER_F_UPDATE_ONLY,
			wantIPCount:     1,
		},
		{
			name: "replace peers sets WGDEVICE_F_REPLACE_PEERS",
			cfg: wgtypes.Config{
				ReplacePeers: true,
				Peers:        []wgtypes.PeerConfig{{PublicKey: aipKeyA}},
			},
			wantDeviceHas:  true,
			wantDeviceFlag: unix.WGDEVICE_F_REPLACE_PEERS,
			// Peer has no flags and no IPs.
			wantPeerHasFlag: false,
			wantIPCount:     0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := configAttrs("wg0", tt.cfg)
			if err != nil {
				t.Fatalf("configAttrs failed: %v", err)
			}
			wire := aipWalkDevice(t, data)

			if wire.HasDeviceFlags != tt.wantDeviceHas {
				t.Fatalf("device flags presence = %v, want %v (flags=%#x)", wire.HasDeviceFlags, tt.wantDeviceHas, wire.DeviceFlags)
			}
			if tt.wantDeviceHas && wire.DeviceFlags != tt.wantDeviceFlag {
				t.Fatalf("device flags = %#x, want %#x", wire.DeviceFlags, tt.wantDeviceFlag)
			}
			if len(wire.Peers) != 1 {
				t.Fatalf("expected one peer on the wire, got %d", len(wire.Peers))
			}
			pw := wire.Peers[0]
			if pw.HasFlags != tt.wantPeerHasFlag {
				t.Fatalf("peer flags presence = %v, want %v (flags=%#x)", pw.HasFlags, tt.wantPeerHasFlag, pw.Flags)
			}
			if tt.wantPeerHasFlag && pw.Flags != tt.wantPeerFlag {
				t.Fatalf("peer flags = %#x, want %#x", pw.Flags, tt.wantPeerFlag)
			}
			if len(pw.AllowedIPs) != tt.wantIPCount {
				t.Fatalf("peer wire prefix count = %d, want %d", len(pw.AllowedIPs), tt.wantIPCount)
			}
		})
	}
}

// TestBuildBatchesRepresentationAndAppendSemantics verifies that splitting
// a large peer configuration into netlink batches preserves every route
// identity and keeps replace semantics only on the first chunk; later
// chunks are appends so earlier prefixes are not wiped.
func TestBuildBatchesRepresentationAndAppendSemantics(t *testing.T) {
	// Three equivalent-storage spellings of one /24 followed by enough
	// distinct /32 routes to force two batches (ipBatchChunk + 1 total).
	ips := []net.IPNet{
		aipCIDR("192.168.1.0/24"),
		{IP: aipV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
		{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
	}
	for i := 0; i < ipBatchChunk-2; i++ {
		ips = append(ips, net.IPNet{
			IP:   net.IP{10, byte(i >> 8), byte(i & 0xff), 1},
			Mask: net.CIDRMask(32, 32),
		})
	}
	if len(ips) != ipBatchChunk+1 {
		t.Fatalf("fixture size = %d, want %d", len(ips), ipBatchChunk+1)
	}

	cfg := wgtypes.Config{
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:         aipKeyA,
			ReplaceAllowedIPs: true,
			AllowedIPs:        ips,
		}},
	}
	before := aipCloneIPNets(cfg.Peers[0].AllowedIPs)

	batches := buildBatches(cfg)
	if len(batches) != 2 {
		t.Fatalf("expected 2 batches, got %d", len(batches))
	}

	// The caller's address and mask material is preserved.
	if diff := cmp.Diff(before, cfg.Peers[0].AllowedIPs); diff != "" {
		t.Fatalf("buildBatches mutated caller material (-want +got):\n%s", diff)
	}

	// ReplacePeers may only appear on the first batch; subsequent batches
	// must not replace the peer list built by earlier messages.
	if !batches[0].ReplacePeers {
		t.Error("first batch must retain ReplacePeers=true")
	}
	if batches[1].ReplacePeers {
		t.Error("subsequent batch must clear ReplacePeers to avoid wiping prior batches")
	}

	// ReplaceAllowedIPs is applied only to the first chunk of a peer; the
	// remainder is appended.
	if len(batches[0].Peers) != 1 || !batches[0].Peers[0].ReplaceAllowedIPs {
		t.Error("first chunk must carry ReplaceAllowedIPs=true")
	}
	if len(batches[1].Peers) != 1 || batches[1].Peers[0].ReplaceAllowedIPs {
		t.Error("later chunk must not carry ReplaceAllowedIPs (append semantics)")
	}
	if got := len(batches[0].Peers[0].AllowedIPs); got != ipBatchChunk {
		t.Errorf("first chunk size = %d, want %d", got, ipBatchChunk)
	}
	if got := len(batches[1].Peers[0].AllowedIPs); got != 1 {
		t.Errorf("second chunk size = %d, want 1", got)
	}

	// Every route survives the batched encode/decode round-trip in order.
	var gotIDs []aipIdentity
	for bi, b := range batches {
		data, err := configAttrs("wg0", b)
		if err != nil {
			t.Fatalf("batch %d configAttrs failed: %v", bi, err)
		}
		dev, err := parseDeviceLoop(genetlink.Message{Data: data})
		if err != nil {
			t.Fatalf("batch %d parseDeviceLoop failed: %v", bi, err)
		}
		if len(dev.Peers) != 1 || dev.Peers[0].PublicKey != aipKeyA {
			t.Fatalf("batch %d peer correspondence lost: %+v", bi, dev.Peers)
		}
		gotIDs = append(gotIDs, aipIdentities(t, dev.Peers[0].AllowedIPs)...)
	}

	wantIDs := aipIdentities(t, ips)
	if diff := cmp.Diff(wantIDs, gotIDs); diff != "" {
		t.Fatalf("batched round-trip changed route set/order (-want +got):\n%s", diff)
	}
}

// TestMergeDevicesPeerIdentityOwnsPrefixes verifies the dump-merge path:
// prefixes arriving in subsequent netlink messages are appended to the
// peer identified by PublicKey, and never moved to another peer.
func TestMergeDevicesPeerIdentityOwnsPrefixes(t *testing.T) {
	target := &wgtypes.Device{Peers: []wgtypes.Peer{{
		PublicKey:  aipKeyA,
		AllowedIPs: []net.IPNet{aipCIDR("192.168.1.0/24")},
	}}}
	known := map[wgtypes.Key]int{aipKeyA: 0}

	incoming := &wgtypes.Device{Peers: []wgtypes.Peer{
		{
			PublicKey: aipKeyA,
			AllowedIPs: []net.IPNet{
				{IP: aipV4Mapped(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
				aipCIDR("fd00:dead:beef::/64"),
			},
		},
		{
			PublicKey:  aipKeyB,
			AllowedIPs: []net.IPNet{aipCIDR("10.0.0.0/8")},
		},
	}}

	mergeDevices(target, incoming, known)

	if len(target.Peers) != 2 {
		t.Fatalf("merged peer count = %d, want 2", len(target.Peers))
	}
	if target.Peers[0].PublicKey != aipKeyA {
		t.Fatalf("peer 0 key = %s, want keyA", target.Peers[0].PublicKey)
	}
	wantA := []aipIdentity{
		{Family: unix.AF_INET, Ones: 24, Network: "c0a80100"},
		{Family: unix.AF_INET, Ones: 24, Network: "c0a80100"},
		{Family: unix.AF_INET6, Ones: 64, Network: "fd00deadbeef00000000000000000000"},
	}
	if diff := cmp.Diff(wantA, aipIdentities(t, target.Peers[0].AllowedIPs)); diff != "" {
		t.Fatalf("keyA merged prefixes wrong (-want +got):\n%s", diff)
	}
	if target.Peers[1].PublicKey != aipKeyB {
		t.Fatalf("peer 1 key = %s, want keyB", target.Peers[1].PublicKey)
	}
	if diff := cmp.Diff(
		[]aipIdentity{{Family: unix.AF_INET, Ones: 8, Network: "0a000000"}},
		aipIdentities(t, target.Peers[1].AllowedIPs),
	); diff != "" {
		t.Fatalf("keyB prefixes wrong (-want +got):\n%s", diff)
	}
	if idx, ok := known[aipKeyB]; !ok || idx != 1 {
		t.Fatalf("known peer map not updated for keyB: %v", known)
	}
}
