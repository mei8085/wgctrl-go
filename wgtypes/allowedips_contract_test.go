package wgtypes_test

import (
	"net"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// This file protects the CIDR semantics and the public peer configuration
// contract that the protocol codec tests in internal/wglinux and
// internal/wguser use as their expected behavior.
//
// A WireGuard AllowedIPs prefix is one CIDR network.  The same prefix may
// be held in different Go storage representations (4-byte IPv4 storage,
// 16-byte IPv4-mapped IPv6 storage, ...); its identity is determined by
// address family, host-bits-zeroed network address and prefix length, not
// by the length of the net.IP slice.

// aipRoute is the representation-independent identity of an AllowedIPs
// prefix.
type aipRoute struct {
	Family  string
	Network string
	Prefix  int
}

// aipRouteOf canonicalizes n into its CIDR route identity.  It follows
// net.IPNet's own CIDR semantics (host bits are masked off) and folds the
// 16-byte IPv4-mapped storage used for IPv4 addresses back to 4-byte IPv4.
func aipRouteOf(t *testing.T, n net.IPNet) aipRoute {
	t.Helper()

	ones, bits := n.Mask.Size()
	if ones == 0 && bits == 0 {
		t.Fatalf("CIDR %q has no contiguous mask", n.String())
	}

	masked := n.IP.Mask(n.Mask)
	if masked == nil {
		t.Fatalf("CIDR %q has an IP/mask length mismatch", n.String())
	}

	// A 32-bit mask is unambiguously IPv4 storage.
	if bits == net.IPv4len*8 {
		v4 := masked.To4()
		if v4 == nil {
			t.Fatalf("CIDR %q reported IPv4 mask but address %v is not IPv4", n.String(), n.IP)
		}
		return aipRoute{Family: "ipv4", Network: v4.String(), Prefix: ones}
	}

	// A 4-byte mask combined with a 16-byte IPv4-mapped address is the
	// same IPv4 prefix in alternate storage.
	if v4 := masked.To4(); v4 != nil && len(n.Mask) == net.IPv4len {
		return aipRoute{Family: "ipv4", Network: v4.String(), Prefix: ones}
	}

	return aipRoute{Family: "ipv6", Network: masked.To16().String(), Prefix: ones}
}

// aipMappedV4 returns the 16-byte IPv4-mapped IPv6 representation
// (::ffff:a.b.c.d) of an IPv4 address.
func aipMappedV4(a, b, c, d byte) net.IP {
	return net.IP{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0xff, 0xff, a, b, c, d,
	}
}

// TestPeerConfigAllowedIPsContract pins the public configuration contract
// that both protocol codecs implement.
func TestPeerConfigAllowedIPsContract(t *testing.T) {
	// The zero-value flags mean "append": a zero Config replaces neither
	// the peer list nor (per PeerConfig) the existing AllowedIPs.
	var cfg wgtypes.Config
	if cfg.ReplacePeers {
		t.Fatal("zero Config.ReplacePeers must mean peers are appended")
	}
	var peer wgtypes.PeerConfig
	if peer.ReplaceAllowedIPs {
		t.Fatal("zero PeerConfig.ReplaceAllowedIPs must mean allowed IPs are appended")
	}

	// AllowedIPs is exposed to callers as standard CIDR net.IPNet values on
	// both the configuration and device/peer public types; constructing
	// the structs with a []net.IPNet slice is the compile-time contract.
	input := []net.IPNet{
		{IP: net.IP{192, 168, 1, 0}, Mask: net.CIDRMask(24, 32)},
		{IP: aipMappedV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
	}
	pc := wgtypes.PeerConfig{
		PublicKey:         wgtypes.Key{0x01, 0x02, 0x03},
		ReplaceAllowedIPs: true,
		AllowedIPs:        input,
	}
	devicePeer := wgtypes.Peer{AllowedIPs: input}

	// The public types store caller-supplied address and mask material
	// verbatim; canonicalization is the responsibility of the codecs.
	if diff := cmp.Diff(input, pc.AllowedIPs); diff != "" {
		t.Fatalf("PeerConfig must retain the supplied IP/mask material (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(input, devicePeer.AllowedIPs); diff != "" {
		t.Fatalf("Peer must retain the supplied IP/mask material (-want +got):\n%s", diff)
	}
	mapped := pc.AllowedIPs[1].IP
	if len(mapped) != net.IPv6len || !mapped.Equal(aipMappedV4(192, 168, 1, 0)) {
		t.Fatalf("16-byte mapped address material was altered: %v", mapped)
	}
}

// TestAllowedIPsCIDRSemantics exercises the CIDR expectation oracle across
// address families and IP storage representations.
func TestAllowedIPsCIDRSemantics(t *testing.T) {
	tests := []struct {
		name         string
		ipn          net.IPNet
		wantRoute    aipRoute
		wantContains map[string]bool
	}{
		{
			name:      "ipv4 /24 parsed from CIDR",
			ipn:       wgtypesMustCIDR(t, "192.168.1.0/24"),
			wantRoute: aipRoute{Family: "ipv4", Network: "192.168.1.0", Prefix: 24},
			wantContains: map[string]bool{
				"192.168.1.0":   true, // network address
				"192.168.1.1":   true, // first host
				"192.168.1.5":   true,
				"192.168.1.255": true, // broadcast
				"192.168.2.1":   false,
				"192.168.0.255": false,
				"10.0.0.1":      false,
			},
		},
		{
			name:      "ipv4 /24 explicit 4-byte storage",
			ipn:       net.IPNet{IP: net.IP{192, 168, 1, 0}, Mask: net.CIDRMask(24, 32)},
			wantRoute: aipRoute{Family: "ipv4", Network: "192.168.1.0", Prefix: 24},
			wantContains: map[string]bool{
				"192.168.1.255": true,
				"192.168.2.0":   false,
			},
		},
		{
			name:      "ipv4 /24 in 16-byte mapped storage",
			ipn:       net.IPNet{IP: aipMappedV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
			wantRoute: aipRoute{Family: "ipv4", Network: "192.168.1.0", Prefix: 24},
			wantContains: map[string]bool{
				"192.168.1.10":  true,
				"192.168.1.255": true,
				"192.168.2.1":   false,
			},
		},
		{
			name:      "ipv4 /24 with host bits set in CIDR text",
			ipn:       wgtypesMustCIDR(t, "192.168.1.255/24"),
			wantRoute: aipRoute{Family: "ipv4", Network: "192.168.1.0", Prefix: 24},
			wantContains: map[string]bool{
				"192.168.1.1":   true,
				"192.168.1.255": true,
			},
		},
		{
			name:      "ipv4 default route",
			ipn:       wgtypesMustCIDR(t, "0.0.0.0/0"),
			wantRoute: aipRoute{Family: "ipv4", Network: "0.0.0.0", Prefix: 0},
			wantContains: map[string]bool{
				"0.0.0.0":         true,
				"8.8.8.8":         true,
				"255.255.255.255": true,
			},
		},
		{
			name:      "ipv4 host route",
			ipn:       wgtypesMustCIDR(t, "10.20.30.40/32"),
			wantRoute: aipRoute{Family: "ipv4", Network: "10.20.30.40", Prefix: 32},
			wantContains: map[string]bool{
				"10.20.30.40": true,
				"10.20.30.41": false,
				"10.20.30.0":  false,
			},
		},
		{
			name:      "ipv6 /64",
			ipn:       wgtypesMustCIDR(t, "fd00:dead:beef::/64"),
			wantRoute: aipRoute{Family: "ipv6", Network: "fd00:dead:beef::", Prefix: 64},
			wantContains: map[string]bool{
				"fd00:dead:beef::1":                   true,
				"fd00:dead:beef::ffff:ffff:ffff:ffff": true,
				"fd00:dead:beef:1::1":                 false,
				"fd00:dead:beee::1":                   false,
				"192.168.1.5":                         false, // family separation
			},
		},
		{
			name:      "ipv6 default route",
			ipn:       wgtypesMustCIDR(t, "::/0"),
			wantRoute: aipRoute{Family: "ipv6", Network: "::", Prefix: 0},
			wantContains: map[string]bool{
				"::1":         true,
				"2001:db8::1": true,
				"192.168.1.5": false, // an IPv4 address is not in the IPv6 default route
			},
		},
		{
			name:      "ipv6 host route",
			ipn:       wgtypesMustCIDR(t, "2001:db8::1/128"),
			wantRoute: aipRoute{Family: "ipv6", Network: "2001:db8::1", Prefix: 128},
			wantContains: map[string]bool{
				"2001:db8::1": true,
				"2001:db8::2": false,
				"2001:db8::":  false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotRoute := aipRouteOf(t, tt.ipn)
			if diff := cmp.Diff(tt.wantRoute, gotRoute); diff != "" {
				t.Fatalf("unexpected CIDR route identity (-want +got):\n%s", diff)
			}

			for addr, want := range tt.wantContains {
				ip := net.ParseIP(addr)
				if ip == nil {
					t.Fatalf("invalid probe address %q", addr)
				}
				if got := tt.ipn.Contains(ip); got != want {
					t.Errorf("Contains(%s) = %v, want %v for %s", addr, got, want, tt.ipn.String())
				}
			}
		})
	}
}

// TestAllowedIPsEquivalentRepresentationsSameAuthorization verifies that the
// storage variants of one IPv4 prefix describe exactly the same network
// range.  The codec must map all of them to the same address family and
// route identity; equivalent representations never widen or split the
// authorization into additional routes.
func TestAllowedIPsEquivalentRepresentationsSameAuthorization(t *testing.T) {
	variants := []net.IPNet{
		wgtypesMustCIDR(t, "192.168.1.0/24"),
		{IP: net.IP{192, 168, 1, 0}, Mask: net.CIDRMask(24, 32)},
		{IP: aipMappedV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
		// Explicit IPv4-mapped IPv6 CIDR with a 120-bit prefix is the
		// mapped-storage spelling of the same IPv4 /24 range.
		wgtypesMustCIDR(t, "::ffff:192.168.1.0/120"),
	}

	probes := map[string]bool{
		"192.168.1.0":   true,
		"192.168.1.1":   true,
		"192.168.1.77":  true,
		"192.168.1.255": true,
		"192.168.2.0":   false,
		"192.168.0.255": false,
		"172.16.0.1":    false,
	}

	var canonical aipRoute
	for i, n := range variants {
		for addr, want := range probes {
			if got := n.Contains(net.ParseIP(addr)); got != want {
				t.Fatalf("variant %d (%s): Contains(%s) = %v, want %v", i, n.String(), addr, got, want)
			}
		}

		// The three native/alternate IPv4-storage variants share one
		// canonical route identity.  The explicit mapped-/120 spelling keeps
		// its 128-bit storage identity but agrees on every IPv4 probe above.
		if i < 3 {
			route := aipRouteOf(t, n)
			if i == 0 {
				canonical = route
			} else if route != canonical {
				t.Fatalf("representation variant %d produced route %+v, want %+v", i, route, canonical)
			}
		}
	}

	if canonical != (aipRoute{Family: "ipv4", Network: "192.168.1.0", Prefix: 24}) {
		t.Fatalf("unexpected canonical route: %+v", canonical)
	}
}

func wgtypesMustCIDR(t *testing.T, s string) net.IPNet {
	t.Helper()
	_, cidr, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("failed to parse CIDR %q: %v", s, err)
	}
	return *cidr
}
