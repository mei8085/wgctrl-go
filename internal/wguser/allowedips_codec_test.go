package wguser

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// This file protects the userspace WireGuard configuration text protocol
// codec (key=value dialog over the wg(8) xplatform socket) for AllowedIPs.
// The expectations are the CIDR semantics of the public
// wgtypes.PeerConfig contract:
//
//   - CIDR prefixes are rendered and parsed with their address family and
//     network range intact;
//   - different Go IP storage representations of the same prefix
//     (4-byte IPv4 vs 16-byte IPv4-mapped) canonicalize to the same
//     protocol line and route identity;
//   - replace_allowed_ips / replace_peers markers preserve append vs
//     replace meaning;
//   - every allowed_ip line stays associated with the preceding
//     public_key peer;
//   - caller address and mask material is not mutated.
//
// Everything here is in-memory: bytes.Buffer / strings.Reader and literal
// protocol dialogs.  No userspace daemon, UNIX socket, tunnel or external
// address service is involved.

// aipuIdentity is the representation-independent route identity carried by
// the text protocol after CIDR canonicalization.
type aipuIdentity struct {
	Family  string
	Ones    int
	Network string
}

var (
	aipuKeyA = wgtest.MustHexKey("b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33")
	aipuKeyB = wgtest.MustHexKey("58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376")
	aipuKeyC = wgtest.MustHexKey("662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58")
)

// aipuMappedV4 returns the 16-byte IPv4-mapped IPv6 storage form
// (::ffff:a.b.c.d) of an IPv4 address.
func aipuMappedV4(a, b, c, d byte) net.IP {
	return net.IP{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0xff, 0xff, a, b, c, d,
	}
}

func aipuCIDR(s string) net.IPNet { return wgtest.MustCIDR(s) }

// aipuCloneIPNets returns a deep copy of in.
func aipuCloneIPNets(in []net.IPNet) []net.IPNet {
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

// aipuIdentityOf canonicalizes a parsed/encoded prefix into its CIDR route
// identity, folding IPv4-mapped storage with an IPv4-width mask back to
// the IPv4 family.
func aipuIdentityOf(t *testing.T, n net.IPNet) aipuIdentity {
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
		return aipuIdentity{Family: "ipv4", Ones: ones, Network: hex.EncodeToString(masked.To4())}
	}
	return aipuIdentity{Family: "ipv6", Ones: ones, Network: hex.EncodeToString(masked.To16())}
}

func aipuIdentities(t *testing.T, ips []net.IPNet) []aipuIdentity {
	t.Helper()
	out := make([]aipuIdentity, 0, len(ips))
	for _, n := range ips {
		out = append(out, aipuIdentityOf(t, n))
	}
	return out
}

// TestWriteConfigAllowedIPsRepresentationContract pins the exact textual
// protocol material emitted for a peer carrying the same IPv4 prefix in
// different storage representations, alongside family and marker
// semantics.
func TestWriteConfigAllowedIPsRepresentationContract(t *testing.T) {
	cfg := wgtypes.Config{
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:         aipuKeyA,
				ReplaceAllowedIPs: true,
				AllowedIPs: []net.IPNet{
					aipuCIDR("192.168.1.0/24"),
					{IP: net.IP{192, 168, 1, 0}, Mask: net.CIDRMask(24, 32)},
					{IP: aipuMappedV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
					aipuCIDR("10.0.0.0/8"),
				},
			},
			{
				// No ReplaceAllowedIPs: this peer's lines are an append.
				PublicKey: aipuKeyB,
				AllowedIPs: []net.IPNet{
					aipuCIDR("fd00:dead:beef::/64"),
				},
			},
		},
	}

	var buf bytes.Buffer
	writeConfig(&buf, cfg)

	want := `replace_peers=true
public_key=b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33
replace_allowed_ips=true
allowed_ip=192.168.1.0/24
allowed_ip=192.168.1.0/24
allowed_ip=192.168.1.0/24
allowed_ip=10.0.0.0/8
public_key=58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376
allowed_ip=fd00:dead:beef::/64
`
	if diff := cmp.Diff(want, buf.String()); diff != "" {
		t.Fatalf("unexpected userspace configuration text (-want +got):\n%s", diff)
	}

	// The equivalent storage spellings must not produce distinct protocol
	// lines (and thus must not read as additional authorization).
	if got := bytes.Count(buf.Bytes(), []byte("allowed_ip=192.168.1.0/24\n")); got != 3 {
		t.Fatalf("expected 3 canonical 192.168.1.0/24 lines (one per supplied entry), got %d", got)
	}
	if strings.Contains(buf.String(), "ffff:192.168.1") {
		t.Fatal("16-byte mapped storage must be canonicalized to IPv4 CIDR text")
	}
}

// TestWriteConfigAppendAndReplaceMarkers verifies the textual flags that
// carry append vs replace semantics for peers and devices.
func TestWriteConfigAppendAndReplaceMarkers(t *testing.T) {
	zeroKey := wgtypes.Key{}
	keyHex := hex.EncodeToString(zeroKey[:])

	tests := []struct {
		name string
		cfg  wgtypes.Config
		want string
	}{
		{
			name: "append allowed IPs: no replace marker",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:  zeroKey,
				AllowedIPs: []net.IPNet{aipuCIDR("192.0.2.0/24")},
			}}},
			want: "public_key=" + keyHex + "\n" +
				"allowed_ip=192.0.2.0/24\n",
		},
		{
			name: "replace allowed IPs: marker precedes prefixes",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         zeroKey,
				ReplaceAllowedIPs: true,
				AllowedIPs:        []net.IPNet{aipuCIDR("192.0.2.0/24")},
			}}},
			want: "public_key=" + keyHex + "\n" +
				"replace_allowed_ips=true\n" +
				"allowed_ip=192.0.2.0/24\n",
		},
		{
			name: "replace peers: device marker first",
			cfg: wgtypes.Config{
				ReplacePeers: true,
				Peers:        []wgtypes.PeerConfig{{PublicKey: zeroKey}},
			},
			want: "replace_peers=true\n" +
				"public_key=" + keyHex + "\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			writeConfig(&buf, tt.cfg)
			if diff := cmp.Diff(tt.want, buf.String()); diff != "" {
				t.Fatalf("unexpected configuration text (-want +got):\n%s", diff)
			}
		})
	}
}

// aipuGetDialog is in-memory protocol material modeled on the
// get=1 key=value response dialect.  It mixes canonical CIDR text,
// host-bit-set text and the explicit IPv4-mapped IPv6 spelling of one
// prefix across three peers.
const aipuGetDialog = `public_key=b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33
allowed_ip=192.168.1.0/24
allowed_ip=192.168.1.255/24
allowed_ip=::ffff:192.168.1.0/120
allowed_ip=10.0.0.0/8
public_key=58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376
allowed_ip=fd00:dead:beef::/64
allowed_ip=::/0
public_key=662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58
allowed_ip=192.168.4.10/32
allowed_ip=192.168.4.11/32
errno=0
`

// TestParseDeviceAllowedIPsCIDRContract parses the in-memory dialog and
// protects family, network range and peer correspondence on the decode
// side of the userspace protocol.
func TestParseDeviceAllowedIPsCIDRContract(t *testing.T) {
	dev, err := parseDevice(strings.NewReader(aipuGetDialog))
	if err != nil {
		t.Fatalf("parseDevice failed: %v", err)
	}
	if len(dev.Peers) != 3 {
		t.Fatalf("parsed %d peers, want 3", len(dev.Peers))
	}

	wantKeys := []wgtypes.Key{aipuKeyA, aipuKeyB, aipuKeyC}
	for i, want := range wantKeys {
		if dev.Peers[i].PublicKey != want {
			t.Fatalf("peer %d key = %s, want %s", i, dev.Peers[i].PublicKey, want)
		}
	}

	// Peer A: three storage/text spellings of 192.168.1.0/24 plus 10/8.
	peerA := dev.Peers[0].AllowedIPs
	if len(peerA) != 4 {
		t.Fatalf("peer A has %d AllowedIPs, want 4", len(peerA))
	}
	wantAIDs := []aipuIdentity{
		{Family: "ipv4", Ones: 24, Network: "c0a80100"},
		{Family: "ipv4", Ones: 24, Network: "c0a80100"},                          // host bits masked by ParseCIDR
		{Family: "ipv6", Ones: 120, Network: "00000000000000000000ffffc0a80100"}, // mapped /120 storage preserved
		{Family: "ipv4", Ones: 8, Network: "0a000000"},
	}
	if diff := cmp.Diff(wantAIDs, aipuIdentities(t, peerA)); diff != "" {
		t.Fatalf("peer A route identities wrong (-want +got):\n%s", diff)
	}

	// The explicit mapped-/120 line keeps its 16-byte address and 120-bit
	// mask material, yet its CIDR range agrees with the IPv4 /24.
	mapped := peerA[2]
	if ones, bits := mapped.Mask.Size(); ones != 120 || bits != 128 {
		t.Fatalf("mapped prefix mask = (%d,%d), want (120,128)", ones, bits)
	}
	if len(mapped.IP) != net.IPv6len ||
		mapped.IP[10] != 0xff || mapped.IP[11] != 0xff ||
		!bytes.Equal(mapped.IP[12:16], []byte{192, 168, 1, 0}) {
		t.Fatalf("mapped address material not preserved: %#v", mapped.IP)
	}
	for _, addr := range []string{"192.168.1.0", "192.168.1.1", "192.168.1.77", "192.168.1.255"} {
		if !mapped.Contains(net.ParseIP(addr)) {
			t.Errorf("mapped /120 must contain %s", addr)
		}
	}
	for _, addr := range []string{"192.168.2.0", "192.168.0.255", "10.0.0.1"} {
		if mapped.Contains(net.ParseIP(addr)) {
			t.Errorf("mapped /120 must not contain %s", addr)
		}
	}

	// Peer B: IPv6 prefixes only.
	peerB := dev.Peers[1].AllowedIPs
	if diff := cmp.Diff([]aipuIdentity{
		{Family: "ipv6", Ones: 64, Network: "fd00deadbeef00000000000000000000"},
		{Family: "ipv6", Ones: 0, Network: "00000000000000000000000000000000"},
	}, aipuIdentities(t, peerB)); diff != "" {
		t.Fatalf("peer B route identities wrong (-want +got):\n%s", diff)
	}
	if !peerB[0].Contains(net.ParseIP("fd00:dead:beef::ffff:ffff:ffff:ffff")) {
		t.Error("fd00:dead:beef::/64 must contain its last address")
	}
	if peerB[0].Contains(net.ParseIP("fd00:dead:beef:1::1")) {
		t.Error("fd00:dead:beef::/64 must not contain the next /64")
	}
	if peerB[1].Contains(net.ParseIP("192.168.1.5")) {
		t.Error("::/0 is an IPv6 default route and must not contain IPv4 addresses")
	}

	// Peer C: the two IPv4 host routes.
	peerC := dev.Peers[2].AllowedIPs
	if diff := cmp.Diff([]aipuIdentity{
		{Family: "ipv4", Ones: 32, Network: "c0a8040a"},
		{Family: "ipv4", Ones: 32, Network: "c0a8040b"},
	}, aipuIdentities(t, peerC)); diff != "" {
		t.Fatalf("peer C route identities wrong (-want +got):\n%s", diff)
	}

	// Global ownership invariant: canonical routes are attributed to exactly
	// the peer whose public_key section preceded their allowed_ip lines.
	owner := make(map[aipuIdentity]wgtypes.Key)
	for _, p := range dev.Peers {
		for _, id := range aipuIdentities(t, p.AllowedIPs) {
			if prev, ok := owner[id]; ok && prev != p.PublicKey {
				t.Fatalf("route %+v attributed to both %s and %s", id, prev, p.PublicKey)
			}
			owner[id] = p.PublicKey
		}
	}
	if owner[aipuIdentity{Family: "ipv4", Ones: 32, Network: "c0a8040a"}] != aipuKeyC {
		t.Error("192.168.4.10/32 must belong to keyC")
	}
	if owner[aipuIdentity{Family: "ipv6", Ones: 64, Network: "fd00deadbeef00000000000000000000"}] != aipuKeyB {
		t.Error("fd00:dead:beef::/64 must belong to keyB")
	}
}

// TestWriteConfigParseDeviceRoundTripRoutes is the userspace
// representation round-trip: a PeerConfig built from mixed storage
// representations is serialized to the text protocol and parsed back;
// the CIDR route identities must point at the same original routes, and
// a second serialization is stable.  Caller material is never mutated.
func TestWriteConfigParseDeviceRoundTripRoutes(t *testing.T) {
	inputs := []net.IPNet{
		aipuCIDR("192.168.1.0/24"),
		{IP: net.IP{192, 168, 1, 0}, Mask: net.CIDRMask(24, 32)},
		{IP: aipuMappedV4(192, 168, 1, 0), Mask: net.CIDRMask(24, 32)},
		aipuCIDR("10.0.0.0/8"),
		aipuCIDR("fd00:dead:beef::/64"),
		aipuCIDR("::/0"),
	}
	before := aipuCloneIPNets(inputs)

	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:         aipuKeyA,
		ReplaceAllowedIPs: true,
		AllowedIPs:        inputs,
	}}}

	var buf bytes.Buffer
	writeConfig(&buf, cfg)

	// Encoding must leave the caller's address and mask material as-is.
	if diff := cmp.Diff(before, inputs); diff != "" {
		t.Fatalf("writeConfig mutated caller IP/mask material (-want +got):\n%s", diff)
	}

	dev, err := parseDevice(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("parseDevice of encoded config failed: %v", err)
	}
	if len(dev.Peers) != 1 || dev.Peers[0].PublicKey != aipuKeyA {
		t.Fatalf("round-trip lost peer correspondence: %+v", dev.Peers)
	}

	wantIDs := aipuIdentities(t, inputs)
	gotIDs := aipuIdentities(t, dev.Peers[0].AllowedIPs)
	if diff := cmp.Diff(wantIDs, gotIDs); diff != "" {
		t.Fatalf("userspace round-trip changed routes (-want +got):\n%s", diff)
	}

	// Re-serializing the parsed device peer must produce the same route
	// material (canonicalization is stable across the round-trip).
	cfg2 := wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:  dev.Peers[0].PublicKey,
		AllowedIPs: dev.Peers[0].AllowedIPs,
	}}}
	var buf2 bytes.Buffer
	writeConfig(&buf2, cfg2)
	dev2, err := parseDevice(bytes.NewReader(buf2.Bytes()))
	if err != nil {
		t.Fatalf("second parseDevice failed: %v", err)
	}
	if diff := cmp.Diff(gotIDs, aipuIdentities(t, dev2.Peers[0].AllowedIPs)); diff != "" {
		t.Fatalf("second round-trip unstable (-want +got):\n%s", diff)
	}

	// The canonical text must carry exactly one line per route entry with
	// the expected CIDR spellings and no mapped-IPv6 leakage.
	text := buf.String()
	for _, line := range []string{
		"allowed_ip=192.168.1.0/24\n",
		"allowed_ip=10.0.0.0/8\n",
		"allowed_ip=fd00:dead:beef::/64\n",
		"allowed_ip=::/0\n",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("encoded text missing %q", line)
		}
	}
	if strings.Contains(text, "::ffff:") {
		t.Errorf("canonical userspace text leaked mapped storage spelling:\n%s", text)
	}
}
