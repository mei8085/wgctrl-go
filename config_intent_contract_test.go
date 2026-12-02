package wgctrl

// This file tests the public configuration contract at the wgctrl.Client
// boundary: callers express "not provided" with nil pointers and "explicit
// clear" with non-nil pointers to zero values.  The public Client must hand
// that exact intent shape (including pointer identity) to the backend
// wginternal.Client implementations, which in turn encode it into the Linux
// generic netlink attributes and the userspace UAPI text protocol covered by
// internal/wglinux/contract_intent_test.go and
// internal/wguser/contract_intent_test.go.

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wginternal"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const contractPublicDevice = "wgcontract0"

// contractPublicRecorder is a backend double at the wginternal.Client seam.
// It records the exact wgtypes.Config values the public Client dispatches.
type contractPublicRecorder struct {
	names   []string
	configs []wgtypes.Config
}

func (r *contractPublicRecorder) Close() error                        { return nil }
func (r *contractPublicRecorder) Devices() ([]*wgtypes.Device, error) { return nil, nil }
func (r *contractPublicRecorder) Device(string) (*wgtypes.Device, error) {
	return nil, nil
}

func (r *contractPublicRecorder) ConfigureDevice(name string, cfg wgtypes.Config) error {
	r.names = append(r.names, name)
	r.configs = append(r.configs, cfg)
	return nil
}

func newContractPublicClient(r *contractPublicRecorder) *Client {
	return &Client{cs: []wginternal.Client{r}}
}

// TestContractPublicClientThreadsThreeIntents runs the same
// baseline -> incremental preserve -> explicit clear story used by the backend
// protocol suites through the public (*wgctrl.Client).ConfigureDevice entry
// point and verifies the contract reaches the backend seam unchanged.
func TestContractPublicClientThreadsThreeIntents(t *testing.T) {
	rec := &contractPublicRecorder{}
	c := newContractPublicClient(rec)

	const (
		devPrivHex  = "e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"
		peerAHex    = "b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33"
		peerAPskHex = "188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52"
	)

	priv := wgtest.MustHexKey(devPrivHex)
	peerA := wgtest.MustHexKey(peerAHex)
	psk := wgtest.MustHexKey(peerAPskHex)
	port := 51820
	mark := 1
	keep := 25 * time.Second

	ips := []net.IPNet{
		wgtest.MustCIDR("198.51.100.7/32"),
		wgtest.MustCIDR("2001:db8:1::7/128"),
	}

	// Call 1: full baseline, every field set.
	baseline := wgtypes.Config{
		PrivateKey:   &priv,
		ListenPort:   &port,
		FirewallMark: &mark,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   peerA,
			PresharedKey:                &psk,
			Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"),
			PersistentKeepaliveInterval: &keep,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  ips,
		}},
	}

	// Call 2: legal incremental update; only the endpoint is provided.
	newEndpoint := wgtest.MustUDPAddr("203.0.113.9:51821")
	incremental := wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey: peerA,
			Endpoint:  newEndpoint,
		}},
	}

	// Call 3: explicit clears for device mark and peer key/tunnel params.
	zeroKey := wgtypes.Key{}
	zeroMark := 0
	zeroKeep := time.Duration(0)
	clear := wgtypes.Config{
		FirewallMark: &zeroMark,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   peerA,
			PresharedKey:                &zeroKey,
			PersistentKeepaliveInterval: &zeroKeep,
			ReplaceAllowedIPs:           true,
		}},
	}

	calls := []wgtypes.Config{baseline, incremental, clear}

	// Snapshot caller-owned byte material to prove the public entry does not
	// mutate the caller's config or shared key/IP bytes.
	privSnap := priv
	pskSnap := psk
	ip4Snap := append(net.IP(nil), ips[0].IP...)
	ip6Snap := append(net.IP(nil), ips[1].IP...)

	for i, cfg := range calls {
		if err := c.ConfigureDevice(contractPublicDevice, cfg); err != nil {
			t.Fatalf("call %d: ConfigureDevice failed: %v", i+1, err)
		}
	}

	if diff := cmp.Diff([]string{
		contractPublicDevice, contractPublicDevice, contractPublicDevice,
	}, rec.names); diff != "" {
		t.Fatalf("backend received unexpected device names (-want +got):\n%s", diff)
	}
	if len(rec.configs) != len(calls) {
		t.Fatalf("expected %d backend configs, got %d", len(calls), len(rec.configs))
	}

	// The facade must hand through the exact config values, including the
	// nil-vs-non-nil-zero intent distinction.
	for i, want := range calls {
		if diff := cmp.Diff(want, rec.configs[i],
			cmp.Comparer(func(a, b net.IP) bool { return a.Equal(b) })); diff != "" {
			t.Fatalf("recorded config %d differs from caller config (-want +got):\n%s", i+1, diff)
		}
	}

	// Pointer identity: the public Client must not copy or normalize the
	// caller's intent pointers.
	if rec.configs[0].PrivateKey != &priv {
		t.Fatal("baseline PrivateKey pointer identity not preserved")
	}
	if rec.configs[2].FirewallMark != &zeroMark {
		t.Fatal("clear FirewallMark pointer identity not preserved")
	}
	if rec.configs[2].Peers[0].PresharedKey != &zeroKey {
		t.Fatal("clear PresharedKey pointer identity not preserved")
	}
	if rec.configs[2].Peers[0].PersistentKeepaliveInterval != &zeroKeep {
		t.Fatal("clear keepalive pointer identity not preserved")
	}

	// The incremental config must arrive with every unspecified field nil:
	// this is the preserve intent the backends rely on.
	inc := rec.configs[1]
	if inc.PrivateKey != nil || inc.ListenPort != nil || inc.FirewallMark != nil || inc.ReplacePeers {
		t.Fatalf("incremental device intent shape altered: %+v", inc)
	}
	ip := inc.Peers[0]
	if ip.PresharedKey != nil || ip.PersistentKeepaliveInterval != nil ||
		ip.ReplaceAllowedIPs || len(ip.AllowedIPs) != 0 || ip.Remove || ip.UpdateOnly {
		t.Fatalf("incremental peer intent shape altered: %+v", ip)
	}
	if ip.Endpoint != newEndpoint {
		t.Fatal("incremental endpoint pointer not preserved")
	}

	// The clear config must arrive with non-nil zero pointers: this is the
	// explicit-clear intent, which must never be collapsed into "not provided".
	cl := rec.configs[2]
	if cl.FirewallMark == nil || *cl.FirewallMark != 0 {
		t.Fatalf("explicit fwmark clear lost its non-nil zero pointer: %+v", cl.FirewallMark)
	}
	cp := cl.Peers[0]
	if cp.PresharedKey == nil || *cp.PresharedKey != (wgtypes.Key{}) {
		t.Fatalf("explicit psk clear lost its non-nil zero pointer: %+v", cp.PresharedKey)
	}
	if cp.PersistentKeepaliveInterval == nil || *cp.PersistentKeepaliveInterval != 0 {
		t.Fatalf("explicit keepalive clear lost its non-nil zero pointer: %+v",
			cp.PersistentKeepaliveInterval)
	}
	if !cp.ReplaceAllowedIPs {
		t.Fatal("explicit allowed-IP clear flag lost")
	}

	// Caller material unchanged after traversing the public Client.
	if priv != privSnap || psk != pskSnap {
		t.Fatal("caller key arrays were modified by ConfigureDevice")
	}
	if !bytes.Equal(ips[0].IP, ip4Snap) || !bytes.Equal(ips[1].IP, ip6Snap) {
		t.Fatal("caller IP byte material was modified by ConfigureDevice")
	}
}

// TestContractPublicClientNilAndZeroAreDistinct documents the core contract
// invariant at the public boundary with the smallest possible configs:
// nil means preserve, while a pointer to the zero key means clear.
func TestContractPublicClientNilAndZeroAreDistinct(t *testing.T) {
	rec := &contractPublicRecorder{}
	c := newContractPublicClient(rec)

	if err := c.ConfigureDevice(contractPublicDevice, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{PublicKey: wgtest.MustPublicKey()}},
	}); err != nil {
		t.Fatalf("preserve call failed: %v", err)
	}

	zeroKey := wgtypes.Key{}
	if err := c.ConfigureDevice(contractPublicDevice, wgtypes.Config{
		PrivateKey: &zeroKey,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:    wgtest.MustPublicKey(),
			PresharedKey: &zeroKey,
		}},
	}); err != nil {
		t.Fatalf("clear call failed: %v", err)
	}

	if len(rec.configs) != 2 {
		t.Fatalf("expected two recorded configs, got %d", len(rec.configs))
	}

	preserve := rec.configs[0]
	if preserve.PrivateKey != nil {
		t.Fatal("nil PrivateKey must remain nil (preserve intent)")
	}
	if preserve.Peers[0].PresharedKey != nil {
		t.Fatal("nil PresharedKey must remain nil (preserve intent)")
	}

	clear := rec.configs[1]
	if clear.PrivateKey == nil || *clear.PrivateKey != (wgtypes.Key{}) {
		t.Fatal("non-nil zero PrivateKey must survive as explicit clear")
	}
	if clear.Peers[0].PresharedKey == nil || *clear.Peers[0].PresharedKey != (wgtypes.Key{}) {
		t.Fatal("non-nil zero PresharedKey must survive as explicit clear")
	}

	// The two intents must be observably different at the backend seam.
	if (preserve.PrivateKey == nil) == (clear.PrivateKey == nil) {
		t.Fatal("preserve and clear intents were not distinguished")
	}
}
