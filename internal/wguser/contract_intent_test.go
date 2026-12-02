//go:build !windows
// +build !windows

package wguser

// This file contains contract integration tests for the public
// wgtypes.Config / wgtypes.PeerConfig configuration contract against the
// userspace WireGuard UAPI text protocol.
//
// As with the Linux generic netlink suite (see
// internal/wglinux/contract_intent_test.go), the three configuration intents
// are distinguished on the wire:
//
//   - nil pointer / absent slice  -> no key=value line is written (preserve);
//   - non-nil pointer to a value  -> the line carries the value (set);
//   - non-nil pointer to zero     -> the line carries an explicit zero value
//     (zero hex key, port/mark/interval 0, or replace_allowed_ips=true with
//     no allowed_ip lines) which clears the target.
//
// A local UNIX domain socket acts as the userspace protocol substitute: it
// records the exact UAPI request text, maintains canonical effective state,
// and answers get=1 requests so the real wguser parser can reconstruct a
// wgtypes.Device.  The deterministic scenario fixtures mirror the Linux suite
// so equivalent updates must converge on the same effective state in both
// backends.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mikioh/ipaddr"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const contractUSDevice = "wgcontract0"

// Deterministic material identical to the Linux contract suite.
const (
	contractUSDevPrivHex    = "e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"
	contractUSPeerAPubHex   = "b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33"
	contractUSPeerAPskHex   = "188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52"
	contractUSPeerBPubHex   = "58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376"
	contractUSDevListenPort = 51820
	contractUSDevFwMark     = 1
	contractUSPeerKeepalive = 25 * time.Second
)

const contractUSZeroKeyHex = "0000000000000000000000000000000000000000000000000000000000000000"

func contractUSDevPrivateKey() wgtypes.Key  { return wgtest.MustHexKey(contractUSDevPrivHex) }
func contractUSPeerAPublicKey() wgtypes.Key { return wgtest.MustHexKey(contractUSPeerAPubHex) }
func contractUSPeerAPresharedKey() wgtypes.Key {
	return wgtest.MustHexKey(contractUSPeerAPskHex)
}
func contractUSPeerBPublicKey() wgtypes.Key { return wgtest.MustHexKey(contractUSPeerBPubHex) }

func contractUSCmpOpts() []cmp.Option {
	return []cmp.Option{
		cmp.Comparer(func(a, b net.IP) bool { return a.Equal(b) }),
	}
}

func contractUSHex(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }

// contractUSPeerWire is the decoded representation of one peer block in a
// set=1 UAPI request. Pointer fields are nil exactly when the corresponding
// line was absent.
type contractUSPeerWire struct {
	publicKey         wgtypes.Key
	remove            bool
	updateOnly        bool
	presharedKey      *wgtypes.Key
	endpoint          *net.UDPAddr
	keepalive         *time.Duration
	replaceAllowedIPs bool
	allowedIPs        []net.IPNet
}

type contractUSWire struct {
	privateKey   *wgtypes.Key
	listenPort   *int
	firewallMark *int
	replacePeers bool
	peers        []contractUSPeerWire
}

type contractUSPeerState struct {
	publicKey    wgtypes.Key
	presharedKey *wgtypes.Key
	endpoint     *net.UDPAddr
	keepalive    *time.Duration
	allowedIPs   []net.IPNet
}

type contractUSState struct {
	privateKey   *wgtypes.Key
	listenPort   *int
	firewallMark *int
	peers        map[wgtypes.Key]*contractUSPeerState
	order        []wgtypes.Key
}

func newContractUSState() *contractUSState {
	return &contractUSState{peers: make(map[wgtypes.Key]*contractUSPeerState)}
}

// apply folds a decoded SET request into the double's effective state using
// the merge/clear semantics of the userspace UAPI.
func (s *contractUSState) apply(w contractUSWire) {
	if w.privateKey != nil {
		k := *w.privateKey
		s.privateKey = &k
	}
	if w.listenPort != nil {
		v := *w.listenPort
		s.listenPort = &v
	}
	if w.firewallMark != nil {
		v := *w.firewallMark
		s.firewallMark = &v
	}
	if w.replacePeers {
		s.peers = make(map[wgtypes.Key]*contractUSPeerState)
		s.order = nil
	}

	for _, wp := range w.peers {
		pk := wp.publicKey
		p, exists := s.peers[pk]

		if wp.remove {
			if exists {
				delete(s.peers, pk)
				for i, k := range s.order {
					if k == pk {
						s.order = append(s.order[:i], s.order[i+1:]...)
						break
					}
				}
			}
			continue
		}

		if wp.updateOnly && !exists {
			continue
		}

		if !exists {
			p = &contractUSPeerState{publicKey: pk}
			s.peers[pk] = p
			s.order = append(s.order, pk)
		}

		if wp.presharedKey != nil {
			k := *wp.presharedKey
			p.presharedKey = &k
		}
		if wp.endpoint != nil {
			ep := *wp.endpoint
			p.endpoint = &ep
		}
		if wp.keepalive != nil {
			d := *wp.keepalive
			p.keepalive = &d
		}
		if len(wp.allowedIPs) > 0 {
			if wp.replaceAllowedIPs {
				p.allowedIPs = append([]net.IPNet(nil), wp.allowedIPs...)
			} else {
				p.allowedIPs = append(p.allowedIPs, wp.allowedIPs...)
			}
		} else if wp.replaceAllowedIPs {
			// replace_allowed_ips=true with no allowed_ip lines clears all.
			p.allowedIPs = nil
		}
	}
}

// getResponse renders the effective state as a get=1 UAPI response, terminated
// by errno=0 and a blank line as required by the protocol.
func (s *contractUSState) getResponse() string {
	var b strings.Builder

	if s.privateKey != nil {
		fmt.Fprintf(&b, "private_key=%s\n", contractUSHex(*s.privateKey))
	}
	if s.listenPort != nil {
		fmt.Fprintf(&b, "listen_port=%d\n", *s.listenPort)
	}
	if s.firewallMark != nil {
		fmt.Fprintf(&b, "fwmark=%d\n", *s.firewallMark)
	}

	for _, pk := range s.order {
		p := s.peers[pk]
		fmt.Fprintf(&b, "public_key=%s\n", contractUSHex(p.publicKey))
		if p.presharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", contractUSHex(*p.presharedKey))
		}
		if p.endpoint != nil {
			fmt.Fprintf(&b, "endpoint=%s\n", p.endpoint.String())
		}
		if p.keepalive != nil {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.keepalive.Seconds()))
		}
		for _, ip := range p.allowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip.String())
		}
	}

	fmt.Fprint(&b, "errno=0\n\n")
	return b.String()
}

// contractUSDouble is the local userspace protocol substitute behind a UNIX
// domain socket. It handles sequential connections (the real client dials a
// fresh connection per operation).
type contractUSDouble struct {
	dir   string
	ln    net.Listener
	mu    sync.Mutex
	state *contractUSState
	sets  []string
	gets  int
}

func newContractUSDouble(t *testing.T) *contractUSDouble {
	t.Helper()

	// Use a short directory prefix: UNIX socket paths are limited to ~108
	// bytes and t.TempDir() embeds the full (possibly long) subtest name.
	dir, err := os.MkdirTemp(os.TempDir(), "wgcontract-us-")
	if err != nil {
		t.Fatalf("contract userspace double: failed to create temp dir: %v", err)
	}

	path := filepath.Join(dir, contractUSDevice+".sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("contract userspace double: failed to listen on %s: %v", path, err)
	}

	d := &contractUSDouble{
		dir:   dir,
		ln:    ln,
		state: newContractUSState(),
	}
	go d.serve()

	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
	})
	return d
}

func (d *contractUSDouble) serve() {
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			return
		}
		d.handle(conn)
	}
}

func (d *contractUSDouble) handle(conn net.Conn) {
	defer conn.Close()

	// The request is terminated by a blank line ("\n\n" after the last field).
	br := bufio.NewReader(conn)
	var raw strings.Builder
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			raw.WriteString(line)
		}
		if line == "\n" {
			break
		}
		if err != nil {
			return
		}
	}
	req := raw.String()

	d.mu.Lock()
	defer d.mu.Unlock()

	switch {
	case strings.HasPrefix(req, "set=1"):
		wire, err := contractDecodeUSRequest(req)
		if err != nil {
			panicf("contract userspace double: failed to decode request: %v", err)
		}
		d.sets = append(d.sets, req)
		d.state.apply(wire)
		_, _ = conn.Write([]byte("errno=0\n\n"))

	case strings.HasPrefix(req, "get=1"):
		d.gets++
		_, _ = conn.Write([]byte(d.state.getResponse()))

	default:
		_, _ = conn.Write([]byte("errno=22\n\n"))
	}
}

func (d *contractUSDouble) setRequests() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.sets...)
}

// contractUSHarness wires a real wguser.Client to the socket double.
type contractUSHarness struct {
	t *testing.T
	c *Client
	d *contractUSDouble
}

func newContractUSHarness(t *testing.T) *contractUSHarness {
	t.Helper()

	d := newContractUSDouble(t)

	c := &Client{
		find: testFind(d.dir),
		dial: dial,
	}

	return &contractUSHarness{t: t, c: c, d: d}
}

func (h *contractUSHarness) configure(cfg wgtypes.Config) {
	h.t.Helper()
	if err := h.c.ConfigureDevice(contractUSDevice, cfg); err != nil {
		h.t.Fatalf("ConfigureDevice(%+v): %v", cfg, err)
	}
}

func (h *contractUSHarness) lastRequest() string {
	h.t.Helper()
	reqs := h.d.setRequests()
	if len(reqs) == 0 {
		h.t.Fatal("expected at least one set=1 request")
	}
	return reqs[len(reqs)-1]
}

func (h *contractUSHarness) device() *wgtypes.Device {
	h.t.Helper()
	d, err := h.c.Device(contractUSDevice)
	if err != nil {
		h.t.Fatalf("Device(%q): %v", contractUSDevice, err)
	}
	return d
}

// contractDecodeUSRequest parses a captured UAPI request into the presence
// tracking wire representation.
func contractDecodeUSRequest(req string) (contractUSWire, error) {
	var w contractUSWire
	var cur *contractUSPeerWire

	for _, line := range strings.Split(req, "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return w, fmt.Errorf("invalid UAPI line %q", line)
		}

		switch k {
		case "set":
			// Always "1"; nothing to track.
		case "private_key":
			key, err := contractUSParseKey(v)
			if err != nil {
				return w, err
			}
			w.privateKey = &key
		case "listen_port":
			n, err := contractUSAtoi(v)
			if err != nil {
				return w, err
			}
			w.listenPort = &n
		case "fwmark":
			n, err := contractUSAtoi(v)
			if err != nil {
				return w, err
			}
			w.firewallMark = &n
		case "replace_peers":
			w.replacePeers = v == "true"

		case "public_key":
			key, err := contractUSParseKey(v)
			if err != nil {
				return w, err
			}
			w.peers = append(w.peers, contractUSPeerWire{publicKey: key})
			cur = &w.peers[len(w.peers)-1]

		case "remove":
			if cur != nil {
				cur.remove = v == "true"
			}
		case "update_only":
			if cur != nil {
				cur.updateOnly = v == "true"
			}
		case "preshared_key":
			key, err := contractUSParseKey(v)
			if err != nil {
				return w, err
			}
			cur.presharedKey = &key
		case "endpoint":
			ep, err := net.ResolveUDPAddr("udp", v)
			if err != nil {
				return w, err
			}
			cur.endpoint = ep
		case "persistent_keepalive_interval":
			n, err := contractUSAtoi(v)
			if err != nil {
				return w, err
			}
			d := time.Duration(n) * time.Second
			cur.keepalive = &d
		case "replace_allowed_ips":
			cur.replaceAllowedIPs = v == "true"
		case "allowed_ip":
			_, ipn, err := net.ParseCIDR(v)
			if err != nil {
				return w, err
			}
			cur.allowedIPs = append(cur.allowedIPs, *ipn)
		}
	}

	return w, nil
}

func contractUSParseKey(s string) (wgtypes.Key, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.NewKey(b)
}

func contractUSAtoi(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	return n, err
}

// TestContractUserspaceIntentRequests locks the exact UAPI text emitted for
// each preserve/set/clear intent at device and peer level.
func TestContractUserspaceIntentRequests(t *testing.T) {
	peerA := contractUSPeerAPublicKey()
	psk := contractUSPeerAPresharedKey()
	priv := contractUSDevPrivateKey()
	zero := wgtypes.Key{}
	port := contractUSDevListenPort
	mark := contractUSDevFwMark
	keep := contractUSPeerKeepalive
	zeroKeep := time.Duration(0)

	peerAHex := contractUSHex(peerA)
	pskHex := contractUSHex(psk)
	privHex := contractUSHex(priv)

	tests := []struct {
		name string
		cfg  wgtypes.Config
		want string
	}{
		{
			name: "empty config preserves everything",
			cfg:  wgtypes.Config{},
			want: "set=1\n\n",
		},
		{
			name: "device private key set",
			cfg:  wgtypes.Config{PrivateKey: &priv},
			want: "set=1\nprivate_key=" + privHex + "\n\n",
		},
		{
			name: "device private key explicit clear",
			cfg:  wgtypes.Config{PrivateKey: &zero},
			want: "set=1\nprivate_key=" + contractUSZeroKeyHex + "\n\n",
		},
		{
			name: "listen port set",
			cfg:  wgtypes.Config{ListenPort: &port},
			want: "set=1\nlisten_port=51820\n\n",
		},
		{
			name: "listen port explicit zero clear",
			cfg:  wgtypes.Config{ListenPort: newContractUSInt(0)},
			want: "set=1\nlisten_port=0\n\n",
		},
		{
			name: "firewall mark set",
			cfg:  wgtypes.Config{FirewallMark: &mark},
			want: "set=1\nfwmark=1\n\n",
		},
		{
			name: "firewall mark explicit zero clear",
			cfg:  wgtypes.Config{FirewallMark: newContractUSInt(0)},
			want: "set=1\nfwmark=0\n\n",
		},
		{
			name: "replace peers list flag only",
			cfg:  wgtypes.Config{ReplacePeers: true},
			want: "set=1\nreplace_peers=true\n\n",
		},
		{
			name: "peer identity only preserves all peer fields",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey: peerA,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\n\n",
		},
		{
			name: "peer preshared key set",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:    peerA,
				PresharedKey: &psk,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\npreshared_key=" + pskHex + "\n\n",
		},
		{
			name: "peer preshared key explicit clear",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:    peerA,
				PresharedKey: &zero,
			}}},
			want: "set=1\npublic_key=" + peerAHex +
				"\npreshared_key=" + contractUSZeroKeyHex + "\n\n",
		},
		{
			name: "peer ipv4 endpoint set",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey: peerA,
				Endpoint:  wgtest.MustUDPAddr("198.51.100.1:51820"),
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\nendpoint=198.51.100.1:51820\n\n",
		},
		{
			name: "peer ipv6 endpoint set with zone",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey: peerA,
				Endpoint:  wgtest.MustUDPAddr("[2001:db8::2%eth0]:51821"),
			}}},
			want: "set=1\npublic_key=" + peerAHex +
				"\nendpoint=[2001:db8::2%eth0]:51821\n\n",
		},
		{
			name: "peer keepalive set",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:                   peerA,
				PersistentKeepaliveInterval: &keep,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\npersistent_keepalive_interval=25\n\n",
		},
		{
			name: "peer keepalive explicit zero clear",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:                   peerA,
				PersistentKeepaliveInterval: &zeroKeep,
			}}},
			want: "set=1\npublic_key=" + peerAHex +
				"\npersistent_keepalive_interval=0\n\n",
		},
		{
			name: "peer allowed ips set with replace",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         peerA,
				ReplaceAllowedIPs: true,
				AllowedIPs: []net.IPNet{
					wgtest.MustCIDR("198.51.100.7/32"),
					wgtest.MustCIDR("2001:db8:1::7/128"),
				},
			}}},
			want: "set=1\npublic_key=" + peerAHex +
				"\nreplace_allowed_ips=true\n" +
				"allowed_ip=198.51.100.7/32\n" +
				"allowed_ip=2001:db8:1::7/128\n\n",
		},
		{
			name: "peer allowed ips explicit empty replace clears",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         peerA,
				ReplaceAllowedIPs: true,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\nreplace_allowed_ips=true\n\n",
		},
		{
			name: "peer remove intent",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey: peerA,
				Remove:    true,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\nremove=true\n\n",
		},
		{
			name: "peer update only intent",
			cfg: wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:  peerA,
				UpdateOnly: true,
			}}},
			want: "set=1\npublic_key=" + peerAHex + "\nupdate_only=true\n\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newContractUSHarness(t)
			h.configure(tt.cfg)

			reqs := h.d.setRequests()
			if len(reqs) != 1 {
				t.Fatalf("expected exactly one UAPI request, got %d", len(reqs))
			}
			if diff := cmp.Diff(tt.want, reqs[0]); diff != "" {
				t.Fatalf("unexpected UAPI request (-want +got):\n%s", diff)
			}

			// The captured request must also decode back into the exact
			// intent shape that was sent (presence semantics included).
			wire, err := contractDecodeUSRequest(reqs[0])
			if err != nil {
				t.Fatalf("failed to decode captured request: %v", err)
			}
			if diff := cmp.Diff(tt.cfg, contractUSWireToConfig(wire),
				cmp.Comparer(func(a, b net.IP) bool { return a.Equal(b) })); diff != "" {
				t.Fatalf("decoded request does not round-trip the config intent (-want +got):\n%s", diff)
			}
		})
	}
}

func newContractUSInt(v int) *int { return &v }

// contractUSWireToConfig projects a decoded wire request back into a
// wgtypes.Config so the presence contract can be compared against the input.
// Only fields represented on the wire are populated.
func contractUSWireToConfig(w contractUSWire) wgtypes.Config {
	cfg := wgtypes.Config{
		PrivateKey:   w.privateKey,
		ListenPort:   w.listenPort,
		FirewallMark: w.firewallMark,
		ReplacePeers: w.replacePeers,
	}
	for _, p := range w.peers {
		pc := wgtypes.PeerConfig{
			PublicKey:                   p.publicKey,
			Remove:                      p.remove,
			UpdateOnly:                  p.updateOnly,
			PresharedKey:                p.presharedKey,
			Endpoint:                    p.endpoint,
			PersistentKeepaliveInterval: p.keepalive,
			ReplaceAllowedIPs:           p.replaceAllowedIPs,
			AllowedIPs:                  p.allowedIPs,
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return cfg
}

// contractUSBaselineConfig mirrors contractLinuxBaselineConfig.
func contractUSBaselineConfig() wgtypes.Config {
	priv := contractUSDevPrivateKey()
	port := contractUSDevListenPort
	mark := contractUSDevFwMark
	psk := contractUSPeerAPresharedKey()
	keep := contractUSPeerKeepalive

	return wgtypes.Config{
		PrivateKey:   &priv,
		ListenPort:   &port,
		FirewallMark: &mark,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   contractUSPeerAPublicKey(),
			PresharedKey:                &psk,
			Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"),
			PersistentKeepaliveInterval: &keep,
			ReplaceAllowedIPs:           true,
			AllowedIPs: []net.IPNet{
				wgtest.MustCIDR("198.51.100.7/32"),
				wgtest.MustCIDR("2001:db8:1::7/128"),
			},
		}},
	}
}

// contractUSWantAfterIncremental mirrors contractLinuxWantAfterIncremental;
// both backends must reconstruct this same effective state.
func contractUSWantAfterIncremental() *wgtypes.Device {
	priv := contractUSDevPrivateKey()
	keep := contractUSPeerKeepalive
	return &wgtypes.Device{
		Name:         contractUSDevice,
		Type:         wgtypes.Userspace,
		PrivateKey:   priv,
		PublicKey:    priv.PublicKey(),
		ListenPort:   contractUSDevListenPort,
		FirewallMark: contractUSDevFwMark,
		Peers: []wgtypes.Peer{{
			PublicKey:                   contractUSPeerAPublicKey(),
			PresharedKey:                contractUSPeerAPresharedKey(),
			Endpoint:                    wgtest.MustUDPAddr("203.0.113.9:51821"),
			PersistentKeepaliveInterval: keep,
			AllowedIPs: []net.IPNet{
				wgtest.MustCIDR("198.51.100.7/32"),
				wgtest.MustCIDR("2001:db8:1::7/128"),
			},
		}},
	}
}

// TestContractUserspaceIncrementalPreservesUnspecified mirrors the Linux
// scenario: a full baseline followed by an endpoint-only incremental update.
// The second UAPI request must omit every unspecified key and tunnel parameter,
// and a get=1 round-trip through the real parser must show the retained state.
func TestContractUserspaceIncrementalPreservesUnspecified(t *testing.T) {
	h := newContractUSHarness(t)

	h.configure(contractUSBaselineConfig())

	newEndpoint := wgtest.MustUDPAddr("203.0.113.9:51821")
	h.configure(wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey: contractUSPeerAPublicKey(),
			Endpoint:  newEndpoint,
		}},
	})

	reqs := h.d.setRequests()
	if len(reqs) != 2 {
		t.Fatalf("expected baseline + update requests, got %d", len(reqs))
	}

	wantUpdate := "set=1\npublic_key=" + contractUSPeerAPubHex +
		"\nendpoint=203.0.113.9:51821\n\n"
	if diff := cmp.Diff(wantUpdate, reqs[1]); diff != "" {
		t.Fatalf("incremental UAPI request must only carry the changed endpoint (-want +got):\n%s", diff)
	}

	wire, err := contractDecodeUSRequest(reqs[1])
	if err != nil {
		t.Fatalf("decode update request: %v", err)
	}
	if wire.privateKey != nil || wire.listenPort != nil || wire.firewallMark != nil || wire.replacePeers {
		t.Fatalf("incremental device fields must be absent: %+v", wire)
	}
	if len(wire.peers) != 1 {
		t.Fatalf("expected one peer in update, got %d", len(wire.peers))
	}
	pw := wire.peers[0]
	if pw.presharedKey != nil || pw.keepalive != nil || pw.replaceAllowedIPs || len(pw.allowedIPs) != 0 {
		t.Fatalf("unspecified peer fields must be absent: %+v", pw)
	}

	got := h.device()
	want := contractUSWantAfterIncremental()
	if diff := cmp.Diff(want, got, contractUSCmpOpts()...); diff != "" {
		t.Fatalf("effective userspace device state after incremental update (-want +got):\n%s", diff)
	}
}

// TestContractUserspaceExplicitClearReachesState mirrors the Linux clear
// scenario and verifies zero intents survive a get=1 round-trip.
func TestContractUserspaceExplicitClearReachesState(t *testing.T) {
	h := newContractUSHarness(t)
	h.configure(contractUSBaselineConfig())

	zeroKey := wgtypes.Key{}
	zeroMark := 0
	zeroKeep := time.Duration(0)
	h.configure(wgtypes.Config{
		FirewallMark: &zeroMark,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   contractUSPeerAPublicKey(),
			PresharedKey:                &zeroKey,
			PersistentKeepaliveInterval: &zeroKeep,
			ReplaceAllowedIPs:           true,
		}},
	})

	// The clear request must contain the explicit zero markers.
	wantClear := "set=1\nfwmark=0\n" +
		"public_key=" + contractUSPeerAPubHex + "\n" +
		"preshared_key=" + contractUSZeroKeyHex + "\n" +
		"persistent_keepalive_interval=0\n" +
		"replace_allowed_ips=true\n\n"
	if diff := cmp.Diff(wantClear, h.lastRequest()); diff != "" {
		t.Fatalf("unexpected clear UAPI request (-want +got):\n%s", diff)
	}

	got := h.device()
	priv := contractUSDevPrivateKey()
	want := &wgtypes.Device{
		Name:         contractUSDevice,
		Type:         wgtypes.Userspace,
		PrivateKey:   priv,
		PublicKey:    priv.PublicKey(),
		ListenPort:   contractUSDevListenPort,
		FirewallMark: 0,
		Peers: []wgtypes.Peer{{
			PublicKey:                   contractUSPeerAPublicKey(),
			PresharedKey:                wgtypes.Key{},
			Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"),
			PersistentKeepaliveInterval: 0,
			AllowedIPs:                  nil,
		}},
	}

	if diff := cmp.Diff(want, got, contractUSCmpOpts()...); diff != "" {
		t.Fatalf("effective userspace device state after explicit clears (-want +got):\n%s", diff)
	}
}

// TestContractUserspaceCallerConfigMaterialUnchanged ensures configuring via
// the UAPI backend never mutates the caller's config, key arrays, or shared
// IP byte material, including a large allowed-IP list.
func TestContractUserspaceCallerConfigMaterialUnchanged(t *testing.T) {
	t.Run("small config", func(t *testing.T) {
		h := newContractUSHarness(t)

		priv := contractUSDevPrivateKey()
		psk := contractUSPeerAPresharedKey()
		port := contractUSDevListenPort
		mark := contractUSDevFwMark
		keep := contractUSPeerKeepalive

		ip4 := net.IP{198, 51, 100, 7}
		ip6 := net.ParseIP("2001:db8:1::7").To16()
		ips := []net.IPNet{
			{IP: ip4, Mask: net.CIDRMask(32, 32)},
			{IP: ip6, Mask: net.CIDRMask(128, 128)},
		}

		privSnap := priv
		pskSnap := psk
		ip4Snap := append(net.IP(nil), ip4...)
		ip6Snap := append(net.IP(nil), ip6...)
		ipsLen := len(ips)

		cfg := wgtypes.Config{
			PrivateKey:   &priv,
			ListenPort:   &port,
			FirewallMark: &mark,
			ReplacePeers: true,
			Peers: []wgtypes.PeerConfig{{
				PublicKey:                   contractUSPeerAPublicKey(),
				PresharedKey:                &psk,
				Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"),
				PersistentKeepaliveInterval: &keep,
				ReplaceAllowedIPs:           true,
				AllowedIPs:                  ips,
			}},
		}

		h.configure(cfg)

		if priv != privSnap || psk != pskSnap {
			t.Fatal("caller key array material was modified")
		}
		if !bytes.Equal(ip4, ip4Snap) || !bytes.Equal(ip6, ip6Snap) {
			t.Fatal("caller IP byte material was modified")
		}
		if len(cfg.Peers[0].AllowedIPs) != ipsLen {
			t.Fatalf("caller AllowedIPs length changed: %d vs %d",
				len(cfg.Peers[0].AllowedIPs), ipsLen)
		}
		if cfg.PrivateKey != &priv || cfg.Peers[0].PresharedKey != &psk {
			t.Fatal("caller pointer identity changed")
		}
	})

	t.Run("large allowed IP list", func(t *testing.T) {
		h := newContractUSHarness(t)

		var ips []net.IPNet
		cur := mustContractUSCursor()
		for i := 0; i < 300; i++ {
			pos := cur.Next()
			if pos == nil {
				t.Fatal("failed to generate IP")
			}
			ips = append(ips, net.IPNet{
				IP:   pos.IP,
				Mask: net.CIDRMask(128, 128),
			})
		}

		ipsLen := len(ips)
		firstSnap := append([]byte(nil), ips[0].IP...)
		lastSnap := append([]byte(nil), ips[len(ips)-1].IP...)

		cfg := wgtypes.Config{
			ReplacePeers: true,
			Peers: []wgtypes.PeerConfig{{
				PublicKey:         contractUSPeerBPublicKey(),
				ReplaceAllowedIPs: true,
				AllowedIPs:        ips,
			}},
		}

		h.configure(cfg)

		if len(cfg.Peers[0].AllowedIPs) != ipsLen {
			t.Fatalf("caller AllowedIPs length changed: %d vs %d",
				len(cfg.Peers[0].AllowedIPs), ipsLen)
		}
		if !bytes.Equal(cfg.Peers[0].AllowedIPs[0].IP, firstSnap) ||
			!bytes.Equal(cfg.Peers[0].AllowedIPs[len(cfg.Peers[0].AllowedIPs)-1].IP, lastSnap) {
			t.Fatal("caller allowed-IP byte material was modified while writing UAPI")
		}

		req := h.lastRequest()
		if strings.Count(req, "allowed_ip=") != ipsLen {
			t.Fatalf("UAPI request carried %d allowed_ip lines, want %d",
				strings.Count(req, "allowed_ip="), ipsLen)
		}
	})
}

func mustContractUSCursor() *ipaddr.Cursor {
	cur, err := ipaddr.Parse("2001:db8::/64")
	if err != nil {
		panicf("contract userspace test: failed to create IP cursor: %v", err)
	}
	return cur
}
