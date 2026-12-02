//go:build linux
// +build linux

package wglinux

// This file contains contract integration tests for the public
// wgtypes.Config / wgtypes.PeerConfig configuration contract.
//
// The WireGuard control API expresses three distinct configuration intents
// with pointer fields:
//
//   - a nil pointer / absent slice means the field was *not provided* and the
//     backend must leave the existing value untouched (preserve);
//   - a non-nil pointer to a value means the field must be *set* to that value;
//   - a non-nil pointer to the zero value means the field must be *explicitly
//     cleared* (zero key, port/mark/interval of zero, or a replace flag with
//     an empty set).
//
// The tests below drive the real wglinux.Client (the same implementation that
// the public wgctrl.Client dispatches to on Linux) against an in-process
// generic netlink protocol double.  Every SET_DEVICE request is decoded into
// the wire representation and asserted against the expected Linux attribute
// layout, and a stateful double answers GET_DEVICE so the effective state can
// be round-tripped through the real parser.

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/genetlink/genltest"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const contractLinuxDevice = "wgcontract0"

// Deterministic key and address material shared by the Linux and userspace
// contract suites so that equivalent scenarios converge on identical
// effective wgtypes.Device state across both backends.
const (
	contractDevPrivHex    = "e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"
	contractPeerAPubHex   = "b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33"
	contractPeerAPskHex   = "188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52"
	contractPeerBPubHex   = "58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376"
	contractPeerCPubHex   = "662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58"
	contractDevListenPort = 51820
	contractDevFwMark     = 1
	contractPeerKeepalive = 25 * time.Second
)

func contractDevPrivateKey() wgtypes.Key  { return wgtest.MustHexKey(contractDevPrivHex) }
func contractPeerAPublicKey() wgtypes.Key { return wgtest.MustHexKey(contractPeerAPubHex) }
func contractPeerAPresharedKey() wgtypes.Key {
	return wgtest.MustHexKey(contractPeerAPskHex)
}
func contractPeerBPublicKey() wgtypes.Key { return wgtest.MustHexKey(contractPeerBPubHex) }

// contractCmpOpts normalizes address length differences between the values
// produced by configuration encoding and the values reconstructed by the
// Linux attribute parser (IPv4 addresses are stored as 4 bytes on the wire).
func contractCmpOpts() []cmp.Option {
	return []cmp.Option{
		cmp.Comparer(func(a, b net.IP) bool { return a.Equal(b) }),
	}
}

// contractLinuxPeerWire is the decoded representation of one WGPEER nested
// attribute.  Pointer fields are nil exactly when the corresponding attribute
// was absent from the request, which is how "not provided" is distinguished
// from an explicit zero/clear.
type contractLinuxPeerWire struct {
	publicKey     wgtypes.Key
	flags         uint32
	presharedKey  *wgtypes.Key
	endpoint      *net.UDPAddr
	keepalive     *time.Duration
	allowedIPs    []net.IPNet
	hasAllowedIPs bool
}

// contractLinuxWire is the decoded representation of one WG_CMD_SET_DEVICE
// message payload.
type contractLinuxWire struct {
	name         string
	privateKey   *wgtypes.Key
	listenPort   *int
	firewallMark *int
	flags        uint32
	replacePeers bool
	peers        []contractLinuxPeerWire
}

type contractLinuxSetRecord struct {
	attrs []netlink.Attribute
	wire  contractLinuxWire
}

// contractLinuxState is the protocol double's canonical view of the device.
// Pointer fields retain the same presence semantics as the wire.
type contractLinuxState struct {
	name         string
	privateKey   *wgtypes.Key
	listenPort   *int
	firewallMark *int
	peers        map[wgtypes.Key]*contractLinuxPeerState
	order        []wgtypes.Key
}

type contractLinuxPeerState struct {
	publicKey    wgtypes.Key
	presharedKey *wgtypes.Key
	endpoint     *net.UDPAddr
	keepalive    *time.Duration
	allowedIPs   []net.IPNet
}

func newContractLinuxState() contractLinuxState {
	return contractLinuxState{
		name:  contractLinuxDevice,
		peers: make(map[wgtypes.Key]*contractLinuxPeerState),
	}
}

// apply folds one decoded SET request into the double's effective state using
// the same merge/clear semantics as the WireGuard Linux UAPI.
func (s *contractLinuxState) apply(w contractLinuxWire) {
	if w.name != "" {
		s.name = w.name
	}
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
		s.peers = make(map[wgtypes.Key]*contractLinuxPeerState)
		s.order = nil
	}

	for _, wp := range w.peers {
		pk := wp.publicKey
		p, exists := s.peers[pk]

		if wp.flags&unix.WGPEER_F_REMOVE_ME != 0 {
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

		if wp.flags&unix.WGPEER_F_UPDATE_ONLY != 0 && !exists {
			// Update-only never creates a peer that does not already exist.
			continue
		}

		if !exists {
			p = &contractLinuxPeerState{publicKey: pk}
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
		switch {
		case wp.hasAllowedIPs:
			if wp.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
				p.allowedIPs = append([]net.IPNet(nil), wp.allowedIPs...)
			} else {
				p.allowedIPs = append(p.allowedIPs, wp.allowedIPs...)
			}
		case wp.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS != 0:
			// Replace flag without an allowed-IP nested attribute is the
			// explicit "clear all allowed IPs" intent.
			p.allowedIPs = nil
		}
	}
}

// getMessage encodes the double's current state as a WG_CMD_GET_DEVICE
// response so the real wglinux parser can reconstruct a wgtypes.Device.
func (s *contractLinuxState) getMessage() (genetlink.Message, error) {
	ae := netlink.NewAttributeEncoder()
	ae.String(unix.WGDEVICE_A_IFNAME, s.name)

	if s.privateKey != nil {
		pub := s.privateKey.PublicKey()
		ae.Bytes(unix.WGDEVICE_A_PRIVATE_KEY, s.privateKey[:])
		ae.Bytes(unix.WGDEVICE_A_PUBLIC_KEY, pub[:])
	}
	if s.listenPort != nil {
		ae.Uint16(unix.WGDEVICE_A_LISTEN_PORT, uint16(*s.listenPort))
	}
	if s.firewallMark != nil {
		ae.Uint32(unix.WGDEVICE_A_FWMARK, uint32(*s.firewallMark))
	}

	if len(s.order) > 0 {
		ae.Nested(unix.WGDEVICE_A_PEERS, func(nae *netlink.AttributeEncoder) error {
			for i, pk := range s.order {
				p := s.peers[pk]
				nae.Nested(uint16(i), func(pe *netlink.AttributeEncoder) error {
					pe.Bytes(unix.WGPEER_A_PUBLIC_KEY, p.publicKey[:])
					if p.presharedKey != nil {
						pe.Bytes(unix.WGPEER_A_PRESHARED_KEY, p.presharedKey[:])
					}
					if p.endpoint != nil {
						pe.Do(unix.WGPEER_A_ENDPOINT, encodeSockaddr(*p.endpoint))
					}
					if p.keepalive != nil {
						pe.Uint16(unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
							uint16(p.keepalive.Seconds()))
					}
					if len(p.allowedIPs) > 0 {
						pe.Nested(unix.WGPEER_A_ALLOWEDIPS, encodeAllowedIPs(p.allowedIPs))
					}
					return nil
				})
			}
			return nil
		})
	}

	data, err := ae.Encode()
	if err != nil {
		return genetlink.Message{}, err
	}

	return genetlink.Message{
		Header: genetlink.Header{
			Command: unix.WG_CMD_GET_DEVICE,
			Version: unix.WG_GENL_VERSION,
		},
		Data: data,
	}, nil
}

// contractLinuxDouble is the local generic netlink protocol substitute.
type contractLinuxDouble struct {
	mu      sync.Mutex
	state   contractLinuxState
	records []contractLinuxSetRecord
	gets    int
}

func newContractLinuxDouble() *contractLinuxDouble {
	return &contractLinuxDouble{state: newContractLinuxState()}
}

func (d *contractLinuxDouble) handler() genltest.Func {
	return func(greq genetlink.Message, _ netlink.Message) ([]genetlink.Message, error) {
		d.mu.Lock()
		defer d.mu.Unlock()

		switch greq.Header.Command {
		case unix.WG_CMD_SET_DEVICE:
			attrs, err := netlink.UnmarshalAttributes(greq.Data)
			if err != nil {
				return nil, err
			}
			// Copy attribute payloads so records do not alias request buffers.
			for i := range attrs {
				attrs[i].Data = append([]byte(nil), attrs[i].Data...)
			}

			wire, err := contractDecodeLinuxWire(greq.Data)
			if err != nil {
				return nil, err
			}

			d.records = append(d.records, contractLinuxSetRecord{
				attrs: attrs,
				wire:  wire,
			})
			d.state.apply(wire)

			// An empty message stands in for the netlink acknowledgement.
			return []genetlink.Message{{}}, nil

		case unix.WG_CMD_GET_DEVICE:
			d.gets++
			msg, err := d.state.getMessage()
			if err != nil {
				return nil, err
			}
			return []genetlink.Message{msg}, nil

		default:
			return nil, &contractUnexpectedCommandError{command: greq.Header.Command}
		}
	}
}

type contractUnexpectedCommandError struct{ command uint8 }

func (e *contractUnexpectedCommandError) Error() string {
	return "contract linux double: unexpected genetlink command"
}

// contractLinuxHarness wires a real wglinux.Client to the protocol double.
type contractLinuxHarness struct {
	t *testing.T
	c *Client
	d *contractLinuxDouble
}

func newContractLinuxHarness(t *testing.T) *contractLinuxHarness {
	t.Helper()

	d := newContractLinuxDouble()
	c := testClient(t, d.handler())
	t.Cleanup(func() { _ = c.Close() })

	return &contractLinuxHarness{t: t, c: c, d: d}
}

func (h *contractLinuxHarness) configure(cfg wgtypes.Config) {
	h.t.Helper()
	if err := h.c.ConfigureDevice(contractLinuxDevice, cfg); err != nil {
		h.t.Fatalf("ConfigureDevice(%+v): %v", cfg, err)
	}
}

func (h *contractLinuxHarness) setRecords() []contractLinuxSetRecord {
	h.d.mu.Lock()
	defer h.d.mu.Unlock()

	out := make([]contractLinuxSetRecord, len(h.d.records))
	copy(out, h.d.records)
	return out
}

func (h *contractLinuxHarness) lastSetRecord() contractLinuxSetRecord {
	h.t.Helper()
	recs := h.setRecords()
	if len(recs) == 0 {
		h.t.Fatal("expected at least one SET_DEVICE request")
	}
	return recs[len(recs)-1]
}

func (h *contractLinuxHarness) device() *wgtypes.Device {
	h.t.Helper()
	d, err := h.c.Device(contractLinuxDevice)
	if err != nil {
		h.t.Fatalf("Device(%q): %v", contractLinuxDevice, err)
	}
	return d
}

// contractDecodeLinuxWire decodes a SET_DEVICE payload, tracking attribute
// presence so nil (not provided) is distinguishable from a zero value.
func contractDecodeLinuxWire(data []byte) (contractLinuxWire, error) {
	var w contractLinuxWire

	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return w, err
	}

	for ad.Next() {
		switch ad.Type() {
		case unix.WGDEVICE_A_IFNAME:
			w.name = ad.String()

		case unix.WGDEVICE_A_PRIVATE_KEY:
			k, err := wgtypes.NewKey(ad.Bytes())
			if err != nil {
				return w, err
			}
			w.privateKey = &k

		case unix.WGDEVICE_A_LISTEN_PORT:
			v := int(ad.Uint16())
			w.listenPort = &v

		case unix.WGDEVICE_A_FWMARK:
			v := int(ad.Uint32())
			w.firewallMark = &v

		case unix.WGDEVICE_A_FLAGS:
			w.flags = ad.Uint32()

		case unix.WGDEVICE_A_PEERS:
			ad.Nested(func(nad *netlink.AttributeDecoder) error {
				for nad.Next() {
					var pw contractLinuxPeerWire
					nad.Nested(func(pad *netlink.AttributeDecoder) error {
						return contractDecodeLinuxPeer(pad, &pw)
					})
					if err := nad.Err(); err != nil {
						return err
					}
					w.peers = append(w.peers, pw)
				}
				return nad.Err()
			})
		}
	}

	if err := ad.Err(); err != nil {
		return w, err
	}

	w.replacePeers = w.flags&unix.WGDEVICE_F_REPLACE_PEERS != 0
	return w, nil
}

func contractDecodeLinuxPeer(ad *netlink.AttributeDecoder, pw *contractLinuxPeerWire) error {
	for ad.Next() {
		switch ad.Type() {
		case unix.WGPEER_A_PUBLIC_KEY:
			k, err := wgtypes.NewKey(ad.Bytes())
			if err != nil {
				return err
			}
			pw.publicKey = k

		case unix.WGPEER_A_FLAGS:
			pw.flags = ad.Uint32()

		case unix.WGPEER_A_PRESHARED_KEY:
			k, err := wgtypes.NewKey(ad.Bytes())
			if err != nil {
				return err
			}
			pw.presharedKey = &k

		case unix.WGPEER_A_ENDPOINT:
			ep := &net.UDPAddr{}
			if err := parseSockaddr(ep)(ad.Bytes()); err != nil {
				return err
			}
			pw.endpoint = ep

		case unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL:
			d := time.Duration(ad.Uint16()) * time.Second
			pw.keepalive = &d

		case unix.WGPEER_A_ALLOWEDIPS:
			pw.hasAllowedIPs = true
			ad.Nested(parseAllowedIPs(&pw.allowedIPs))
		}
	}

	return ad.Err()
}

// contractFindTopAttr returns the first top-level attribute with the given
// (flag-masked) type.
func contractFindTopAttr(attrs []netlink.Attribute, typ uint16) (netlink.Attribute, bool) {
	for _, a := range attrs {
		if a.Type == typ {
			return a, true
		}
	}
	return netlink.Attribute{}, false
}

// contractPeerRawAttrs returns the raw attributes of peer index idx inside a
// SET_DEVICE record's WGDEVICE_A_PEERS array.
func contractPeerRawAttrs(t *testing.T, rec contractLinuxSetRecord, idx int) []netlink.Attribute {
	t.Helper()

	peersAttr, ok := contractFindTopAttr(rec.attrs, netlink.Nested|unix.WGDEVICE_A_PEERS)
	if !ok {
		t.Fatal("record has no WGDEVICE_A_PEERS attribute")
	}

	entries, err := netlink.UnmarshalAttributes(peersAttr.Data)
	if err != nil {
		t.Fatalf("unmarshal peer array: %v", err)
	}
	if idx >= len(entries) {
		t.Fatalf("peer index %d out of range (have %d)", idx, len(entries))
	}

	attrs, err := netlink.UnmarshalAttributes(entries[idx].Data)
	if err != nil {
		t.Fatalf("unmarshal peer attributes: %v", err)
	}
	return attrs
}

func contractAttrTypes(attrs []netlink.Attribute) []uint16 {
	out := make([]uint16, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, a.Type)
	}
	return out
}

func contractZeroKey() wgtypes.Key { return wgtypes.Key{} }

// TestContractLinuxIntentReach locks the three configuration intents
// (preserve / set / clear) at the Linux generic netlink attribute level.
func TestContractLinuxIntentReach(t *testing.T) {
	peerA := contractPeerAPublicKey()
	psk := contractPeerAPresharedKey()
	priv := contractDevPrivateKey()
	zero := contractZeroKey()
	port := contractDevListenPort
	mark := contractDevFwMark
	keep := contractPeerKeepalive
	zeroKeep := time.Duration(0)

	ipv4Endpoint := wgtest.MustUDPAddr("198.51.100.1:51820")
	ipv6Endpoint := wgtest.MustUDPAddr("[2001:db8::2]:51821")
	allowedIPs := []net.IPNet{
		wgtest.MustCIDR("198.51.100.7/32"),
		wgtest.MustCIDR("2001:db8:1::7/128"),
	}

	t.Run("device private key", func(t *testing.T) {
		t.Run("not provided omits attribute and preserves", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{})

			rec := h.lastSetRecord()
			w := rec.wire
			if w.privateKey != nil {
				t.Fatalf("nil PrivateKey must not encode WGDEVICE_A_PRIVATE_KEY, got %v", *w.privateKey)
			}
			if _, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_PRIVATE_KEY); ok {
				t.Fatal("WGDEVICE_A_PRIVATE_KEY attribute unexpectedly present")
			}
			if diff := cmp.Diff([]uint16{unix.WGDEVICE_A_IFNAME}, contractAttrTypes(rec.attrs)); diff != "" {
				t.Fatalf("unexpected top-level attributes (-want +got):\n%s", diff)
			}
		})

		t.Run("set carries key bytes", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{PrivateKey: &priv})

			rec := h.lastSetRecord()
			if rec.wire.privateKey == nil || *rec.wire.privateKey != priv {
				t.Fatalf("expected private key %s, got %+v", priv.String(), rec.wire.privateKey)
			}
			attr, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_PRIVATE_KEY)
			if !ok || !bytes.Equal(attr.Data, priv[:]) {
				t.Fatalf("WGDEVICE_A_PRIVATE_KEY bytes mismatch: present=%v", ok)
			}
		})

		t.Run("explicit zero clears", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{PrivateKey: &zero})

			rec := h.lastSetRecord()
			if rec.wire.privateKey == nil {
				t.Fatal("non-nil zero PrivateKey must encode WGDEVICE_A_PRIVATE_KEY to clear")
			}
			if *rec.wire.privateKey != (wgtypes.Key{}) {
				t.Fatalf("expected zero key on the wire, got %s", rec.wire.privateKey.String())
			}
			attr, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_PRIVATE_KEY)
			if !ok || len(attr.Data) != wgtypes.KeyLen || !bytes.Equal(attr.Data, zero[:]) {
				t.Fatalf("expected 32 zero key bytes, present=%v len=%d", ok, len(attr.Data))
			}
		})
	})

	t.Run("device listen port", func(t *testing.T) {
		t.Run("not provided omits attribute", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{})
			w := h.lastSetRecord().wire
			if w.listenPort != nil {
				t.Fatalf("nil ListenPort must not encode attribute, got %d", *w.listenPort)
			}
		})

		t.Run("set carries uint16", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{ListenPort: &port})
			rec := h.lastSetRecord()
			if rec.wire.listenPort == nil || *rec.wire.listenPort != port {
				t.Fatalf("expected port %d, got %+v", port, rec.wire.listenPort)
			}
			attr, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_LISTEN_PORT)
			if !ok || len(attr.Data) != 2 {
				t.Fatalf("expected WGDEVICE_A_LISTEN_PORT uint16 attribute, present=%v", ok)
			}
		})

		t.Run("explicit zero clears", func(t *testing.T) {
			zeroPort := 0
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{ListenPort: &zeroPort})
			rec := h.lastSetRecord()
			if rec.wire.listenPort == nil || *rec.wire.listenPort != 0 {
				t.Fatalf("zero ListenPort must be encoded as present zero, got %+v", rec.wire.listenPort)
			}
			attr, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_LISTEN_PORT)
			if !ok || !bytes.Equal(attr.Data, []byte{0x00, 0x00}) {
				t.Fatalf("expected zero uint16 port bytes, present=%v data=%x", ok, attr.Data)
			}
		})
	})

	t.Run("device firewall mark", func(t *testing.T) {
		t.Run("not provided omits attribute", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{})
			if w := h.lastSetRecord().wire; w.firewallMark != nil {
				t.Fatalf("nil FirewallMark must not encode attribute, got %d", *w.firewallMark)
			}
		})

		t.Run("set carries uint32", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{FirewallMark: &mark})
			rec := h.lastSetRecord()
			if rec.wire.firewallMark == nil || *rec.wire.firewallMark != mark {
				t.Fatalf("expected fwmark %d, got %+v", mark, rec.wire.firewallMark)
			}
			if _, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_FWMARK); !ok {
				t.Fatal("WGDEVICE_A_FWMARK attribute missing")
			}
		})

		t.Run("explicit zero clears", func(t *testing.T) {
			zeroMark := 0
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{FirewallMark: &zeroMark})
			rec := h.lastSetRecord()
			if rec.wire.firewallMark == nil || *rec.wire.firewallMark != 0 {
				t.Fatalf("zero FirewallMark must be encoded as present zero, got %+v",
					rec.wire.firewallMark)
			}
			attr, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_FWMARK)
			if !ok || len(attr.Data) != 4 || !bytes.Equal(attr.Data, []byte{0, 0, 0, 0}) {
				t.Fatalf("expected zero uint32 fwmark bytes, present=%v data=%x", ok, attr.Data)
			}
		})
	})

	t.Run("replace peers list", func(t *testing.T) {
		h := newContractLinuxHarness(t)
		h.configure(wgtypes.Config{ReplacePeers: true})
		rec := h.lastSetRecord()
		if !rec.wire.replacePeers {
			t.Fatal("expected WGDEVICE_F_REPLACE_PEERS flag")
		}
		if _, ok := contractFindTopAttr(rec.attrs, unix.WGDEVICE_A_PEERS); ok {
			t.Fatal("empty peer list must not encode a WGDEVICE_A_PEERS nested attribute")
		}
	})

	t.Run("peer preshared key", func(t *testing.T) {
		peerCfg := func(k *wgtypes.Key) wgtypes.Config {
			return wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:    peerA,
				PresharedKey: k,
			}}}
		}

		t.Run("not provided omits attribute and preserves", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(nil))
			rec := h.lastSetRecord()
			if len(rec.wire.peers) != 1 || rec.wire.peers[0].presharedKey != nil {
				t.Fatalf("nil PresharedKey must omit WGPEER_A_PRESHARED_KEY: %+v", rec.wire.peers)
			}
			raw := contractPeerRawAttrs(t, rec, 0)
			for _, a := range raw {
				if a.Type == unix.WGPEER_A_PRESHARED_KEY {
					t.Fatal("WGPEER_A_PRESHARED_KEY unexpectedly present")
				}
			}
		})

		t.Run("set carries key bytes", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(&psk))
			rec := h.lastSetRecord()
			if got := rec.wire.peers[0].presharedKey; got == nil || *got != psk {
				t.Fatalf("expected psk %s, got %+v", psk.String(), got)
			}
		})

		t.Run("explicit zero clears", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(&zero))
			rec := h.lastSetRecord()
			got := rec.wire.peers[0].presharedKey
			if got == nil {
				t.Fatal("non-nil zero PresharedKey must encode WGPEER_A_PRESHARED_KEY")
			}
			if *got != (wgtypes.Key{}) {
				t.Fatalf("expected zero psk on the wire, got %s", got.String())
			}
			raw := contractPeerRawAttrs(t, rec, 0)
			var found bool
			for _, a := range raw {
				if a.Type == unix.WGPEER_A_PRESHARED_KEY {
					found = true
					if len(a.Data) != wgtypes.KeyLen || !bytes.Equal(a.Data, zero[:]) {
						t.Fatalf("expected 32 zero psk bytes, got len=%d data=%x", len(a.Data), a.Data)
					}
				}
			}
			if !found {
				t.Fatal("WGPEER_A_PRESHARED_KEY attribute missing for explicit clear")
			}
		})
	})

	t.Run("peer endpoint", func(t *testing.T) {
		t.Run("not provided omits attribute", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: peerA}}})
			rec := h.lastSetRecord()
			if rec.wire.peers[0].endpoint != nil {
				t.Fatalf("nil Endpoint must omit WGPEER_A_ENDPOINT, got %+v",
					rec.wire.peers[0].endpoint)
			}
		})

		for _, ep := range []*net.UDPAddr{ipv4Endpoint, ipv6Endpoint} {
			ep := ep
			t.Run("set "+ep.String(), func(t *testing.T) {
				h := newContractLinuxHarness(t)
				h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
					PublicKey: peerA,
					Endpoint:  ep,
				}}})
				got := h.lastSetRecord().wire.peers[0].endpoint
				if diff := cmp.Diff(ep, got, contractCmpOpts()...); diff != "" {
					t.Fatalf("unexpected decoded endpoint (-want +got):\n%s", diff)
				}
			})
		}
	})

	t.Run("peer persistent keepalive", func(t *testing.T) {
		peerCfg := func(d *time.Duration) wgtypes.Config {
			return wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:                   peerA,
				PersistentKeepaliveInterval: d,
			}}}
		}

		t.Run("not provided omits attribute", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(nil))
			if got := h.lastSetRecord().wire.peers[0].keepalive; got != nil {
				t.Fatalf("nil keepalive must omit attribute, got %v", *got)
			}
		})

		t.Run("set carries seconds", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(&keep))
			got := h.lastSetRecord().wire.peers[0].keepalive
			if got == nil || *got != keep {
				t.Fatalf("expected keepalive %v, got %+v", keep, got)
			}
		})

		t.Run("explicit zero clears", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(peerCfg(&zeroKeep))
			rec := h.lastSetRecord()
			got := rec.wire.peers[0].keepalive
			if got == nil || *got != 0 {
				t.Fatalf("zero keepalive must be encoded as present zero, got %+v", got)
			}
			raw := contractPeerRawAttrs(t, rec, 0)
			var found bool
			for _, a := range raw {
				if a.Type == unix.WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL {
					found = true
					if !bytes.Equal(a.Data, []byte{0x00, 0x00}) {
						t.Fatalf("expected zero uint16 keepalive bytes, got %x", a.Data)
					}
				}
			}
			if !found {
				t.Fatal("WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL missing for explicit clear")
			}
		})
	})

	t.Run("peer allowed IPs", func(t *testing.T) {
		t.Run("not provided and no replace flag preserves", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: peerA}}})
			rec := h.lastSetRecord()
			pw := rec.wire.peers[0]
			if pw.hasAllowedIPs || len(pw.allowedIPs) != 0 {
				t.Fatalf("unspecified AllowedIPs must not encode nested attribute: %+v", pw)
			}
			if pw.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
				t.Fatal("ReplaceAllowedIPs must be false and its flag absent")
			}
			raw := contractPeerRawAttrs(t, rec, 0)
			for _, a := range raw {
				if a.Type == netlink.Nested|unix.WGPEER_A_ALLOWEDIPS {
					t.Fatal("WGPEER_A_ALLOWEDIPS nested attribute unexpectedly present")
				}
			}
		})

		t.Run("set replaces with CIDR attributes", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         peerA,
				ReplaceAllowedIPs: true,
				AllowedIPs:        allowedIPs,
			}}})
			rec := h.lastSetRecord()
			pw := rec.wire.peers[0]
			if !pw.hasAllowedIPs {
				t.Fatal("expected WGPEER_A_ALLOWEDIPS nested attribute")
			}
			if pw.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS == 0 {
				t.Fatal("expected WGPEER_F_REPLACE_ALLOWEDIPS flag")
			}
			if diff := cmp.Diff(allowedIPs, pw.allowedIPs, contractCmpOpts()...); diff != "" {
				t.Fatalf("unexpected decoded allowed IPs (-want +got):\n%s", diff)
			}
		})

		t.Run("explicit empty replace clears", func(t *testing.T) {
			h := newContractLinuxHarness(t)
			h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
				PublicKey:         peerA,
				ReplaceAllowedIPs: true,
				AllowedIPs:        nil,
			}}})
			rec := h.lastSetRecord()
			pw := rec.wire.peers[0]
			if pw.hasAllowedIPs {
				t.Fatal("empty AllowedIPs must not encode an empty nested attribute")
			}
			if pw.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS == 0 {
				t.Fatal("ReplaceAllowedIPs=true must still encode the replace flag as clear intent")
			}
			raw := contractPeerRawAttrs(t, rec, 0)
			for _, a := range raw {
				if a.Type == netlink.Nested|unix.WGPEER_A_ALLOWEDIPS {
					t.Fatal("clear intent must carry only the replace flag, not an IP nested attribute")
				}
			}
		})
	})

	t.Run("peer remove and update only flags", func(t *testing.T) {
		h := newContractLinuxHarness(t)
		h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey: peerA,
			Remove:    true,
		}}})
		rec := h.lastSetRecord()
		pw := rec.wire.peers[0]
		if pw.flags&unix.WGPEER_F_REMOVE_ME == 0 {
			t.Fatal("expected WGPEER_F_REMOVE_ME flag for Remove=true")
		}
		if len(contractPeerRawAttrs(t, rec, 0)) != 2 {
			// Public key + flags only.
			t.Fatalf("remove request must carry only public key and flags, got %v",
				contractAttrTypes(contractPeerRawAttrs(t, rec, 0)))
		}

		h = newContractLinuxHarness(t)
		h.configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
			PublicKey:  peerA,
			UpdateOnly: true,
		}}})
		rec = h.lastSetRecord()
		if rec.wire.peers[0].flags&unix.WGPEER_F_UPDATE_ONLY == 0 {
			t.Fatal("expected WGPEER_F_UPDATE_ONLY flag for UpdateOnly=true")
		}
	})
}

// contractBaselineConfig returns the full initial configuration used by the
// stateful scenario tests.  Every device and peer tunnel field is populated so
// that a later incremental update can prove unspecified material is retained.
func contractLinuxBaselineConfig() wgtypes.Config {
	priv := contractDevPrivateKey()
	port := contractDevListenPort
	mark := contractDevFwMark
	psk := contractPeerAPresharedKey()
	keep := contractPeerKeepalive

	return wgtypes.Config{
		PrivateKey:   &priv,
		ListenPort:   &port,
		FirewallMark: &mark,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   contractPeerAPublicKey(),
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

// contractLinuxWantAfterIncremental is the canonical effective state after the
// endpoint-only incremental update.  The identical fixture is used by the
// userspace contract suite to assert backend-independent equivalence.
func contractLinuxWantAfterIncremental() *wgtypes.Device {
	priv := contractDevPrivateKey()
	keep := contractPeerKeepalive
	return &wgtypes.Device{
		Name:         contractLinuxDevice,
		Type:         wgtypes.LinuxKernel,
		PrivateKey:   priv,
		PublicKey:    priv.PublicKey(),
		ListenPort:   contractDevListenPort,
		FirewallMark: contractDevFwMark,
		Peers: []wgtypes.Peer{{
			PublicKey:                   contractPeerAPublicKey(),
			PresharedKey:                contractPeerAPresharedKey(),
			Endpoint:                    wgtest.MustUDPAddr("203.0.113.9:51821"),
			PersistentKeepaliveInterval: keep,
			AllowedIPs: []net.IPNet{
				wgtest.MustCIDR("198.51.100.7/32"),
				wgtest.MustCIDR("2001:db8:1::7/128"),
			},
			ProtocolVersion: 0,
		}},
	}
}

// TestContractLinuxIncrementalPreservesUnspecified drives a full baseline then
// an endpoint-only incremental update through the public-facing backend
// method, and verifies both the wire request and the round-tripped effective
// state: unspecified keys and tunnel parameters are neither re-sent nor lost.
func TestContractLinuxIncrementalPreservesUnspecified(t *testing.T) {
	h := newContractLinuxHarness(t)

	// Step 1: establish the full baseline state.
	h.configure(contractLinuxBaselineConfig())

	// Step 2: a legal incremental update that specifies only the peer
	// endpoint.  Every other pointer stays nil.
	newEndpoint := wgtest.MustUDPAddr("203.0.113.9:51821")
	h.configure(wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{
			PublicKey: contractPeerAPublicKey(),
			Endpoint:  newEndpoint,
		}},
	})

	recs := h.setRecords()
	if len(recs) != 2 {
		t.Fatalf("expected two SET_DEVICE requests (baseline + update), got %d", len(recs))
	}

	// The incremental request must carry nothing but the interface name and
	// the changed peer endpoint.
	upd := recs[1].wire
	if upd.privateKey != nil || upd.listenPort != nil || upd.firewallMark != nil {
		t.Fatalf("incremental device fields must be unspecified on the wire: %+v", upd)
	}
	if upd.replacePeers || upd.flags != 0 {
		t.Fatalf("incremental update must not carry device flags, got flags=%#x", upd.flags)
	}
	if len(upd.peers) != 1 {
		t.Fatalf("expected exactly one peer in update, got %d", len(upd.peers))
	}
	pw := upd.peers[0]
	if pw.publicKey != contractPeerAPublicKey() {
		t.Fatalf("unexpected peer public key: %s", pw.publicKey.String())
	}
	if pw.flags != 0 {
		t.Fatalf("incremental peer must carry no flags, got %#x", pw.flags)
	}
	if pw.presharedKey != nil || pw.keepalive != nil || pw.hasAllowedIPs {
		t.Fatalf("unspecified peer key/tunnel fields must be absent from update: %+v", pw)
	}
	if diff := cmp.Diff(newEndpoint, pw.endpoint, contractCmpOpts()...); diff != "" {
		t.Fatalf("updated endpoint not present on wire (-want +got):\n%s", diff)
	}

	rawPeerAttrs := contractPeerRawAttrs(t, recs[1], 0)
	if diff := cmp.Diff(
		[]uint16{unix.WGPEER_A_PUBLIC_KEY, unix.WGPEER_A_ENDPOINT},
		contractAttrTypes(rawPeerAttrs),
	); diff != "" {
		t.Fatalf("incremental peer attribute order/types (-want +got):\n%s", diff)
	}

	// Step 3: read the effective state back through the real Linux parser.
	got := h.device()
	want := contractLinuxWantAfterIncremental()
	if diff := cmp.Diff(want, got, contractCmpOpts()...); diff != "" {
		t.Fatalf("effective device state after incremental update (-want +got):\n%s", diff)
	}
}

// TestContractLinuxExplicitClearReachesState verifies that explicit zero
// intents (fwmark, zero psk, zero keepalive, replace with empty allowed IPs)
// are applied by the protocol double and survive a GET round-trip through the
// real parser, while fields left unspecified (device key, port, endpoint) are
// retained.
func TestContractLinuxExplicitClearReachesState(t *testing.T) {
	h := newContractLinuxHarness(t)
	h.configure(contractLinuxBaselineConfig())

	zeroKey := wgtypes.Key{}
	zeroMark := 0
	zeroKeep := time.Duration(0)
	h.configure(wgtypes.Config{
		// PrivateKey and ListenPort are intentionally nil: they must survive.
		FirewallMark: &zeroMark,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   contractPeerAPublicKey(),
			PresharedKey:                &zeroKey,
			PersistentKeepaliveInterval: &zeroKeep,
			ReplaceAllowedIPs:           true,
		}},
	})

	rec := h.lastSetRecord()
	pw := rec.wire.peers[0]
	if rec.wire.firewallMark == nil || *rec.wire.firewallMark != 0 {
		t.Fatalf("clear fwmark marker missing: %+v", rec.wire.firewallMark)
	}
	if pw.presharedKey == nil || *pw.presharedKey != (wgtypes.Key{}) {
		t.Fatalf("clear psk marker missing: %+v", pw.presharedKey)
	}
	if pw.keepalive == nil || *pw.keepalive != 0 {
		t.Fatalf("clear keepalive marker missing: %+v", pw.keepalive)
	}
	if !pw.hasAllowedIPs && pw.flags&unix.WGPEER_F_REPLACE_ALLOWEDIPS != 0 {
		// Expected: flag-only clear.
	} else {
		t.Fatalf("expected flag-only allowed-IP clear, hasNested=%v flags=%#x",
			pw.hasAllowedIPs, pw.flags)
	}

	got := h.device()
	priv := contractDevPrivateKey()
	want := &wgtypes.Device{
		Name:         contractLinuxDevice,
		Type:         wgtypes.LinuxKernel,
		PrivateKey:   priv, // unspecified in the clear update: retained
		PublicKey:    priv.PublicKey(),
		ListenPort:   contractDevListenPort, // unspecified: retained
		FirewallMark: 0,                     // explicitly cleared
		Peers: []wgtypes.Peer{{
			PublicKey:                   contractPeerAPublicKey(),
			PresharedKey:                wgtypes.Key{},                            // explicitly cleared
			Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"), // retained
			PersistentKeepaliveInterval: 0,                                        // explicitly cleared
			AllowedIPs:                  nil,                                      // explicitly replaced with empty
		}},
	}

	if diff := cmp.Diff(want, got, contractCmpOpts()...); diff != "" {
		t.Fatalf("effective device state after explicit clears (-want +got):\n%s", diff)
	}
}

// TestContractLinuxCallerConfigMaterialUnchanged ensures ConfigureDevice does
// not mutate the caller's wgtypes.Config, its key arrays, or the shared byte
// slices backing IP addresses -- including the chunked batching path used for
// large allowed-IP lists.
func TestContractLinuxCallerConfigMaterialUnchanged(t *testing.T) {
	t.Run("small config", func(t *testing.T) {
		h := newContractLinuxHarness(t)

		priv := contractDevPrivateKey()
		psk := contractPeerAPresharedKey()
		port := contractDevListenPort
		mark := contractDevFwMark
		keep := contractPeerKeepalive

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
				PublicKey:                   contractPeerAPublicKey(),
				PresharedKey:                &psk,
				Endpoint:                    wgtest.MustUDPAddr("198.51.100.1:51820"),
				PersistentKeepaliveInterval: &keep,
				ReplaceAllowedIPs:           true,
				AllowedIPs:                  ips,
			}},
		}

		h.configure(cfg)

		if priv != privSnap {
			t.Fatal("caller private key array was modified")
		}
		if psk != pskSnap {
			t.Fatal("caller preshared key array was modified")
		}
		if !bytes.Equal(ip4, ip4Snap) {
			t.Fatalf("caller IPv4 byte material modified: %v vs %v", ip4, ip4Snap)
		}
		if !bytes.Equal(ip6, ip6Snap) {
			t.Fatalf("caller IPv6 byte material modified: %v vs %v", ip6, ip6Snap)
		}
		if len(cfg.Peers[0].AllowedIPs) != ipsLen {
			t.Fatalf("caller AllowedIPs slice length changed: %d vs %d",
				len(cfg.Peers[0].AllowedIPs), ipsLen)
		}
		if cfg.PrivateKey != &priv || cfg.Peers[0].PresharedKey != &psk {
			t.Fatal("caller pointer identity changed")
		}
	})

	t.Run("large batched allowed IPs", func(t *testing.T) {
		h := newContractLinuxHarness(t)

		ips := generateIPs(ipBatchChunk + 10)
		ipsLen := len(ips)
		firstSnap := append([]byte(nil), ips[0].IP...)
		lastSnap := append([]byte(nil), ips[len(ips)-1].IP...)

		cfg := wgtypes.Config{
			ReplacePeers: true,
			Peers: []wgtypes.PeerConfig{{
				PublicKey:         contractPeerBPublicKey(),
				ReplaceAllowedIPs: true,
				AllowedIPs:        ips,
			}},
		}

		h.configure(cfg)

		if len(cfg.Peers[0].AllowedIPs) != ipsLen {
			t.Fatalf("caller AllowedIPs header/length changed by batching: %d vs %d",
				len(cfg.Peers[0].AllowedIPs), ipsLen)
		}
		gotFirst := cfg.Peers[0].AllowedIPs[0].IP
		gotLast := cfg.Peers[0].AllowedIPs[len(cfg.Peers[0].AllowedIPs)-1].IP
		if !bytes.Equal(gotFirst, firstSnap) || !bytes.Equal(gotLast, lastSnap) {
			t.Fatal("caller allowed-IP byte material was modified during chunked encoding")
		}

		// The batched request must still have reached the double in chunks
		// carrying every IP exactly once.
		recs := h.setRecords()
		var wireIPs int
		for _, rec := range recs {
			for _, p := range rec.wire.peers {
				wireIPs += len(p.allowedIPs)
			}
		}
		if wireIPs != ipsLen {
			t.Fatalf("batched wire carried %d IPs, want %d", wireIPs, ipsLen)
		}
	})
}

// TestContractLinuxEquivalentScenarioFixture documents the canonical scenario
// used for cross-backend equivalence; the userspace suite exercises the same
// fixture and must reconstruct the same effective Device.
func TestContractLinuxEquivalentScenarioFixture(t *testing.T) {
	want := contractLinuxWantAfterIncremental()
	if want.Name != contractLinuxDevice {
		t.Fatalf("unexpected canonical device name: %q", want.Name)
	}
	if len(want.Peers) != 1 || len(want.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("canonical fixture has unexpected shape: %+v", want)
	}
}
