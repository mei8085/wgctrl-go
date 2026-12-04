//go:build linux
// +build linux

package wgctrl

// Error identity propagation integration tests.
//
// These tests drive the PUBLIC control interface (*wgctrl.Client) against
// in-memory implementations of the two WireGuard control protocols:
//
//   - the Linux kernel generic-netlink interface, via an in-memory nltest netlink
//     peer that emits well-formed NLMSG_ERROR replies (no real netlink socket,
//     no WireGuard module, no privileges);
//   - the userspace UAPI text protocol over a loopback UNIX socket served by
//     a scripted in-process peer (no wireguard-go process, no real tunnel,
//     no administrator rights).
//
// Every protocol refusal is scripted by its numeric errno identity
// (EPERM/EACCES, ENOENT/ENODEV/ENOTSUP, EINVAL/ERANGE and an unknown code),
// never by matching error strings. The tests verify that the errors reach
// callers as stable wgtypes identities with queryable wrapped causes, that
// distinct refusals never collapse into success or one vague failure, and
// that the return contract of successful operations is unchanged.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/sys/unix"

	"golang.zx2c4.com/wireguard/wgctrl/internal/wgerr"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wginternal"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wglinux"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wgtest"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wguser"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// identityDevice is the interface name used by every in-memory scenario.
	identityDevice = "wgid0"

	// identityFamilyID is the synthetic generic-netlink family ID served by
	// the kernel protocol harness (mirrors the existing wglinux test value).
	identityFamilyID = 20

	transportKernel    = "kernel"
	transportUserspace = "userspace"
)

// wantIdentity describes the caller-visible error identity expected for one
// scripted protocol refusal.
type wantIdentity struct {
	kind     wgtypes.ErrorKind
	sentinel error
	osTarget error
	errno    int
	op       string
}

// assertIdentity verifies that err carries the expected stable public
// identity and that the numeric protocol reason remains queryable through
// the wrapping chain. It does not inspect error text for identity.
func assertIdentity(t *testing.T, err error, want wantIdentity) *wgtypes.Error {
	t.Helper()

	if err == nil {
		t.Fatalf("expected error identity kind=%v errno=%d, got nil", want.kind, want.errno)
	}

	var we *wgtypes.Error
	if !errors.As(err, &we) {
		t.Fatalf("expected *wgtypes.Error in error chain of %T: %v", err, err)
	}
	if we.Kind != want.kind {
		t.Fatalf("identity kind = %v, want %v (errno=%d); error: %v",
			we.Kind, want.kind, want.errno, err)
	}
	if we.Op != want.op {
		t.Fatalf("Op = %q, want %q", we.Op, want.op)
	}
	if we.Device != identityDevice {
		t.Fatalf("Device = %q, want %q", we.Device, identityDevice)
	}

	if want.sentinel != nil && !errors.Is(err, want.sentinel) {
		t.Fatalf("errors.Is(%v, %v) = false", err, want.sentinel)
	}
	for _, s := range []error{
		wgtypes.ErrPermissionDenied,
		wgtypes.ErrDeviceNotFound,
		wgtypes.ErrInvalidConfig,
	} {
		if s == want.sentinel {
			continue
		}
		if errors.Is(err, s) {
			t.Fatalf("error %v unexpectedly matches foreign sentinel %v", err, s)
		}
	}

	if want.osTarget != nil && !errors.Is(err, want.osTarget) {
		t.Fatalf("errors.Is(err, %v) = false for %v", want.osTarget, err)
	}

	var gotErrno syscall.Errno
	if !errors.As(err, &gotErrno) || int(gotErrno) != want.errno {
		t.Fatalf("expected preserved protocol errno %d in chain, got: %v", want.errno, err)
	}

	return we
}

// ---------------------------------------------------------------------------
// Kernel generic-netlink in-memory protocol material
// ---------------------------------------------------------------------------

// kernelScript scripts the kernel-side WireGuard generic-netlink reply.
// A zero errno means the request is acknowledged with a zero-code NLMSG_ERROR.
type kernelScript struct {
	errno int
}

type kernelCapture struct {
	mu      sync.Mutex
	cmds    []uint8
	flags   []netlink.HeaderFlags
	payload [][]byte
}

type kernelHarness struct {
	client  *wglinux.Client
	capture *kernelCapture
}

// nlmsgHeaderLen is the size of a struct nlmsghdr on Linux (16 bytes).
const nlmsgHeaderLen = 16

// newKernelHarness builds a public wgctrl.Client backed by the real Linux
// kernel transport (wglinux.Client) connected to an in-memory netlink peer.
// The peer speaks the real generic-netlink wire shape: it answers the
// controller family query and replies to WireGuard commands with well-formed
// NLMSG_ERROR messages carrying clean flags (as the kernel sends), so error
// decoding traverses the production netlink path. No real netlink traffic,
// WireGuard module, or privileges are involved.
func newKernelHarness(t *testing.T, script kernelScript) *kernelHarness {
	t.Helper()

	capture := &kernelCapture{}

	peer := func(reqs []netlink.Message) ([]netlink.Message, error) {
		if len(reqs) == 0 {
			return nil, nil
		}
		req := reqs[0]

		// A generic netlink message starts with a 4-byte genlmsghdr
		// (cmd, version, reserved, reserved).
		var genlCmd uint8
		if len(req.Data) >= 1 {
			genlCmd = req.Data[0]
		}

		familyQuery := req.Header.Type == unix.GENL_ID_CTRL &&
			genlCmd == unix.CTRL_CMD_GETFAMILY

		// Record only WireGuard family traffic; the controller family query
		// is setup performed by NewClientFromConn.
		if req.Header.Type == identityFamilyID {
			capture.mu.Lock()
			capture.cmds = append(capture.cmds, genlCmd)
			capture.flags = append(capture.flags, req.Header.Flags)
			if len(req.Data) >= 4 {
				capture.payload = append(capture.payload, bytes.Clone(req.Data[4:]))
			} else {
				capture.payload = append(capture.payload, bytes.Clone(req.Data))
			}
			capture.mu.Unlock()
		}

		if familyQuery {
			return []netlink.Message{kernelFamilyReply(t, req.Header.Sequence, req.Header.PID)}, nil
		}

		// WireGuard command: proper NLMSG_ERROR with the numeric protocol
		// errno encoded as a negative int32. errno=0 is the ACK success.
		return []netlink.Message{kernelNLMessage(req.Header.Sequence, req.Header.PID, script.errno)}, nil
	}

	conn := genetlink.NewConn(nltest.Dial(peer))
	kc, ok, err := wglinux.NewClientFromConn(conn)
	if err != nil {
		t.Fatalf("kernel harness: failed to initialize wglinux client: %v", err)
	}
	if !ok {
		t.Fatal("kernel harness: synthetic WireGuard family was not served")
	}
	t.Cleanup(func() { _ = kc.Close() })

	return &kernelHarness{client: kc, capture: capture}
}

// kernelFamilyReply builds the CTRL_CMD_NEWFAMILY response that lets
// initClient resolve the synthetic WireGuard family.
func kernelFamilyReply(t *testing.T, seq, pid uint32) netlink.Message {
	t.Helper()

	ae := netlink.NewAttributeEncoder()
	ae.Uint16(unix.CTRL_ATTR_FAMILY_ID, identityFamilyID)
	ae.String(unix.CTRL_ATTR_FAMILY_NAME, unix.WG_GENL_NAME)
	ae.Uint32(unix.CTRL_ATTR_VERSION, uint32(unix.WG_GENL_VERSION))

	attrs, err := ae.Encode()
	if err != nil {
		t.Fatalf("kernel harness: encode family attributes: %v", err)
	}

	genlBytes, err := (&genetlink.Message{
		Header: genetlink.Header{Command: unix.CTRL_CMD_NEWFAMILY, Version: 2},
		Data:   attrs,
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("kernel harness: marshal family reply: %v", err)
	}

	return netlink.Message{
		Header: netlink.Header{
			Length:   uint32(nlmsgHeaderLen + len(genlBytes)),
			Type:     0,
			Flags:    0,
			Sequence: seq,
			PID:      pid,
		},
		Data: genlBytes,
	}
}

// kernelNLMessage builds an NLMSG_ERROR reply with clean flags and a single
// 4-byte errno code, matching the shape of a real kernel error reply.
func kernelNLMessage(seq, pid uint32, errno int) netlink.Message {
	return netlink.Message{
		Header: netlink.Header{
			Length:   uint32(nlmsgHeaderLen + 4),
			Type:     netlink.Error,
			Flags:    0,
			Sequence: seq,
			PID:      pid,
		},
		Data: nlenc.Int32Bytes(-int32(errno)),
	}
}

func (h *kernelHarness) rootClient() *Client {
	return &Client{cs: []wginternal.Client{h.client}}
}

func (h *kernelHarness) lastRequest() ([]byte, uint8, netlink.HeaderFlags) {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()

	i := len(h.capture.payload) - 1
	if i < 0 {
		return nil, 0, 0
	}
	return h.capture.payload[i], h.capture.cmds[i], h.capture.flags[i]
}

func (h *kernelHarness) requestCount() int {
	h.capture.mu.Lock()
	defer h.capture.mu.Unlock()
	return len(h.capture.payload)
}

// assertKernelChainRetained verifies the full netlink error chain survives
// propagation and that the request matched the WG set-device protocol.
func (h *kernelHarness) assertKernelReplyContract(t *testing.T, err error, wantCmd uint8, wantFlags netlink.HeaderFlags) {
	t.Helper()

	var oerr *netlink.OpError
	if !errors.As(err, &oerr) {
		t.Fatalf("kernel error chain must retain *netlink.OpError, got %T: %v", err, err)
	}

	req, cmd, flags := h.lastRequest()
	if cmd != wantCmd {
		t.Fatalf("kernel command = %d, want %d", cmd, wantCmd)
	}
	if flags != wantFlags {
		t.Fatalf("kernel header flags = %v, want %v", flags, wantFlags)
	}

	attrs, aerr := netlink.UnmarshalAttributes(req)
	if aerr != nil {
		t.Fatalf("failed to unmarshal captured netlink attributes: %v", aerr)
	}
	if !hasNetlinkAttr(attrs, unix.WGDEVICE_A_IFNAME, nlenc.Bytes(identityDevice)) {
		t.Fatalf("captured request is missing IFNAME=%q: %+v", identityDevice, attrs)
	}
}

func hasNetlinkAttr(attrs []netlink.Attribute, typ uint16, want []byte) bool {
	for _, a := range attrs {
		if a.Type == typ && bytes.Equal(a.Data, want) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Userspace UAPI in-memory protocol material
// ---------------------------------------------------------------------------

// userResponder scripts the reply written by the in-memory userspace device
// peer after reading one UAPI request.
type userResponder func(request []byte) []byte

type userHarness struct {
	dir      string
	sockPath string

	listener  net.Listener
	serveWg   sync.WaitGroup
	handlerWg sync.WaitGroup

	mu       sync.Mutex
	requests [][]byte

	// findCalls/dialCalls are touched only by the test goroutine through the
	// synchronous public call, so they need no locking.
	findCalls int
	dialCalls int
}

// newUserHarness starts an in-memory UAPI peer on a UNIX socket in a private
// temporary directory. The socket is named "<device>.sock" so the real
// wguser device-name derivation matches identityDevice.
func newUserHarness(t *testing.T, device string, respond userResponder) *userHarness {
	t.Helper()

	dir, err := os.MkdirTemp(os.TempDir(), "wgctrl-identity-user-")
	if err != nil {
		t.Fatalf("userspace harness: create temp dir: %v", err)
	}

	sockPath := filepath.Join(dir, device+".sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("userspace harness: listen on %s: %v", sockPath, err)
	}

	h := &userHarness{
		dir:      dir,
		sockPath: sockPath,
		listener: l,
	}

	h.serveWg.Add(1)
	go h.serve(respond)

	t.Cleanup(func() {
		_ = l.Close()
		h.serveWg.Wait()
		h.handlerWg.Wait()
		_ = os.RemoveAll(dir)
	})

	return h
}

func (h *userHarness) serve(respond userResponder) {
	defer h.serveWg.Done()

	for {
		conn, err := h.listener.Accept()
		if err != nil {
			return
		}

		h.handlerWg.Add(1)
		go func(c net.Conn) {
			defer h.handlerWg.Done()
			defer c.Close()

			// UAPI requests in these scenarios are small; one read mirrors
			// the real client's write/read pattern.
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			req := bytes.Clone(buf[:n])

			h.mu.Lock()
			h.requests = append(h.requests, req)
			h.mu.Unlock()

			if respond != nil {
				_, _ = c.Write(respond(req))
			}
		}(conn)
	}
}

// client returns the real userspace transport wired to this in-memory peer.
func (h *userHarness) client() *wguser.Client {
	return wguser.NewClientWithTransports(
		func() ([]string, error) {
			h.findCalls++
			return []string{h.sockPath}, nil
		},
		func(string) (net.Conn, error) {
			h.dialCalls++
			return net.Dial("unix", h.sockPath)
		},
	)
}

func (h *userHarness) rootClient() *Client {
	return &Client{cs: []wginternal.Client{h.client()}}
}

// missingClient is a userspace transport whose discovery finds no control
// sockets; its dial seam must never be invoked.
func missingUserClient() *wguser.Client {
	return wguser.NewClientWithTransports(
		func() ([]string, error) { return nil, nil },
		func(string) (net.Conn, error) {
			return nil, errors.New("wgctrl identity test: dial must not be called for an undiscovered device")
		},
	)
}

func (h *userHarness) lastRequest() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.requests) == 0 {
		return nil
	}
	return h.requests[len(h.requests)-1]
}

func (h *userHarness) requestCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.requests)
}

func uapiErrnoReply(errno int) []byte {
	// The wire format is decimal "errno=<n>"; the numeric constant is the
	// protocol identity, taken from the platform errno definitions.
	return []byte(fmt.Sprintf("errno=%d\n\n", errno))
}

// runIdentityScenario drives one scripted refusal through a single real
// transport wrapped by the public Client and returns the resulting error.
func runIdentityScenario(t *testing.T, transport string, errno int) error {
	t.Helper()

	var c *Client
	switch transport {
	case transportKernel:
		h := newKernelHarness(t, kernelScript{errno: errno})
		c = h.rootClient()
	case transportUserspace:
		h := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(errno)
		})
		c = h.rootClient()
	default:
		t.Fatalf("unknown transport %q", transport)
	}

	return c.ConfigureDevice(identityDevice, wgtypes.Config{})
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestErrorIdentityPropagation_ConfigureReplies is the core propagation test:
// each canonical kernel and userspace refusal must arrive at the public
// interface as the matching caller-recognizable identity, with the numeric
// protocol reason still queryable through wrapping.
func TestErrorIdentityPropagation_ConfigureReplies(t *testing.T) {
	tests := []struct {
		name      string
		transport string
		errno     int
		want      wantIdentity
	}{
		{
			name:      "kernel EPERM - insufficient permissions",
			transport: transportKernel,
			errno:     int(unix.EPERM),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindPermissionDenied,
				sentinel: wgtypes.ErrPermissionDenied,
				osTarget: os.ErrPermission,
				errno:    int(unix.EPERM),
				op:       wgerr.OpConfigureDevice,
			},
		},
		{
			name:      "kernel ENODEV - device missing",
			transport: transportKernel,
			errno:     int(unix.ENODEV),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindDeviceNotFound,
				sentinel: wgtypes.ErrDeviceNotFound,
				osTarget: os.ErrNotExist,
				errno:    int(unix.ENODEV),
				op:       wgerr.OpConfigureDevice,
			},
		},
		{
			name:      "kernel EINVAL - parameters rejected",
			transport: transportKernel,
			errno:     int(unix.EINVAL),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindInvalidConfig,
				sentinel: wgtypes.ErrInvalidConfig,
				osTarget: nil,
				errno:    int(unix.EINVAL),
				op:       wgerr.OpConfigureDevice,
			},
		},
		{
			name:      "userspace EPERM - insufficient permissions",
			transport: transportUserspace,
			errno:     int(unix.EPERM),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindPermissionDenied,
				sentinel: wgtypes.ErrPermissionDenied,
				osTarget: os.ErrPermission,
				errno:    int(unix.EPERM),
				op:       wgerr.OpConfigureDevice,
			},
		},
		{
			name:      "userspace ENODEV - device missing",
			transport: transportUserspace,
			errno:     int(unix.ENODEV),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindDeviceNotFound,
				sentinel: wgtypes.ErrDeviceNotFound,
				osTarget: os.ErrNotExist,
				errno:    int(unix.ENODEV),
				op:       wgerr.OpConfigureDevice,
			},
		},
		{
			name:      "userspace EINVAL - parameters rejected",
			transport: transportUserspace,
			errno:     int(unix.EINVAL),
			want: wantIdentity{
				kind:     wgtypes.ErrorKindInvalidConfig,
				sentinel: wgtypes.ErrInvalidConfig,
				osTarget: nil,
				errno:    int(unix.EINVAL),
				op:       wgerr.OpConfigureDevice,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c *Client
			var kernel *kernelHarness
			var user *userHarness

			switch tt.transport {
			case transportKernel:
				kernel = newKernelHarness(t, kernelScript{errno: tt.errno})
				c = kernel.rootClient()
			case transportUserspace:
				user = newUserHarness(t, identityDevice, func([]byte) []byte {
					return uapiErrnoReply(tt.errno)
				})
				c = user.rootClient()
			}

			err := c.ConfigureDevice(identityDevice, wgtypes.Config{})
			we := assertIdentity(t, err, tt.want)

			// A caller wrapping the returned error with additional context
			// must not lose either the typed identity or the protocol reason.
			wrapped := fmt.Errorf("operator layer: configure %q: %w", identityDevice, err)
			assertIdentity(t, wrapped, tt.want)

			if we.Cause == nil {
				t.Fatal("typed error must preserve its protocol Cause")
			}

			// Transport-specific protocol-material checks.
			switch tt.transport {
			case transportKernel:
				kernel.assertKernelReplyContract(t, err,
					unix.WG_CMD_SET_DEVICE, netlink.Request|netlink.Acknowledge)
			case transportUserspace:
				if got := string(user.lastRequest()); got != "set=1\n\n" {
					t.Fatalf("empty-config UAPI request contract mismatch:\nwant: %q\ngot:  %q",
						"set=1\n\n", got)
				}
				if user.requestCount() != 1 {
					t.Fatalf("expected exactly one UAPI request, got %d", user.requestCount())
				}
			}
		})
	}
}

// TestErrorIdentityPropagation_ProtocolSynonymsAndUnknown ensures protocol
// synonyms for the same meaning share one identity, while an unrecognized
// errno is reported as Unknown with its cause intact rather than being
// misclassified as success or one of the three known failures.
func TestErrorIdentityPropagation_ProtocolSynonymsAndUnknown(t *testing.T) {
	t.Run("kernel ENOTSUP is device-not-found", func(t *testing.T) {
		err := runIdentityScenario(t, transportKernel, int(unix.ENOTSUP))
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindDeviceNotFound,
			sentinel: wgtypes.ErrDeviceNotFound,
			osTarget: os.ErrNotExist,
			errno:    int(unix.ENOTSUP),
			op:       wgerr.OpConfigureDevice,
		})
	})

	t.Run("userspace EACCES is permission-denied", func(t *testing.T) {
		err := runIdentityScenario(t, transportUserspace, int(unix.EACCES))
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindPermissionDenied,
			sentinel: wgtypes.ErrPermissionDenied,
			osTarget: os.ErrPermission,
			errno:    int(unix.EACCES),
			op:       wgerr.OpConfigureDevice,
		})
	})

	for _, transport := range []string{transportKernel, transportUserspace} {
		t.Run(transport+" unknown errno stays unknown and queryable", func(t *testing.T) {
			const unknownErrno = 4242
			err := runIdentityScenario(t, transport, unknownErrno)

			if err == nil {
				t.Fatal("unknown protocol error must not become success")
			}
			var we *wgtypes.Error
			if !errors.As(err, &we) {
				t.Fatalf("expected *wgtypes.Error, got %T: %v", err, err)
			}
			if we.Kind != wgtypes.ErrorKindUnknown {
				t.Fatalf("unknown errno classified as %v", we.Kind)
			}
			for _, s := range []error{
				wgtypes.ErrPermissionDenied,
				wgtypes.ErrDeviceNotFound,
				wgtypes.ErrInvalidConfig,
				os.ErrPermission,
				os.ErrNotExist,
			} {
				if errors.Is(err, s) {
					t.Fatalf("unknown failure must not match identity %v: %v", s, err)
				}
			}
			var gotErrno syscall.Errno
			if !errors.As(err, &gotErrno) || int(gotErrno) != unknownErrno {
				t.Fatalf("unknown numeric reason must remain queryable: %v", err)
			}
		})
	}
}

// TestErrorIdentityPropagation_DistinctCategories is an explicit pairwise
// guard: the three identities must remain distinct across both transports and
// must never be merged into a single vague failure.
func TestErrorIdentityPropagation_DistinctCategories(t *testing.T) {
	type result struct {
		category string
		kind     wgtypes.ErrorKind
		sentinel error
		err      error
	}

	categories := []struct {
		category string
		errno    int
		kind     wgtypes.ErrorKind
		sentinel error
	}{
		{"permission", int(unix.EPERM), wgtypes.ErrorKindPermissionDenied, wgtypes.ErrPermissionDenied},
		{"device-missing", int(unix.ENODEV), wgtypes.ErrorKindDeviceNotFound, wgtypes.ErrDeviceNotFound},
		{"invalid-params", int(unix.EINVAL), wgtypes.ErrorKindInvalidConfig, wgtypes.ErrInvalidConfig},
	}

	var results []result
	kindCount := make(map[wgtypes.ErrorKind]int)
	for _, cat := range categories {
		for _, transport := range []string{transportKernel, transportUserspace} {
			err := runIdentityScenario(t, transport, cat.errno)
			if err == nil {
				t.Fatalf("%s/%s: expected refusal, got success", cat.category, transport)
			}

			var we *wgtypes.Error
			if !errors.As(err, &we) {
				t.Fatalf("%s/%s: missing typed identity: %v", cat.category, transport, err)
			}
			if we.Kind != cat.kind {
				t.Fatalf("%s/%s: kind=%v want %v", cat.category, transport, we.Kind, cat.kind)
			}
			if !errors.Is(err, cat.sentinel) {
				t.Fatalf("%s/%s: missing sentinel %v", cat.category, transport, cat.sentinel)
			}

			kindCount[we.Kind]++
			results = append(results, result{
				category: cat.category,
				kind:     cat.kind,
				sentinel: cat.sentinel,
				err:      err,
			})
		}
	}

	// Each category is produced once per transport.
	for _, want := range []wgtypes.ErrorKind{
		wgtypes.ErrorKindPermissionDenied,
		wgtypes.ErrorKindDeviceNotFound,
		wgtypes.ErrorKindInvalidConfig,
	} {
		if kindCount[want] != 2 {
			t.Fatalf("kind %v observed %d times, want 2 (one per transport)", want, kindCount[want])
		}
	}

	// Pairwise isolation: an error of one category must never match another
	// category's sentinel, and distinct category errors must not compare equal.
	for i, a := range results {
		for j, b := range results {
			if i == j {
				continue
			}
			if a.category == b.category {
				// Same category across transports: both share the identity.
				if !errors.Is(a.err, a.sentinel) {
					t.Fatalf("cross-transport %s identity lost", a.category)
				}
				continue
			}
			if errors.Is(a.err, b.sentinel) {
				t.Fatalf("%s error matches %s sentinel: %v", a.category, b.category, a.err)
			}
			if errors.Is(b.err, a.sentinel) {
				t.Fatalf("%s error matches %s sentinel: %v", b.category, a.category, b.err)
			}
		}
	}
}

// TestErrorIdentityPropagation_RootAggregation exercises the public Client's
// multi-backend routing together with real in-memory protocols.
func TestErrorIdentityPropagation_RootAggregation(t *testing.T) {
	t.Run("kernel not-found falls through to userspace invalid-config", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{errno: int(unix.ENODEV)})
		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(int(unix.EINVAL))
		})

		c := &Client{cs: []wginternal.Client{kernel.client, user.client()}}

		err := c.ConfigureDevice(identityDevice, wgtypes.Config{})

		// The kernel's device-not-found identity must trigger continuation
		// (errors.Is os.ErrNotExist), and the userspace refusal is then the
		// returned identity: it must not be flattened into not-found or success.
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindInvalidConfig,
			sentinel: wgtypes.ErrInvalidConfig,
			errno:    int(unix.EINVAL),
			op:       wgerr.OpConfigureDevice,
		})

		if kernel.requestCount() != 1 {
			t.Fatalf("expected one kernel request, got %d", kernel.requestCount())
		}
		if user.requestCount() != 1 {
			t.Fatalf("expected one userspace request after fallthrough, got %d", user.requestCount())
		}
	})

	t.Run("kernel permission short-circuits userspace", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{errno: int(unix.EPERM)})
		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(int(unix.EINVAL))
		})

		c := &Client{cs: []wginternal.Client{kernel.client, user.client()}}

		err := c.ConfigureDevice(identityDevice, wgtypes.Config{})
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindPermissionDenied,
			sentinel: wgtypes.ErrPermissionDenied,
			osTarget: os.ErrPermission,
			errno:    int(unix.EPERM),
			op:       wgerr.OpConfigureDevice,
		})

		if user.findCalls != 0 || user.dialCalls != 0 || user.requestCount() != 0 {
			t.Fatalf("userspace transport must not be touched after kernel permission refusal: "+
				"find=%d dial=%d requests=%d", user.findCalls, user.dialCalls, user.requestCount())
		}
	})

	t.Run("every backend missing preserves os.ErrNotExist contract with typed identity", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{errno: int(unix.ENODEV)})

		c := &Client{cs: []wginternal.Client{kernel.client, missingUserClient()}}

		err := c.ConfigureDevice(identityDevice, wgtypes.Config{})
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("documented os.ErrNotExist contract broken: %v", err)
		}

		var we *wgtypes.Error
		if !errors.As(err, &we) {
			t.Fatalf("terminal not-found error should carry *wgtypes.Error: %T %v", err, err)
		}
		if we.Kind != wgtypes.ErrorKindDeviceNotFound || !errors.Is(err, wgtypes.ErrDeviceNotFound) {
			t.Fatalf("expected typed device-not-found identity, got: %v", err)
		}

		// The most specific protocol cause (kernel ENODEV) is preserved by
		// the terminal wrapper.
		var errno syscall.Errno
		if !errors.As(err, &errno) || int(errno) != int(unix.ENODEV) {
			t.Fatalf("expected kernel ENODEV cause preserved through aggregation: %v", err)
		}
	})

	t.Run("kernel success short-circuits userspace and returns nil", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{})
		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(0)
		})

		c := &Client{cs: []wginternal.Client{kernel.client, user.client()}}

		if err := c.ConfigureDevice(identityDevice, wgtypes.Config{}); err != nil {
			t.Fatalf("legitimate configuration must succeed, got: %v", err)
		}
		if kernel.requestCount() != 1 {
			t.Fatalf("expected one kernel request, got %d", kernel.requestCount())
		}
		if user.findCalls != 0 || user.dialCalls != 0 || user.requestCount() != 0 {
			t.Fatalf("userspace transport must not be touched after kernel success: "+
				"find=%d dial=%d requests=%d", user.findCalls, user.dialCalls, user.requestCount())
		}
	})

	t.Run("facade propagates a backend typed error verbatim", func(t *testing.T) {
		want := &wgtypes.Error{
			Kind:   wgtypes.ErrorKindInvalidConfig,
			Op:     wgerr.OpConfigureDevice,
			Device: identityDevice,
			Cause:  syscall.Errno(unix.EINVAL),
		}
		c := &Client{cs: []wginternal.Client{&testClient{
			ConfigureDeviceFunc: func(string, wgtypes.Config) error { return want },
		}}}

		got := c.ConfigureDevice(identityDevice, wgtypes.Config{})
		if got != error(want) {
			t.Fatalf("facade must return a non-not-exist typed error verbatim, got %v", got)
		}
	})
}

// TestErrorIdentityPropagation_DeviceReadReplies covers the GET path for both
// transports, including the userspace "errno=" reply parsed from a device
// response.
func TestErrorIdentityPropagation_DeviceReadReplies(t *testing.T) {
	t.Run("kernel GET EPERM", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{errno: int(unix.EPERM)})
		c := kernel.rootClient()

		_, err := c.Device(identityDevice)
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindPermissionDenied,
			sentinel: wgtypes.ErrPermissionDenied,
			osTarget: os.ErrPermission,
			errno:    int(unix.EPERM),
			op:       wgerr.OpGetDevice,
		})
		kernel.assertKernelReplyContract(t, err, unix.WG_CMD_GET_DEVICE, netlink.Request|netlink.Dump)
	})

	t.Run("userspace GET EINVAL in device reply", func(t *testing.T) {
		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(int(unix.EINVAL))
		})
		c := user.rootClient()

		_, err := c.Device(identityDevice)
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindInvalidConfig,
			sentinel: wgtypes.ErrInvalidConfig,
			errno:    int(unix.EINVAL),
			op:       wgerr.OpGetDevice,
		})

		if got := string(user.lastRequest()); got != "get=1\n\n" {
			t.Fatalf("unexpected UAPI get request:\nwant: %q\ngot:  %q", "get=1\n\n", got)
		}
	})

	t.Run("kernel GET ENODEV keeps os.ErrNotExist contract and reason", func(t *testing.T) {
		kernel := newKernelHarness(t, kernelScript{errno: int(unix.ENODEV)})
		c := kernel.rootClient()

		_, err := c.Device(identityDevice)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist contract, got: %v", err)
		}
		assertIdentity(t, err, wantIdentity{
			kind:     wgtypes.ErrorKindDeviceNotFound,
			sentinel: wgtypes.ErrDeviceNotFound,
			osTarget: os.ErrNotExist,
			errno:    int(unix.ENODEV),
			op:       wgerr.OpGetDevice,
		})
	})
}

// TestErrorIdentityPropagation_SuccessfulContracts verifies that legitimate
// operations still return nil and emit the established protocol bytes /
// netlink attributes through the public interface.
func TestErrorIdentityPropagation_SuccessfulContracts(t *testing.T) {
	const hexPriv = "e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"
	port := 12912

	t.Run("kernel SET encodes expected attributes", func(t *testing.T) {
		priv := wgtest.MustHexKey(hexPriv)
		cfg := wgtypes.Config{
			PrivateKey: &priv,
			ListenPort: &port,
		}

		kernel := newKernelHarness(t, kernelScript{})
		c := kernel.rootClient()

		if err := c.ConfigureDevice(identityDevice, cfg); err != nil {
			t.Fatalf("legitimate kernel configuration must succeed: %v", err)
		}

		req, cmd, flags := kernel.lastRequest()
		if cmd != unix.WG_CMD_SET_DEVICE {
			t.Fatalf("command = %d, want WG_CMD_SET_DEVICE (%d)", cmd, unix.WG_CMD_SET_DEVICE)
		}
		if flags != netlink.Request|netlink.Acknowledge {
			t.Fatalf("flags = %v, want Request|Acknowledge", flags)
		}

		attrs, err := netlink.UnmarshalAttributes(req)
		if err != nil {
			t.Fatalf("failed to unmarshal request attributes: %v", err)
		}
		if !hasNetlinkAttr(attrs, unix.WGDEVICE_A_IFNAME, nlenc.Bytes(identityDevice)) {
			t.Fatalf("missing IFNAME attribute: %+v", attrs)
		}
		if !hasNetlinkAttr(attrs, unix.WGDEVICE_A_PRIVATE_KEY, priv[:]) {
			t.Fatalf("missing/mismatched PRIVATE_KEY attribute: %+v", attrs)
		}
		if !hasNetlinkAttr(attrs, unix.WGDEVICE_A_LISTEN_PORT, nlenc.Uint16Bytes(uint16(port))) {
			t.Fatalf("missing/mismatched LISTEN_PORT attribute: %+v", attrs)
		}
	})

	t.Run("userspace SET emits expected UAPI text", func(t *testing.T) {
		priv := wgtest.MustHexKey(hexPriv)
		cfg := wgtypes.Config{
			PrivateKey: &priv,
			ListenPort: &port,
		}
		wantRequest := "set=1\n" +
			"private_key=" + hexPriv + "\n" +
			fmt.Sprintf("listen_port=%d\n", port) +
			"\n"

		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return uapiErrnoReply(0)
		})
		c := user.rootClient()

		if err := c.ConfigureDevice(identityDevice, cfg); err != nil {
			t.Fatalf("legitimate userspace configuration must succeed: %v", err)
		}
		if got := string(user.lastRequest()); got != wantRequest {
			t.Fatalf("UAPI request contract mismatch\nwant:\n%q\ngot:\n%q", wantRequest, got)
		}
	})

	t.Run("userspace empty SET emits canonical request", func(t *testing.T) {
		user := newUserHarness(t, identityDevice, func([]byte) []byte {
			return []byte("errno=0\n")
		})
		c := user.rootClient()

		if err := c.ConfigureDevice(identityDevice, wgtypes.Config{}); err != nil {
			t.Fatalf("empty configuration must succeed: %v", err)
		}
		if got := string(user.lastRequest()); got != "set=1\n\n" {
			t.Fatalf("empty UAPI request mismatch: %q", got)
		}
	})
}
