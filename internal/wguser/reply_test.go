package wguser

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestReadReply(t *testing.T) {
	tests := []struct {
		name    string
		write   string
		want    [][]byte
		wantErr error
	}{
		{
			name:  "single read",
			write: "errno=0\n\n",
			want:  [][]byte{[]byte("errno=0")},
		},
		{
			name:  "multiple lines",
			write: "listen_port=1234\nfwmark=1\nerrno=0\n\n",
			want: [][]byte{
				[]byte("listen_port=1234"),
				[]byte("fwmark=1"),
				[]byte("errno=0"),
			},
		},
		{
			name:  "empty reply",
			write: "\n",
			want:  [][]byte{},
		},
		{
			// The connection ends before the terminating empty line. The
			// partial data must not be returned as a complete reply.
			name:    "truncated before terminator",
			write:   "errno=0\n",
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "truncated mid line",
			write:   "errno=0",
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "immediate close",
			write:   "",
			wantErr: io.ErrUnexpectedEOF,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readReply(strings.NewReader(tt.write))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("unexpected error:\n- want: %v\n-  got: %v", tt.wantErr, err)
			}
			if err != nil {
				return
			}

			if diff := diffLines(tt.want, got); diff != "" {
				t.Fatalf("unexpected reply (-want +got):\n%s", diff)
			}
		})
	}
}

// oneByteReader returns at most one byte per Read, mimicking a byte stream
// that delivers data in the smallest possible segments.
type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}

	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestReadReplyByteBoundaries(t *testing.T) {
	// Reassemble a reply that is delivered one byte at a time, proving that
	// segmentation across reads does not change the meaning of the reply.
	const reply = "listen_port=1234\nerrno=0\n\n"

	got, err := readReply(&oneByteReader{data: []byte(reply)})
	if err != nil {
		t.Fatalf("failed to read fragmented reply: %v", err)
	}

	want := [][]byte{[]byte("listen_port=1234"), []byte("errno=0")}
	if diff := diffLines(want, got); diff != "" {
		t.Fatalf("unexpected reply (-want +got):\n%s", diff)
	}
}

func TestReadReplyMessageBoundaries(t *testing.T) {
	// Two complete replies are present in the same stream. Each call to
	// readReply must return exactly one reply and leave the second reply
	// intact for the next operation, including when the reads are buffered.
	const stream = "errno=0\n\nlisten_port=53\nerrno=0\n\n"

	br := bufio.NewReader(strings.NewReader(stream))

	got, err := readReply(br)
	if err != nil {
		t.Fatalf("failed to read first reply: %v", err)
	}
	if diff := diffLines([][]byte{[]byte("errno=0")}, got); diff != "" {
		t.Fatalf("unexpected first reply (-want +got):\n%s", diff)
	}

	got, err = readReply(br)
	if err != nil {
		t.Fatalf("failed to read second reply: %v", err)
	}
	want := [][]byte{[]byte("listen_port=53"), []byte("errno=0")}
	if diff := diffLines(want, got); diff != "" {
		t.Fatalf("unexpected second reply (-want +got):\n%s", diff)
	}
}

func TestParseErrno(t *testing.T) {
	tests := []struct {
		name    string
		reply   [][]byte
		wantErr bool
		errno   int
	}{
		{
			name:  "success",
			reply: [][]byte{[]byte("errno=0")},
		},
		{
			name:    "device error",
			reply:   [][]byte{[]byte("errno=2")},
			wantErr: true,
			errno:   2,
		},
		{
			// Extension fields from a newer device must not break the reply.
			name: "unknown extension fields then success",
			reply: [][]byte{
				[]byte("future_feature=some=value=with=equals"),
				[]byte("errno=0"),
			},
		},
		{
			name: "unknown extension fields then error",
			reply: [][]byte{
				[]byte("future_feature=on"),
				[]byte("errno=17"),
			},
			wantErr: true,
			errno:   17,
		},
		{
			name:    "missing errno",
			reply:   [][]byte{[]byte("listen_port=53")},
			wantErr: true,
		},
		{
			name:    "invalid errno",
			reply:   [][]byte{[]byte("errno=foo")},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := parseErrno(tt.reply)
			if err == nil {
				if tt.wantErr {
					t.Fatal("expected an error, but none occurred")
				}
				return
			}
			if !tt.wantErr {
				t.Fatalf("unexpected error: %v", err)
			}

			// A device-reported errno must remain identifiable to callers.
			var derr *wgtypes.DeviceError
			if tt.errno != 0 {
				if !errors.As(err, &derr) {
					t.Fatalf("expected *wgtypes.DeviceError, but got: %T %v", err, err)
				}
				if derr.Errno != tt.errno {
					t.Fatalf("unexpected errno:\n- want: %d\n-  got: %d", tt.errno, derr.Errno)
				}
			}
		})
	}
}

func TestParseKVExtensionFields(t *testing.T) {
	// Values containing '=' and unknown keys must remain valid so that the
	// parser stays compatible with protocol extensions.
	key, value, ok := parseKV([]byte("future_feature=a=b=c"))
	if !ok {
		t.Fatal("expected key=value pair to parse")
	}
	if key != "future_feature" || value != "a=b=c" {
		t.Fatalf("unexpected key/value: %q=%q", key, value)
	}

	if _, _, ok := parseKV([]byte("no-equals-sign")); ok {
		t.Fatal("expected line without '=' to be rejected")
	}
}

// TestConfigureDeviceFragmentedReply verifies that a set reply split across
// many small reads still yields a deterministic result.
func TestConfigureDeviceFragmentedReply(t *testing.T) {
	l, dir, done := testListen(t, testDevice)
	defer done()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		// Drain the request.
		buf := make([]byte, 4096)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
			// The request is a single complete set=1...\n\n message; the test
			// server only needs to read once before replying.
			break
		}

		// Deliver the success reply one byte at a time.
		const reply = "errno=0\n\n"
		for i := 0; i < len(reply); i++ {
			if _, err := c.Write([]byte{reply[i]}); err != nil {
				return
			}
		}
	}()

	c := &Client{find: testFind(dir), dial: dial}
	if err := c.ConfigureDevice(testDevice, wgtypes.Config{}); err != nil {
		t.Fatalf("failed to configure device with fragmented reply: %v", err)
	}
}

// TestConfigureDeviceTruncatedReply verifies that a set reply cut short by the
// device is reported as an error rather than success.
func TestConfigureDeviceTruncatedReply(t *testing.T) {
	l, dir, done := testListen(t, testDevice)
	defer done()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		buf := make([]byte, 4096)
		_, _ = c.Read(buf)

		// Reply and immediately close without the terminating empty line.
		_, _ = c.Write([]byte("errno=0\n"))
	}()

	c := &Client{find: testFind(dir), dial: dial}
	err := c.ConfigureDevice(testDevice, wgtypes.Config{})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for truncated reply, but got: %v", err)
	}
}

// TestConfigureDeviceErrorIdentity verifies the device errno survives as a
// typed error through the configure path.
func TestConfigureDeviceErrorIdentity(t *testing.T) {
	c, done := testClient(t, []byte("errno=22\n\n"))
	defer done()

	err := c.ConfigureDevice(testDevice, wgtypes.Config{})
	var derr *wgtypes.DeviceError
	if !errors.As(err, &derr) {
		t.Fatalf("expected *wgtypes.DeviceError, but got: %T %v", err, err)
	}
	if derr.Errno != 22 {
		t.Fatalf("unexpected errno: got %d, want 22", derr.Errno)
	}
}

func diffLines(want, got [][]byte) string {
	if len(want) != len(got) {
		return "line count mismatch"
	}
	for i := range want {
		if string(want[i]) != string(got[i]) {
			return "line mismatch"
		}
	}
	return ""
}
