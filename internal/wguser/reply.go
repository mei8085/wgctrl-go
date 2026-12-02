package wguser

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// The WireGuard userspace configuration protocol is described here:
// https://www.wireguard.com/xplatform/#cross-platform-userspace-implementation.
//
// A protocol reply is a stream of "key=value\n" lines terminated by a single
// empty line ("\n"). Because the underlying transport (a UNIX socket or
// Windows named pipe) is a byte stream rather than a message-oriented
// transport, a single reply may be split across any number of reads and
// multiple reads may be required to obtain it. readReply performs the
// buffering needed to reassemble exactly one complete reply while preserving
// the message boundary for any subsequent operation on the same connection.

// maxReplyLineSize is the maximum accepted size of a single reply line. No
// legitimate protocol line approaches this size (keys, addresses and counters
// are all short), so it only serves to reject pathological input from a
// misbehaving device rather than silently accumulating it into the result.
const maxReplyLineSize = 1024 * 1024

// readReply reads a single, complete userspace WireGuard protocol reply from
// r and returns its lines without trailing newlines.
//
// The reply is only considered complete once its terminating empty line has
// been observed. If the connection ends before that point (for example because
// the device closed the socket mid-reply), the partial data is not returned as
// a result: io.ErrUnexpectedEOF is returned instead so that callers fail
// deterministically rather than acting on a truncated reply.
//
// When r is a *bufio.Reader, any data belonging to the next reply stays
// buffered inside it, so several operations can share one connection without
// one operation consuming another operation's reply.
func readReply(r io.Reader) ([][]byte, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, maxReplyLineSize)
	}

	var lines [][]byte
	for {
		line, err := br.ReadBytes('\n')

		// ReadBytes may return both a line and an error on the final read.
		// Process any data first, then decide what the error means.
		if len(line) > 0 {
			line = bytes.TrimSuffix(line, []byte("\n"))
			if len(line) == 0 {
				// The empty terminator line: the reply is complete. Any
				// pending error is irrelevant once framing is established.
				return lines, nil
			}

			if len(line) > maxReplyLineSize {
				return nil, errors.New("wguser: reply line exceeds maximum size")
			}

			lines = append(lines, line)
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				// No terminating empty line was ever received.
				return nil, io.ErrUnexpectedEOF
			}

			return nil, err
		}
	}
}

// parseKV splits a "key=value" reply line into its key and value. The split is
// performed on the first '=' only, so a value which itself contains '='
// characters (for example a future, backwards-compatible extension field) is
// preserved rather than rejected.
func parseKV(line []byte) (key, value string, ok bool) {
	k, v, ok := bytes.Cut(line, []byte("="))
	if !ok {
		return "", "", false
	}

	return string(k), string(v), true
}
