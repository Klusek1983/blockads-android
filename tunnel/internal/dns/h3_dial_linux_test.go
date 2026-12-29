//go:build linux

package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"golang.org/x/sys/unix"
)

func TestH3DialFailureClosesUDPSocket(t *testing.T) {
	var lastFD atomic.Int64
	lastFD.Store(-1)
	r := NewResolver(func(fd int) bool {
		lastFD.Store(int64(fd))
		return true
	})
	defer r.Shutdown()

	tr, ok := r.getH3Client().Transport.(*http3.Transport)
	if !ok || tr.Dial == nil {
		t.Fatal("expected http3.Transport with custom Dial")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	conn, err := tr.Dial(ctx, "127.0.0.1:1", &tls.Config{ServerName: "localhost"}, &quic.Config{})
	if err == nil {
		_ = conn.CloseWithError(0, "unexpected")
		t.Fatal("expected Dial with cancelled context to fail")
	}

	fd := int(lastFD.Load())
	if fd < 0 {
		t.Fatal("expected protectFn to observe UDP socket fd")
	}
	if _, fErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(fErr, unix.EBADF) {
		t.Fatalf("expected UDP socket fd %d to be closed (EBADF), got err=%v", fd, fErr)
	}
}
