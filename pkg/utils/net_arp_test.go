package utils

import (
	"errors"
	"net"
	"testing"

	nlp "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRequestKernelARP(t *testing.T) {
	const linkIndex = 7
	target := net.ParseIP("192.0.2.4")
	wantError := errors.New("neighbor request rejected")
	calls := 0
	err := requestKernelARP(linkIndex, target, func(n *nlp.Neigh) error {
		calls++
		if n.LinkIndex != linkIndex || n.Family != unix.AF_INET ||
			n.State != nlp.NUD_NONE || n.Flags != nlp.NTF_USE ||
			len(n.IP) != net.IPv4len || !n.IP.Equal(target) || len(n.HardwareAddr) != 0 {
			t.Fatalf("unexpected neighbor request: %+v", n)
		}
		return wantError
	})
	if calls != 1 || !errors.Is(err, wantError) {
		t.Fatalf("calls = %d, error = %v", calls, err)
	}
}
