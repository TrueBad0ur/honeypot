package sshserver

import (
	"net"
	"testing"
)

func TestRemoteIP(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 2222}, "10.0.0.1"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 2222}, "2001:db8::1"},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := remoteIP(tc.addr); got != tc.want {
			t.Errorf("remoteIP(%v) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}
