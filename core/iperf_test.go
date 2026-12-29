package core

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestIperfClientServerLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if _, err := IperfServerStart(port); err != nil {
		t.Fatal(err)
	}
	defer IperfServerStop()
	for _, reverse := range []bool{false, true} {
		out, err := IperfClient("127.0.0.1", port, 1, reverse)
		if err != nil {
			t.Fatalf("reverse=%v: %v", reverse, err)
		}
		if !strings.Contains(out, "Mbps") || !strings.Contains(out, strconv.Itoa(port)) {
			t.Fatalf("reverse=%v bad result: %s", reverse, out)
		}
		t.Log(out)
	}
	if status := IperfServerStatus(); !strings.Contains(status, "Mbps") {
		t.Fatalf("server status: %s", status)
	}
}
