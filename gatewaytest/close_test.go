//go:build linux

package gatewaytest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// tcpState is the kernel's state of the loopback socket local -> remote, "" when there is none
func tcpState(t *testing.T, local, remote int) string {
	t.Helper()
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	want := fmt.Sprintf("0100007F:%04X 0100007F:%04X", local, remote)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 3 && fields[1]+" "+fields[2] == want {
			return fields[3]
		}
	}
	return ""
}

const timeWait = "06"

// waitState polls until the socket is in state want or 300 ms pass, and reports the last state seen
func waitState(t *testing.T, local, remote int, want string) string {
	t.Helper()
	var st string
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if st = tcpState(t, local, remote); st == want {
			break
		}
	}
	return st
}

func port(a net.Addr) int { return a.(*net.TCPAddr).Port }

// a reply framed by its Content-Length lets the reader close first and the fake answers with a reset, so neither
// end keeps the connection in TIME_WAIT; an unframed reply ends with the fake's close, which keeps it
func TestFakeUpstreamNoTimeWait(t *testing.T) {
	for _, c := range []struct {
		reply []byte
		kept  bool
	}{{HTTPReply(200, []byte("[]")), false}, {[]byte("HTTP/1.1 200 OK\r\n\r\n[]"), true}} {
		up := NewUpstream(t)
		up.SetReply(c.reply)
		conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", up.Port()))
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		got := make([]byte, len(c.reply))
		conn.SetReadDeadline(time.Now().Add(Step))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(c.reply) {
			t.Fatalf("%q %v", got, err)
		}
		if !c.kept {
			conn.Close()
		} else {
			ReadToEOF(conn)
			conn.Close()
		}
		local, remote := up.Port(), port(conn.LocalAddr())
		st := waitState(t, local, remote, timeWait)
		if c.kept != (st == timeWait) {
			t.Errorf("%q: state %q", c.reply, st)
		}
		if mine := tcpState(t, remote, local); mine == timeWait {
			t.Errorf("%q: the reader keeps TIME_WAIT", c.reply)
		}
	}
}

// Send resets its connection once the peer has closed, so the closing peer keeps no TIME_WAIT; a plain close
// after the same reply leaves the peer in TIME_WAIT
func TestSendNoTimeWait(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peers := make(chan int, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			peers <- port(c.RemoteAddr())
			// the request is read whole first: a close with unread bytes would reset by itself
			head := make([]byte, 0, 64)
			for !strings.HasSuffix(string(head), "\r\n\r\n") {
				b := make([]byte, 1)
				if _, err := c.Read(b); err != nil {
					break
				}
				head = append(head, b[0])
			}
			c.Write(HTTPReply(200, nil))
			c.Close()
		}
	}()
	srv := port(ln.Addr())
	if r := Send(t, srv, []byte("GET / HTTP/1.1\r\n\r\n")); r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if st := waitState(t, srv, <-peers, timeWait); st == timeWait {
		t.Errorf("Send: the peer keeps TIME_WAIT")
	}
	plain, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", srv))
	if err != nil {
		t.Fatal(err)
	}
	plain.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	ReadToEOF(plain)
	plain.Close()
	if st := waitState(t, srv, <-peers, timeWait); st != timeWait {
		t.Errorf("plain close: state %q", st)
	}
}
