package gateway_test

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/httphead"
)

// every head httphead accepts reaches a net/http handler, so every refusal is the gateway's own reply with
// its own log line.
func FuzzHeadNetHTTP(f *testing.F) {
	for _, s := range []string{
		"GET /Sessions HTTP/1.1\r\nHost: a\r\n\r\n",
		"GET /Sessions HTTP/1.0\r\n\r\n",
		"GET /a?b=c HTTP/1.1\r\nHost: \r\nX-A: caf\xe9\r\n\r\n",
		"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello",
		"GET /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n",
		"GET /a HTTP/1.0\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: x\r\nTrailer: Content-Length\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost: [::1]:80\r\nContent-Length: 0\r\nContent-Length: 0 \r\nExpect: \r\n\r\n",
		"OPTIONS /a HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAA\r\n\r\n",
		"CONNECT /a HTTP/1.1\r\nHost: a\r\n\r\n",
		"PRI /a HTTP/1.1\r\nHost: a\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost: a\r\nX-\x21#$%&'*+.^_`|~: v\t\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost:\ta\t\r\nContent-Length:\t0\t\r\nExpect:\t100-continue\t\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding:\tChunked\t\r\n\r\n0\r\n\r\n",
		"GET /a?b;c=d&e HTTP/1.1\r\nhost: a\r\nCONTENT-LENGTH: 00\r\ncontent-length: 00\r\n\r\n",
		"GET /a HTTP/1.1\r\nHost: a\r\n" + strings.Repeat("X: \xff\x80\r\n", 98) + "\r\n",
		"PROPFINDPROPFIND /" + strings.Repeat("a/", 15) + "a?" + strings.Repeat("~", 512) + " HTTP/1.0\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	reached := make(chan struct{}, 1)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Protocols:                    &protocols,
		DisableGeneralOptionsHandler: true,
		MaxHeaderBytes:               httphead.MaxHeadBytes,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			}
			reached <- struct{}{}
		}),
	}
	srv.SetKeepAlivesEnabled(false)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	go srv.Serve(ln)
	f.Cleanup(func() { srv.Close() })
	f.Fuzz(func(t *testing.T, data []byte) {
		h, _, herr := httphead.Parse(data)
		if h == nil || herr != nil {
			return
		}
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		// a reset close leaves no TIME_WAIT behind, so millions of runs do not exhaust the ports
		defer func() { c.(*net.TCPConn).SetLinger(0); c.Close() }()
		c.Write(data)
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			t.Fatalf("net/http answered %q to %q", buf[:n], data)
		}
	})
}
