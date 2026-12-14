package gateway_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jamesearl/sigillite/gatewaytest"
)

func TestOtherCredentialHeaders(t *testing.T) {
	h := start(t, setup{})
	for _, c := range [][2]string{{"x-example-token", "X-Example-Token"}, {"X-Legacy-Token", "X-Legacy-Token"},
		{"X-Example-Authorization", "X-Example-Authorization"}} {
		for _, key := range []string{consumerKey, ""} {
			for _, value := range []string{upstreamKey, ""} {
				r := h.send(request("/Sessions", [][2]string{{c[0], value}}, key, "GET", "HTTP/1.1", nil))
				h.assertStatus(r, 400, "credential_form:"+c[1])
			}
		}
	}
	h.assertNothingForwarded()
}

func TestUpstreamHeaders(t *testing.T) {
	h := start(t, setup{})
	extra := [][2]string{{"Cookie", "session=abc"}, {"X-Forwarded-For", "192.0.2.1"}, {"X-Forwarded-Host", "elsewhere"},
		{"Forwarded", "for=192.0.2.1"}, {"X-Real-IP", "192.0.2.1"}, {"Upgrade", "websocket"}, {"Connection", "keep-alive, Upgrade"},
		{"Accept-Encoding", "gzip"}, {"User-Agent", "axios"}, {"Referer", "http://elsewhere/"}, {"X-Example-Client", "Consumer"},
		{"Content-Type", "application/json"}, {"Range", "bytes=0-1"}, {"Origin", "http://elsewhere"}, {"TE", "trailers"},
		{"Proxy-Authorization", "Bearer " + consumerKey}, {"Max-Forwards", "0"}, {"Via", "1.1 x"},
		{"From", "user@example.org"}, {"X-A", "a \t b"}, {"X-B", ""}, {"X-D", "caf\xe9"}}
	h.assertStatus(h.get("/Sessions", extra...), 200, "")
	h.assertForwardedExactly(h.upstreamHead("/Sessions", "application/json"))
}

func head(t *testing.T, size int) []byte {
	pre := "GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\nAuthorization: " + sdkHeader(consumerKey) + "\r\n"
	pad := size - len(pre) - len("X-Pad: \r\n\r\n")
	raw := pre + "X-Pad: " + strings.Repeat("a-", pad/2) + strings.Repeat("a", pad%2) + "\r\n\r\n"
	if len(raw) != size {
		t.Fatalf("head %d", len(raw))
	}
	return []byte(raw)
}

func TestHeadBudget(t *testing.T) {
	h := start(t, setup{})
	h.assertStatus(h.send(head(t, 8192)), 200, "")
	h.assertStatus(h.send(head(t, 8193)), 431, "headers_too_large")
	h.assertStatus(h.send(head(t, 70000)), 431, "headers_too_large")
	if n := len(h.up.Requests()); n != 1 {
		t.Errorf("%d", n)
	}
}

func TestHeaderLineChecks(t *testing.T) {
	h := start(t, setup{})
	auth := "Authorization: " + sdkHeader(consumerKey)
	start := "GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\n"
	cases := []string{
		start + "Authorization: Example Client=\"Consumer\",\r\n Token=\"" + consumerKey + "\"\r\n\r\n",
		"GET /Sessions HTTP/1.1\r\n X-A: v\r\nHost: " + hostHeader + "\r\n" + auth + "\r\n\r\n",
		start + auth + "\r" + auth + "\r\n\r\n",
		start + auth + "\r\n\n",
		start + auth + "\r\nFrom x\r\n\r\n",
		start + auth + "\r\nX-A : spaced\r\n\r\n",
		"GET /Sessions HTTP/1.1\nHost: " + hostHeader + "\n" + auth + "\n\n",
	}
	for _, raw := range cases {
		before := len(h.logs())
		r := h.send([]byte(raw))
		if n := len(h.logs()); r.Status != 400 || h.last()["reason"] != "syntax" || n != before+1 {
			t.Errorf("%q: %d %v, %d lines", raw, r.Status, h.last(), n-before)
		}
	}
	h.assertNothingForwarded()
}

func TestHeaderEOF(t *testing.T) {
	h := start(t, setup{})
	start := "GET /Sessions HTTP/1.1\r\nHost: " + hostHeader + "\r\nAuthorization: " + sdkHeader(consumerKey)
	for _, raw := range []string{"G", "GET /Sess", start, start + "\r\n"} {
		before := len(h.logs())
		r := gatewaytest.SendHalfClose(t, h.port, []byte(raw))
		if n := len(h.logs()); r.Status != 400 || h.last()["reason"] != "syntax" || n != before+1 {
			t.Errorf("%q: %d %v, %d lines", raw, r.Status, h.last(), n-before)
		}
	}
	h.assertNothingForwarded()
}

func TestHeaderCount(t *testing.T) {
	h := start(t, setup{})
	var pad [][2]string
	for i := 0; i < 97; i++ {
		pad = append(pad, [2]string{fmt.Sprintf("X-%d", i), "v"})
	}
	// Host and Authorization make 99 field lines
	h.assertStatus(h.get("/Sessions", pad...), 200, "")
	h.assertStatus(h.get("/Sessions", append(pad, [2]string{"X-99", "v"})...), 431, "headers_too_large")
	if n := len(h.up.Requests()); n != 1 {
		t.Errorf("%d", n)
	}
}

func TestHostRules(t *testing.T) {
	h := start(t, setup{})
	auth := [2]string{"Authorization", sdkHeader(consumerKey)}
	for _, hs := range [][][2]string{{auth}, {{"Host", "a"}, {"Host", "a"}, auth}, {{"Host", "a b"}, auth}} {
		h.assertStatus(h.send(gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", hs, nil)), 400, "host")
	}
	h.assertStatus(h.send(gatewaytest.Request("/Sessions", "GET", "HTTP/1.0", [][2]string{auth}, nil)), 200, "")
	h.assertStatus(h.send(gatewaytest.Request("/Sessions", "GET", "HTTP/1.1", [][2]string{{"Host", ""}, auth}, nil)), 200, "")
}

func TestExpect(t *testing.T) {
	h := start(t, setup{})
	r := h.get("/Sessions", [2]string{"Expect", "foo"})
	h.assertStatus(r, 417, "expect")
	h.assertErrorBody(r, "bad_request")
}

func TestAccept(t *testing.T) {
	h := start(t, setup{})
	for _, c := range []struct {
		values []string
		want   string
	}{
		{nil, "application/json"}, {[]string{"text/html"}, "text/html"}, {[]string{"text/html "}, "text/html "}, {[]string{"x"}, "x"},
		{[]string{strings.Repeat("a", 256)}, strings.Repeat("a", 256)}, {[]string{strings.Repeat("a", 257)}, "application/json"},
		{[]string{""}, "application/json"}, {[]string{"text/h\xe9ml"}, "application/json"},
		// a tab is legal in a field value and outside the printable set the Accept check keeps: the Accept is replaced
		{[]string{"text/\thtml"}, "application/json"}, {[]string{"text/html", "text/plain"}, "application/json"},
	} {
		h.up.Clear()
		var headers [][2]string
		for _, v := range c.values {
			headers = append(headers, [2]string{"Accept", v})
		}
		if r := h.get("/Sessions", headers...); r.Status != 200 {
			t.Errorf("%q: %d %v", c.values, r.Status, h.last())
		}
		h.assertForwardedExactly(h.upstreamHead("/Sessions", c.want))
	}
}

func TestOneRequestPerConnection(t *testing.T) {
	h := start(t, setup{})
	one := request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil)
	for _, after := range [][]byte{request("/System/Ping", nil, consumerKey, "GET", "HTTP/1.1", nil),
		[]byte("GET /Auth/Keys HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", 20000))} {
		h.up.Clear()
		r := h.send(append(append([]byte{}, one...), after...))
		if r.Status != 200 || string(r.Body) != "[]" {
			t.Errorf("%.40q: %+v", after, r)
		}
		time.Sleep(50 * time.Millisecond)
		h.assertForwardedExactly(h.upstreamHead("/Sessions", "application/json"))
	}
}

func TestHalfClosedClient(t *testing.T) {
	h := start(t, setup{})
	h.up.SetDelay(200 * time.Millisecond)
	r := gatewaytest.SendHalfClose(t, h.port, request("/Sessions", nil, consumerKey, "GET", "HTTP/1.1", nil))
	h.assertStatus(r, 200, "")
	if string(r.Body) != "[]" {
		t.Errorf("%q", r.Body)
	}
}
