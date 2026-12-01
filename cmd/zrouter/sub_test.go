package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const u = "11111111-1111-1111-1111-111111111111"

func link(host, port, name string) string {
	return "vless://" + u + "@" + host + ":" + port +
		"?type=tcp&security=reality&sni=x.example&fp=firefox&pbk=PUBKEY&sid=ab12&flow=xtls-rprx-vision&encryption=none#" + name
}

func TestParseAndOrder(t *testing.T) {
	lines := []string{
		link("192.0.2.10", "2443", "%F0%9F%87%BA%F0%9F%87%B8%20Demo%20%D0%A1%D0%A8%D0%90"),
		link("192.0.2.11", "2443", "%F0%9F%87%A9%F0%9F%87%AA%20Demo%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F%202"),
		link("192.0.2.12", "2443", "%F0%9F%87%A9%F0%9F%87%AA%20Demo%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F"),
		link("198.51.100.13", "2450", "%F0%9F%87%B7%F0%9F%87%BA%20Demo%20%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0%20%E2%86%92%20%F0%9F%87%A9%F0%9F%87%AA%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F%202"),
		link("198.51.100.13", "2449", "%F0%9F%87%B7%F0%9F%87%BA%20Demo%20%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0%20%E2%86%92%20%F0%9F%87%A9%F0%9F%87%AA%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F"),
		"vless://" + u + "@0.0.0.0:1?security=none#App%20not%20supported",
	}
	body := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
	nodes, err := parseSubscription([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 5 {
		t.Fatalf("want 5 nodes (stub dropped), got %d", len(nodes))
	}
	pr := []string{"Demo Германия 2", "Demo Германия", "Москва → Германия 2", "Москва → Германия"}
	got := orderNodes(nodes, pr)
	want := []string{"192.0.2.11:2443", "192.0.2.12:2443", "198.51.100.13:2450", "198.51.100.13:2449"}
	if len(got) != len(want) {
		t.Fatalf("got %d nodes", len(got))
	}
	for i, n := range got {
		if hp := n.Host + ":" + itoa(n.Port); hp != want[i] {
			t.Errorf("pos %d: got %s (%s), want %s", i, hp, n.Name, want[i])
		}
	}
	got2 := orderNodes(nodes, []string{"192.0.2.11:2443", "192.0.2.12:2443", ":2450", "198.51.100.13:2449"})
	for i, n := range got2 {
		if hp := n.Host + ":" + itoa(n.Port); hp != want[i] {
			t.Errorf("hostport pos %d: got %s, want %s", i, hp, want[i])
		}
	}
	cfg, err := buildXrayConfig(got, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"publicKey": "PUBKEY"`, `"flow": "xtls-rprx-vision"`, `"outboundTag": "node-2"`, `"port": 11003`} {
		if !strings.Contains(string(cfg), s) {
			t.Errorf("config lacks %s", s)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestParseLists(t *testing.T) {
	d := parseDomains([]byte("youtube.com\n*.discord.gg\n.t.me\n# c\nBAD_ONE\nexample.com # x\n"))
	if strings.Join(d, ",") != "youtube.com,discord.gg,t.me,example.com" {
		t.Errorf("domains: %v", d)
	}
	ips := parseCIDRs([]byte("91.108.4.0/22\n149.154.167.50\n2001:b28::/32\n# x\n"))
	if strings.Join(ips, ",") != "91.108.4.0/22,149.154.167.50/32,2001:b28::/32" {
		t.Errorf("ips: %v", ips)
	}
}

func TestSubscriptionControl(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:80", "127.0.0.2:80", "0.0.0.0:80", "169.254.1.2:80",
		"172.17.0.0:80", "172.17.0.1:80", "172.17.0.2:80", "172.17.0.255:80",
		"[::1]:80", "[::]:80", "[fe80::1]:80", "[fe80::1%eth0]:80",
		"224.0.0.1:80", "[ff02::1]:80", "[::ffff:127.0.0.1]:80", "[::ffff:172.17.0.1]:80", "example.test:80", "bad-address",
	} {
		t.Run(addr, func(t *testing.T) {
			if err := subscriptionControl("tcp", addr, nil); err == nil {
				t.Fatalf("адрес %s должен быть запрещён", addr)
			}
		})
	}
	for _, addr := range []string{
		"192.168.88.1:80", "10.0.0.1:80", "172.16.0.1:80", "172.17.1.1:80",
		"172.31.255.255:80", "[fd00::1]:80", "192.0.2.1:80", "[2001:db8::1]:80",
	} {
		t.Run(addr, func(t *testing.T) {
			if err := subscriptionControl("tcp", addr, nil); err != nil {
				t.Fatalf("адрес %s должен быть разрешён: %v", addr, err)
			}
		})
	}
}

func TestSubscriptionTransportBlocksLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("subscription"))
	}))
	defer srv.Close()
	client := &http.Client{Timeout: time.Second, Transport: subscriptionTransport{&http.Transport{}}}
	// Вызываем транспорт напрямую: проверка имени в fetchSubscription здесь не участвует.
	resp, err := client.Get(srv.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "адрес подписки указывает") {
		t.Fatalf("ожидался запрет соединения, получено: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("запрос дошёл до loopback")
	}
}

// fakeSocks — минимальный SOCKS5-узел: принимает CONNECT и сам отвечает на HTTP-запрос редиректом на loopback.
func fakeSocks(t *testing.T, location string, requests *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(br, hdr); err != nil {
					return
				}
				io.CopyN(io.Discard, br, int64(hdr[1]))
				c.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, err := io.ReadFull(br, req); err != nil {
					return
				}
				switch req[3] {
				case 1:
					io.CopyN(io.Discard, br, 6)
				case 3:
					n, _ := br.ReadByte()
					io.CopyN(io.Discard, br, int64(n)+2)
				case 4:
					io.CopyN(io.Discard, br, 18)
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				r, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				requests.Add(1)
				_ = r.Body.Close()
				fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", location)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestFetchSubscriptionRedirectLoopback(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("subscription"))
	}))
	defer target.Close()
	var redirects atomic.Int32
	// SOCKS5-узел имитирует разрешённый сервер подписки без внешней сети.
	proxyURL, err := url.Parse("socks5://" + fakeSocks(t, target.URL, &redirects))
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	_, err = fetchSubscription(Config{SubURL: "http://192.0.2.1/sub"}, client)
	if err == nil || !strings.Contains(err.Error(), "адрес подписки указывает") {
		t.Fatalf("ожидался запрет редиректа, получено: %v", err)
	}
	if redirects.Load() != 1 || hits.Load() != 0 {
		t.Fatalf("запросов к узлу: %d, к loopback: %d", redirects.Load(), hits.Load())
	}
	if client.Transport != tr || client.CheckRedirect != nil {
		t.Fatal("fetchSubscription изменил исходный клиент")
	}
}

func TestSubscriptionHTTPProxyFailsClosed(t *testing.T) {
	// не-SOCKS5 прокси на loopback: соединение с ним проверяется как обычное и запрещается
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("запрос дошёл до loopback-прокси")
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	if _, err := fetchSubscription(Config{SubURL: "http://192.0.2.1/sub"}, client); err == nil {
		t.Fatal("ожидалась ошибка")
	}
}

func TestInternalHostExtraForms(t *testing.T) {
	for _, h := range []string{"::1%25eth0", "fe80::1%eth0", "::127.0.0.1", "::ffff:172.17.0.1", "64:ff9b::7f00:1", "0.0.0.1", "255.255.255.255", "224.0.0.5", "ff01::1", "ff05::2", "[::1]", "LOCALHOST."} {
		if err := internalHost(h); err == nil {
			t.Errorf("%q должен быть запрещён", h)
		}
	}
	for _, h := range []string{"192.168.1.10", "10.0.0.5", "8.8.8.8", "example.com", "2001:db8::1", "64:ff9b::808:808"} {
		if err := internalHost(h); err != nil {
			t.Errorf("%q должен быть разрешён: %v", h, err)
		}
	}
}
