package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func outJSON(t *testing.T, n Node) string {
	b, err := json.Marshal(outboundFor("x", n))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestShareLinks(t *testing.T) {
	vm := base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"VM ws","add":"vm.example","port":"443","id":"aaaa","aid":"0","scy":"auto","net":"ws","host":"cdn.example","path":"/ray","tls":"tls","sni":"cdn.example"}`))
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret"))
	ssOld := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw@ss2.example:8389"))
	body := strings.Join([]string{
		"vless://id1@v.example:443?type=grpc&security=tls&sni=v.example&serviceName=gs#VLESS%20gRPC",
		"trojan://pass@t.example:443?type=ws&path=%2Fws&host=t.example#Trojan",
		"vmess://" + vm,
		"ss://" + ssUser + "@ss.example:8388#SS%20new",
		"ss://" + ssOld + "#SS%20old",
		"ss://" + ssUser + "@ss3.example:8388?plugin=obfs-local#skip-plugin",
		"hysteria2://x@h.example:443#skip",
	}, "\n")
	nodes, err := parseSubscription([]byte(base64.StdEncoding.EncodeToString([]byte(body))))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 6 || nodes[5].Proto != "hy2" {
		t.Fatalf("want 6 nodes (5 + hy2), got %d: %+v", len(nodes), nodes)
	}
	if lite, skipped := dropUnsupported(nodes); len(lite) != 5 || skipped != 1 {
		t.Fatalf("lite image must skip hy2: %d %d", len(lite), skipped)
	}
	checks := []struct{ name, want string }{
		{"VLESS gRPC", `"serviceName":"gs"`},
		{"Trojan", `"protocol":"trojan"`},
		{"VM ws", `"protocol":"vmess"`},
		{"SS new", `"method":"chacha20-ietf-poly1305"`},
		{"SS old", `"address":"ss2.example"`},
	}
	for i, c := range checks {
		if nodes[i].Name != c.name {
			t.Errorf("node %d name %q, want %q", i, nodes[i].Name, c.name)
		}
		if j := outJSON(t, nodes[i]); !strings.Contains(j, c.want) {
			t.Errorf("%s: outbound lacks %s: %s", c.name, c.want, j)
		}
	}
	if j := outJSON(t, nodes[1]); !strings.Contains(j, `"security":"tls"`) {
		t.Errorf("trojan must default to tls: %s", j)
	}
	if j := outJSON(t, nodes[2]); !strings.Contains(j, `"host":"cdn.example"`) || !strings.Contains(j, `"path":"/ray"`) {
		t.Errorf("vmess ws: %s", j)
	}
}

func TestClash(t *testing.T) {
	y := `# comment
mixed-port: 7890
proxies:
  - name: "DE reality"
    type: vless
    server: de.example
    port: 443
    uuid: u-1
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    client-fingerprint: chrome
    reality-opts:
      public-key: PBK
      short-id: ab
  - {name: WS-VMess, type: vmess, server: vm.example, port: 8443, uuid: u-2, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /v, headers: {Host: cdn.example}}}
  - {name: TJ, type: trojan, server: tj.example, port: 443, password: "p:w", sni: tj.example}
  - name: SS
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-128-gcm
    password: pw
  - {name: HY, type: hysteria2, server: h.example, port: 443, password: x}
proxy-groups:
  - name: auto
    type: url-test
    proxies: [DE reality, TJ]
`
	nodes, err := parseSubscription([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 5 || nodes[4].Proto != "hy2" {
		t.Fatalf("want 5 (4 + hysteria2), got %d", len(nodes))
	}
	if j := outJSON(t, nodes[0]); !strings.Contains(j, `"publicKey":"PBK"`) || !strings.Contains(j, `"flow":"xtls-rprx-vision"`) || !strings.Contains(j, `"serverName":"www.microsoft.com"`) {
		t.Errorf("reality: %s", j)
	}
	if j := outJSON(t, nodes[1]); !strings.Contains(j, `"host":"cdn.example"`) || !strings.Contains(j, `"path":"/v"`) {
		t.Errorf("vmess ws: %s", j)
	}
	if nodes[2].UUID != "p:w" {
		t.Errorf("quoted password: %q", nodes[2].UUID)
	}
	if j := outJSON(t, nodes[3]); !strings.Contains(j, `"method":"aes-128-gcm"`) {
		t.Errorf("ss: %s", j)
	}
}

func TestXrayJSONArray(t *testing.T) {
	j := `[{"remarks":"🇩🇪 Germany","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example","port":443,"users":[{"id":"u","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"publicKey":"K","serverName":"s"}}},{"tag":"direct","protocol":"freedom"}]},
{"remarks":"🇫🇮 Finland","outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"servers":[{"address":"fi.example","port":443,"password":"p"}]}}]},
{"remarks":"🌐 Авто","outbounds":[{"tag":"p1","protocol":"trojan","settings":{"servers":[{"address":"fi.example","port":443,"password":"p"}]}},{"tag":"US only here","protocol":"trojan","settings":{"servers":[{"address":"us.example","port":443,"password":"p"}]}}]}]`
	nodes, err := parseSubscription([]byte(j))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 || nodes[0].Name != "🇩🇪 Germany" || nodes[1].Host != "fi.example" || nodes[2].Name != "US only here" {
		t.Fatalf("nodes: %+v", nodes)
	}
	if o := outJSON(t, nodes[0]); !strings.Contains(o, `"publicKey":"K"`) || !strings.Contains(o, `"tag":"x"`) {
		t.Errorf("raw outbound: %s", o)
	}
}

func TestSingbox(t *testing.T) {
	j := `{"outbounds":[{"type":"vless","tag":"SB DE","server":"de.example","server_port":443,"uuid":"u","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"s","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"K","short_id":"1"}}},
{"type":"vmess","tag":"SB WS","server":"w.example","server_port":80,"uuid":"u2","transport":{"type":"ws","path":"/x","headers":{"Host":"h"}}},
{"type":"selector","tag":"select","outbounds":["SB DE"]},{"type":"direct","tag":"direct"}]}`
	nodes, err := parseSubscription([]byte(j))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("want 2, got %d", len(nodes))
	}
	if o := outJSON(t, nodes[0]); !strings.Contains(o, `"security":"reality"`) || !strings.Contains(o, `"publicKey":"K"`) {
		t.Errorf("sb reality: %s", o)
	}
	if o := outJSON(t, nodes[1]); !strings.Contains(o, `"network":"ws"`) || !strings.Contains(o, `"host":"h"`) {
		t.Errorf("sb ws: %s", o)
	}
}

func TestInlineLinks(t *testing.T) {
	nodes, err := parseSubscription([]byte("  vless://id@a.example:443?security=reality&pbk=K&sid=1&sni=s#A\n\ntrojan://p@b.example:443#B\n"))
	if err != nil || len(nodes) != 2 {
		t.Fatalf("inline: %v %d", err, len(nodes))
	}
}

func TestSingboxConfig(t *testing.T) {
	nodes, err := parseSubscription([]byte(strings.Join([]string{
		"vless://id@a.example:443?security=reality&pbk=K&sid=1&sni=s#A",
		"hysteria2://pw@h.example:443,20000-30000/?sni=h.example&obfs=salamander&obfs-password=op#HY",
		"tuic://u-1:p-1@t.example:8443?congestion_control=cubic&alpn=h3&sni=t.example#TU",
	}, "\n")))
	if err != nil || len(nodes) != 3 {
		t.Fatalf("parse: %v %d", err, len(nodes))
	}
	if nodes[1].Port != 443 || nodes[1].Host != "h.example" {
		t.Fatalf("port hopping: %+v", nodes[1])
	}
	assignSBPorts(nodes)
	sb, k := buildSingboxConfig(nodes)
	if k != 2 {
		t.Fatalf("sb nodes %d", k)
	}
	for _, w := range []string{`"type": "hysteria2"`, `"password": "op"`, `"type": "tuic"`, `"uuid": "u-1"`, `"congestion_control": "cubic"`, `"listen_port": 12001`} {
		if !strings.Contains(string(sb), w) {
			t.Errorf("sing-box config lacks %s:\n%s", w, sb)
		}
	}
	x, err := buildXrayConfig(nodes, 0)
	if err != nil || !strings.Contains(string(x), `"port": 12000`) || !strings.Contains(string(x), `"protocol": "socks"`) {
		t.Errorf("xray hands hy2 to sing-box: %v %s", err, x)
	}
}

func TestYamlFlowHostile(t *testing.T) {
	done := make(chan error, 1)
	go func() { _, err := yamlParse("proxies: [}"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("proxies: [} must be rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parser hangs on proxies: [}")
	}
	_, err := yamlParse("proxies: [{name: TJ, password: TOP_SECRET, broken}]")
	if err != nil && strings.Contains(err.Error(), "TOP_SECRET") {
		t.Fatalf("secret in error: %v", err)
	}
}

func TestPingURL(t *testing.T) {
	for _, u := range []string{"http://x.com/a", "https://127.0.0.1/a", "https://192.168.1.1/a", "https://localhost/a", "https://router.lan/a", ""} {
		if validPingURL(u) == nil {
			t.Errorf("%q must be rejected", u)
		}
	}
	if err := validPingURL("https://hc-ping.com/abc"); err != nil {
		t.Error(err)
	}
}

func TestSubscriptionHardening(t *testing.T) {
	// local/LAN exits and file-reading fields from a foreign subscription are refused / stripped
	links := "vless://u@127.0.0.1:443?security=none#a\nvless://u@192.168.1.5:443#b\nvless://u@172.17.0.1:80#c\nvless://u@ok.example.com:443?security=none#d\n"
	nodes, err := parseSubscription([]byte(links))
	if err != nil || len(nodes) != 1 || nodes[0].Host != "ok.example.com" {
		t.Fatalf("nodes=%v err=%v", nodes, err)
	}
	js := `{"outbounds":[{"protocol":"vless","tag":"x","settings":{"vnext":[{"address":"e.example.com","port":443,"users":[{"id":"u"}]}]},
	"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/etc/passwd"}]},"sockopt":{"dialerProxy":"y"}}}]}`
	ns, err := parseSubscription([]byte(js))
	if err != nil || len(ns) != 1 {
		t.Fatalf("%v %v", ns, err)
	}
	b, _ := json.Marshal(ns[0].Raw)
	if strings.Contains(string(b), "certificateFile") || strings.Contains(string(b), "dialerProxy") || strings.Contains(string(b), "sockopt") {
		t.Fatalf("raw not scrubbed: %s", b)
	}
	if !clashRe.MatchString("port: 1\nproxies:\n - a") || clashRe.MatchString("vless://x#fast proxies: 1") {
		t.Fatal("clash detection")
	}
}

func TestSameOrigin(t *testing.T) {
	mk := func(h map[string]string) *http.Request {
		r := httptest.NewRequest("POST", "http://172.17.0.2:8080/settings", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	if sameOrigin(mk(nil)) || sameOrigin(mk(map[string]string{"Origin": "null"})) || sameOrigin(mk(map[string]string{"Origin": "http://evil.com"})) {
		t.Fatal("foreign/empty origin accepted")
	}
	if !sameOrigin(mk(map[string]string{"Origin": "http://172.17.0.2:8080"})) {
		t.Fatal("same origin rejected")
	}
}

func TestRawAllServersChecked(t *testing.T) {
	js := `{"outbounds":[{"protocol":"trojan","tag":"x","settings":{"servers":[{"address":"a.example.com","port":443,"password":"p"},{"address":"127.0.0.1","port":8080,"password":"p"}]}}]}`
	if ns, err := parseSubscription([]byte(js)); err == nil && len(ns) > 0 {
		t.Fatalf("loopback second server accepted: %v", ns)
	}
}

func TestXhttpDownloadSettingsStripped(t *testing.T) {
	js := `{"outbounds":[{"protocol":"vless","tag":"x","settings":{"vnext":[{"address":"e.example.com","port":443,"users":[{"id":"u"}]}]},
	"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":{"address":"127.0.0.1","port":80}}}}}]}`
	ns, err := parseSubscription([]byte(js))
	if err != nil || len(ns) != 1 {
		t.Fatalf("%v %v", ns, err)
	}
	b, _ := json.Marshal(ns[0].Raw)
	if strings.Contains(string(b), "downloadSettings") || strings.Contains(string(b), "127.0.0.1") {
		t.Fatalf("download endpoint kept: %s", b)
	}
}

func TestScrubRawCaseAndHosts(t *testing.T) {
	v := scrubRaw(map[string]any{"Sockopt": 1, "TlsSettings": map[string]any{"CertificateFile": "/x", "ok": 1}, "DownloadSettings": 2, "ok": 3}).(map[string]any)
	b, _ := json.Marshal(v)
	if strings.Contains(strings.ToLower(string(b)), "sockopt") || strings.Contains(strings.ToLower(string(b)), "certificatefile") || strings.Contains(strings.ToLower(string(b)), "downloadsettings") {
		t.Fatalf("case bypass: %s", b)
	}
	for _, h := range []string{"localhost.", "fe80::1%eth0", "router.lan.", "[::1]", "172.17.0.1"} {
		if !badHost(h) {
			t.Errorf("%q must be bad", h)
		}
	}
	for h, want := range map[string]bool{"172.17.0.2:8080": true, "192.168.88.1:8081": true, "hap:8080": true, "evil.example.com": false, "x.lan": true} {
		if localHost(h) != want {
			t.Errorf("localHost(%q)=%v", h, !want)
		}
	}
}

func TestScrubRawDropsFileWriters(t *testing.T) {
	in := map[string]any{"streamSettings": map[string]any{"tlsSettings": map[string]any{"serverName": "x", "masterKeyLog": "/data/settings.json", "MasterKeyLog": "/x"}}}
	out := scrubRaw(in).(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	for k := range out {
		if strings.EqualFold(k, "masterKeyLog") {
			t.Fatalf("masterKeyLog не удалён: %v", out)
		}
	}
	if out["serverName"] != "x" {
		t.Fatal("обычные поля должны остаться")
	}
}
