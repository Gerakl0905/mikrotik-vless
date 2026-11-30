package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mainSocksPort  = 10800 // hev-socks5-tunnel -> here -> active node
	probeBasePort  = 11000 // probe inbound i -> node i
	xrayConfigPath = "/tmp/xray.json"
)

func outboundFor(tag string, n Node) map[string]any {
	if isSBProto(n.Proto) { // carried by sing-box: Xray hands it over to the local socks inbound
		return map[string]any{"tag": tag, "protocol": "socks",
			"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": n.sbPort}}}}
	}
	if n.Proto == "raw" {
		o := maps.Clone(n.Raw)
		o["tag"] = tag
		return o
	}
	q := n.Params
	get := func(k, def string) string {
		if v := q.Get(k); v != "" {
			return v
		}
		return def
	}
	out := map[string]any{"tag": tag}
	switch n.Proto {
	case "vmess":
		aid, _ := strconv.Atoi(get("aid", "0"))
		out["protocol"] = "vmess"
		out["settings"] = map[string]any{"vnext": []any{map[string]any{"address": n.Host, "port": n.Port,
			"users": []any{map[string]any{"id": n.UUID, "alterId": aid, "security": get("scy", "auto")}}}}}
	case "trojan":
		out["protocol"] = "trojan"
		out["settings"] = map[string]any{"servers": []any{map[string]any{"address": n.Host, "port": n.Port, "password": n.UUID}}}
	case "ss":
		out["protocol"] = "shadowsocks"
		out["settings"] = map[string]any{"servers": []any{map[string]any{"address": n.Host, "port": n.Port,
			"method": q.Get("method"), "password": n.UUID}}}
		return out // plain shadowsocks: no stream settings
	default: // vless
		user := map[string]any{"id": n.UUID, "encryption": get("encryption", "none")}
		if f := q.Get("flow"); f != "" {
			user["flow"] = f
		}
		out["protocol"] = "vless"
		out["settings"] = map[string]any{"vnext": []any{map[string]any{"address": n.Host, "port": n.Port, "users": []any{user}}}}
	}
	out["streamSettings"] = streamFor(n)
	return out
}

func streamFor(n Node) map[string]any {
	q := n.Params
	get := func(k, def string) string {
		if v := q.Get(k); v != "" {
			return v
		}
		return def
	}
	network := get("type", "tcp")
	if network == "raw" {
		network = "tcp"
	}
	stream := map[string]any{"network": network}
	insecure := q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" || q.Get("insecure") == "1"
	switch get("security", "none") {
	case "reality":
		stream["security"] = "reality"
		rs := map[string]any{
			"serverName":  q.Get("sni"),
			"fingerprint": get("fp", "chrome"),
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
		}
		if spx := q.Get("spx"); spx != "" {
			rs["spiderX"] = spx
		}
		if v := q.Get("pqv"); v != "" {
			rs["mldsa65Verify"] = v
		}
		stream["realitySettings"] = rs
	case "tls":
		stream["security"] = "tls"
		sni := get("sni", q.Get("host"))
		if sni == "" {
			sni = n.Host
		}
		ts := map[string]any{"serverName": sni, "fingerprint": get("fp", "chrome")}
		if alpn := q.Get("alpn"); alpn != "" {
			ts["alpn"] = strings.Split(alpn, ",")
		}
		if insecure {
			ts["allowInsecure"] = true
		}
		stream["tlsSettings"] = ts
	}
	switch network {
	case "tcp":
		if q.Get("headerType") == "http" && q.Get("host") != "" {
			stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": map[string]any{
				"path": []string{get("path", "/")}, "headers": map[string]any{"Host": []string{q.Get("host")}}}}}
		}
	case "ws":
		ws := map[string]any{"path": get("path", "/")}
		if h := q.Get("host"); h != "" {
			ws["host"] = h
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{"path": get("path", "/")}
		if h := q.Get("host"); h != "" {
			hu["host"] = h
		}
		stream["httpupgradeSettings"] = hu
	case "grpc", "gun":
		stream["network"] = "grpc"
		gs := map[string]any{"serviceName": q.Get("serviceName")}
		if q.Get("mode") == "multi" {
			gs["multiMode"] = true
		}
		stream["grpcSettings"] = gs
	case "xhttp", "splithttp":
		stream["network"] = "xhttp"
		xs := map[string]any{"path": get("path", "/")}
		if h := q.Get("host"); h != "" {
			xs["host"] = h
		}
		if m := q.Get("mode"); m != "" {
			xs["mode"] = m
		}
		stream["xhttpSettings"] = xs
	}
	return stream
}

func socksInbound(tag string, port int) map[string]any {
	return map[string]any{
		"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks",
		"settings": map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
	}
}

// buildXrayConfig: one probe inbound per node, main inbound routed to the active node.
func buildXrayConfig(nodes []Node, active int) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no nodes")
	}
	inbounds := []any{socksInbound("in-main", mainSocksPort)}
	outbounds := []any{}
	rules := []any{}
	for i, n := range nodes {
		tag := fmt.Sprintf("node-%d", i)
		outbounds = append(outbounds, outboundFor(tag, n))
		in := fmt.Sprintf("probe-%d", i)
		inbounds = append(inbounds, socksInbound(in, probeBasePort+i))
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{in}, "outboundTag": tag})
	}
	if active < 0 || active >= len(nodes) {
		active = 0
	}
	rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"in-main"}, "outboundTag": fmt.Sprintf("node-%d", active)})
	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"})
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": rules},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// Xray runs and supervises the xray process.
type Xray struct {
	bin     string
	crashes int
	mu      sync.Mutex
	cmd     *exec.Cmd
	done    chan struct{}
	state   *State
}

// Apply writes the config, validates it and restarts xray if it changed.
func (x *Xray) Apply(cfg []byte) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	old, _ := os.ReadFile(xrayConfigPath)
	if string(old) == string(cfg) && x.cmd != nil {
		return nil
	}
	tmp := filepath.Join(filepath.Dir(xrayConfigPath), "xray.new.json")
	if err := os.WriteFile(tmp, cfg, 0600); err != nil {
		return err
	}
	if out, err := exec.Command(x.bin, "run", "-test", "-c", tmp).CombinedOutput(); err != nil {
		return fmt.Errorf("xray -test: %v: %s", err, lastLine(string(out)))
	}
	x.crashes = 0
	if err := os.Rename(tmp, xrayConfigPath); err != nil {
		return err
	}
	x.stopLocked()
	return x.startLocked()
}

func (x *Xray) startLocked() error {
	cmd := exec.Command(x.bin, "run", "-c", xrayConfigPath)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	x.cmd = cmd
	done := make(chan struct{})
	x.done = done
	go func(c *exec.Cmd) {
		err := c.Wait()
		close(done)
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.cmd != c { // stopped on purpose
			return
		}
		x.state.event("xray exited: %v, restarting", err)
		x.cmd = nil
		x.crashes++
		wait := time.Duration(x.crashes) * 2 * time.Second
		if wait > time.Minute {
			wait = time.Minute
		}
		x.mu.Unlock()
		time.Sleep(wait)
		x.mu.Lock()
		if x.cmd == nil { // nobody (Apply/stop) restarted it meanwhile
			_ = x.startLocked()
		}
	}(cmd)
	time.Sleep(300 * time.Millisecond)
	return nil
}

func (x *Xray) stopLocked() {
	if x.cmd == nil || x.cmd.Process == nil {
		return
	}
	c, done := x.cmd, x.done
	x.cmd = nil
	_ = c.Process.Signal(os.Interrupt)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = c.Process.Kill()
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
