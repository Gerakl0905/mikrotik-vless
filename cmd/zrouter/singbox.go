package main

// Hysteria2 / TUIC through sing-box — only in the "full" image (sing-box binary present).
// Xray stays the main engine: such a node becomes a socks outbound to a local sing-box inbound,
// and sing-box carries it to the server. Without sing-box these nodes are skipped.

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	singboxBin    = "/usr/local/bin/sing-box"
	singboxConfig = "/tmp/sing-box.json"
	sbPortBase    = 12000
)

func singboxAvailable() bool {
	fi, err := os.Stat(singboxBin)
	return err == nil && !fi.IsDir()
}

func isSBProto(p string) bool { return p == "hy2" || p == "tuic" || p == "sbraw" }

// flavor: what the running image is.
func flavor() string {
	if singboxAvailable() {
		return "full"
	}
	return "lite"
}

func sbOutbound(tag string, n Node) map[string]any {
	if n.Proto == "sbraw" {
		o := maps.Clone(n.Raw)
		o["tag"] = tag
		return o
	}
	q := n.Params
	tls := map[string]any{"enabled": true, "server_name": firstNonEmpty(q.Get("sni"), q.Get("peer"), n.Host)}
	if v := q.Get("insecure"); v == "1" || v == "true" || q.Get("allowInsecure") == "1" || q.Get("allow_insecure") == "1" {
		tls["insecure"] = true
	}
	if a := q.Get("alpn"); a != "" {
		tls["alpn"] = strings.Split(a, ",")
	}
	o := map[string]any{"tag": tag, "server": n.Host, "server_port": n.Port, "tls": tls}
	switch n.Proto {
	case "hy2":
		o["type"] = "hysteria2"
		o["password"] = n.UUID
		if obfs := q.Get("obfs"); obfs != "" && obfs != "none" {
			o["obfs"] = map[string]any{"type": obfs, "password": q.Get("obfs-password")}
		}
		if up, _ := strconv.Atoi(strings.TrimSuffix(q.Get("upmbps"), " Mbps")); up > 0 {
			o["up_mbps"] = up
		}
		if down, _ := strconv.Atoi(strings.TrimSuffix(q.Get("downmbps"), " Mbps")); down > 0 {
			o["down_mbps"] = down
		}
	case "tuic":
		o["type"] = "tuic"
		id, pw, _ := strings.Cut(n.UUID, ":")
		o["uuid"], o["password"] = id, pw
		o["congestion_control"] = firstNonEmpty(q.Get("congestion_control"), "bbr")
		o["udp_relay_mode"] = firstNonEmpty(q.Get("udp_relay_mode"), "native")
		if _, ok := tls["alpn"]; !ok {
			tls["alpn"] = []string{"h3"}
		}
	}
	return o
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// buildSingboxConfig: one socks inbound per sing-box node (127.0.0.1:12000+k) → its outbound.
func buildSingboxConfig(nodes []Node) ([]byte, int) {
	var ins, outs, rules []any
	k := 0
	for _, n := range nodes {
		if !isSBProto(n.Proto) {
			continue
		}
		in, out := fmt.Sprintf("in-%d", k), fmt.Sprintf("out-%d", k)
		ins = append(ins, map[string]any{"type": "socks", "tag": in, "listen": "127.0.0.1", "listen_port": sbPortBase + k})
		outs = append(outs, sbOutbound(out, n))
		rules = append(rules, map[string]any{"inbound": []string{in}, "outbound": out})
		k++
	}
	if k == 0 {
		return nil, 0
	}
	outs = append(outs, map[string]any{"type": "direct", "tag": "direct"})
	cfg := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  ins,
		"outbounds": outs,
		"route":     map[string]any{"rules": rules, "final": "direct"},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return b, k
}

// assignSBPorts numbers sing-box nodes in order (the Xray side uses the same numbers).
func assignSBPorts(nodes []Node) {
	k := 0
	for i := range nodes {
		if isSBProto(nodes[i].Proto) {
			nodes[i].sbPort = sbPortBase + k
			k++
		}
	}
}

// SingBox supervises the sing-box process (only when there are such nodes).
type SingBox struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	conf    string
	crashes int
	done    chan struct{}
	state   *State
}

func (sb *SingBox) Apply(cfg []byte) error {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if string(cfg) == sb.conf && (sb.cmd != nil || cfg == nil) {
		return nil
	}
	if cfg == nil {
		sb.stopLocked()
		sb.conf = ""
		return nil
	}
	// validate the replacement first: a bad config must not stop the working process
	tmp := singboxConfig + ".new"
	if err := writeFileAtomic(tmp, cfg); err != nil {
		return err
	}
	if out, err := exec.Command(singboxBin, "check", "-c", tmp).CombinedOutput(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("sing-box check: %v: %s", err, lastLine(string(out)))
	}
	sb.stopLocked()
	if err := os.Rename(tmp, singboxConfig); err != nil {
		return err
	}
	sb.conf = string(cfg)
	sb.crashes = 0
	return sb.startLocked()
}

func (sb *SingBox) startLocked() error {
	cmd := exec.Command(singboxBin, "run", "-c", singboxConfig)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	sb.cmd = cmd
	done := make(chan struct{})
	sb.done = done
	go func(c *exec.Cmd) {
		err := c.Wait()
		close(done)
		sb.mu.Lock()
		defer sb.mu.Unlock()
		if sb.cmd != c {
			return
		}
		sb.state.event("sing-box exited: %v, restarting", err)
		sb.cmd = nil
		sb.crashes++
		wait := time.Duration(sb.crashes) * 2 * time.Second
		if wait > time.Minute {
			wait = time.Minute
		}
		sb.mu.Unlock()
		time.Sleep(wait)
		sb.mu.Lock()
		if sb.cmd == nil && sb.conf != "" {
			_ = sb.startLocked()
		}
	}(cmd)
	time.Sleep(300 * time.Millisecond)
	return nil
}

func (sb *SingBox) stopLocked() {
	if sb.cmd == nil || sb.cmd.Process == nil {
		return
	}
	c := sb.cmd
	sb.cmd = nil
	_ = c.Process.Signal(os.Interrupt)
	select {
	case <-sb.done:
	case <-time.After(3 * time.Second):
		_ = c.Process.Kill()
		<-sb.done
	}
}
