package main

// DNS guard (habr.com/ru/articles/1102130 approach, logic in the container):
//   - the router resolves everything through one DoH server (use-doh-server, verify-doh-cert=yes);
//   - candidates in priority order: the zr-doh forwarder's server (ours, if present), Cloudflare, Google;
//   - every DNS_CHECK_EVERY: probe candidates directly (DoH wire format, real TLS) on test domains and check
//     the answers are USABLE (not empty / 0.0.0.0 / private / known ISP stubs), and check the router itself
//     still resolves through the active server;
//   - 2 failures in a row → switch to the next healthy candidate, verify after switching, roll back if it fails;
//     a higher-priority candidate healthy 2 times in a row → switch back;
//   - nothing works → plain DNS (router "servers") + ALERT, back to DoH when one recovers.
// It also pins DoH host names in /ip dns static (no chicken-and-egg), redirects LAN DNS to the router
// and blocks DNS-over-TLS (853) so devices fall back to the router.

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var dnsTestDomains = []string{"youtube.com", "discord.com", "telegram.org"}

// Known ISP block-page / stub addresses (answers pointing here are treated as poisoned).
var stubNets = []string{"0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
	"169.254.0.0/16", "195.208.4.0/24", "62.33.207.0/24", "95.167.13.0/24", "212.48.193.0/24", "92.101.255.0/24",
	"185.76.180.0/24", "78.29.1.0/24", "8.6.112.0/24", "8.47.69.0/24"}

var stubIPNets = func() (out []*net.IPNet) {
	for _, s := range stubNets {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return
}()

var defaultDoH = []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"}

// pins: well-known DoH hosts → their anycast addresses (so the router can reach them without DNS).
var dohPins = map[string][]string{
	"cloudflare-dns.com": {"1.1.1.1", "1.0.0.1"},
	"dns.google":         {"8.8.8.8", "8.8.4.4"},
}

type DNSGuard struct {
	mu        sync.Mutex
	cands     []string // DoH URLs in priority order
	active    int      // index in cands, -1 = plain DNS
	fails     int      // consecutive failures of the active one
	betterOK  map[int]int
	lastCheck time.Time
	status    string
	health    []string // per candidate: "ок" or error
}

type DoHView struct {
	Idx         int
	Host, Short string
	Health      string
	OK, Active  bool
}

// list for the DNS tab; the URL path is hidden (our DoH path is a secret).
func (g *DNSGuard) list() []DoHView {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []DoHView
	for i, u := range g.cands {
		v := DoHView{Idx: i, Host: hostOf(u), Short: shortDoH(u), Active: i == g.active}
		if i < len(g.health) {
			v.Health, v.OK = g.health[i], g.health[i] == "ок"
		}
		out = append(out, v)
	}
	return out
}

func shortDoH(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	if p.Path == "/dns-query" || p.Path == "" {
		return p.Host + p.Path
	}
	return p.Host + "/…"
}

var dnsNow = make(chan struct{}, 1)

func kickDNS() {
	select {
	case dnsNow <- struct{}{}:
	default:
	}
}

type DNSStatus struct {
	Active string `json:"active"`
	State  string `json:"state"`
}

func (g *DNSGuard) view() DNSStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := "обычный DNS (без шифрования)"
	if g.active >= 0 && g.active < len(g.cands) {
		a = hostOf(g.cands[g.active])
	}
	return DNSStatus{Active: a, State: g.status}
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Hostname()
}

func dnsQuery(name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], uint16(rand.Intn(65535)))
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return b
}

// parseA returns IPv4 answers of a DNS response.
func parseA(m []byte) ([]net.IP, error) {
	if len(m) < 12 {
		return nil, fmt.Errorf("short answer")
	}
	if m[2]&0x80 == 0 {
		return nil, fmt.Errorf("not a response")
	}
	if rc := m[3] & 0x0f; rc != 0 {
		return nil, fmt.Errorf("rcode %d", rc)
	}
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	skipName := func() error {
		for off < len(m) {
			l := int(m[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xc0 == 0xc0 {
				off += 2
				return nil
			}
			off += l + 1
		}
		return fmt.Errorf("bad name")
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		off += 4
		if off > len(m) {
			return nil, fmt.Errorf("short question")
		}
	}
	var ips []net.IP
	for i := 0; i < an && off < len(m); i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+10 > len(m) {
			break
		}
		t := binary.BigEndian.Uint16(m[off:])
		rdl := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdl > len(m) {
			break
		}
		if t == 1 && rdl == 4 {
			ips = append(ips, net.IP(append([]byte(nil), m[off:off+4]...)))
		}
		off += rdl
	}
	return ips, nil
}

func usable(ips []net.IP) error {
	if len(ips) == 0 {
		return fmt.Errorf("пустой ответ")
	}
	for _, ip := range ips {
		for _, n := range stubIPNets {
			if n.Contains(ip) {
				return fmt.Errorf("заглушка %s", ip)
			}
		}
	}
	return nil
}

// probeDoH asks the DoH server directly (from the container, real TLS check) about the test domains.
func probeDoH(u string) error {
	host := hostOf(u)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: host}, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if pins := dohPins[host]; len(pins) > 0 {
				_, port, _ := net.SplitHostPort(addr)
				var err error
				for _, ip := range pins {
					var c net.Conn
					if c, err = dialer.DialContext(ctx, network, net.JoinHostPort(ip, port)); err == nil {
						return c, nil
					}
				}
				return nil, err
			}
			return dialer.DialContext(ctx, network, addr)
		}}
	c := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	for _, d := range dnsTestDomains {
		q := base64.RawURLEncoding.EncodeToString(dnsQuery(d, 1))
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		req, _ := http.NewRequest("GET", u+sep+"dns="+q, nil)
		req.Header.Set("Accept", "application/dns-message")
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		ips, err := parseA(b)
		if err != nil {
			return fmt.Errorf("%s: %v", d, err)
		}
		if err := usable(ips); err != nil {
			return fmt.Errorf("%s: %v", d, err)
		}
	}
	return nil
}

// probeRouter checks that the router's resolver answers usable addresses right now.
func probeRouter(rosHost string) error {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "udp", net.JoinHostPort(rosHost, "53"))
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, d := range dnsTestDomains {
		addrs, err := r.LookupIP(ctx, "ip4", d)
		if err != nil {
			return fmt.Errorf("%s: %v", d, err)
		}
		if err := usable(addrs); err != nil {
			return fmt.Errorf("%s: %v", d, err)
		}
	}
	return nil
}

func rosHostOf(c Config) string {
	u, err := url.Parse(c.RosURL)
	if err != nil {
		return "172.17.0.1"
	}
	return u.Hostname()
}

// candidates: our forwarder's DoH first (if the router has zr-doh), then public ones.
func dohCandidates(c Config, ros *Ros, set *Settings) []string {
	if set != nil {
		if o := set.get().DoHOrder; len(o) > 0 {
			return o
		}
	}
	return defaultCandidates(c, ros)
}

// defaultCandidates: our forwarder's DoH (if the router has zr-doh), then the public ones.
func defaultCandidates(c Config, ros *Ros) []string {
	var out []string
	if fw, err := ros.list("/ip/dns/forwarders", map[string][]string{"name": {"zr-doh"}}); err == nil {
		for _, f := range fw {
			for _, u := range strings.Split(f["doh-servers"], ",") {
				if u = strings.TrimSpace(u); u != "" {
					out = append(out, u)
				}
			}
		}
	}
	for _, u := range c.DoHServers {
		dup := false
		for _, o := range out {
			dup = dup || o == u
		}
		if !dup {
			out = append(out, u)
		}
	}
	return out
}

func (g *DNSGuard) apply(st *State, ros *Ros, idx int) error {
	set := map[string]string{"use-doh-server": "", "verify-doh-cert": "yes"}
	if idx >= 0 {
		set["use-doh-server"] = g.cands[idx]
	}
	if err := ros.do("POST", "/ip/dns/set", set, nil); err != nil {
		return err
	}
	_ = ros.do("POST", "/ip/dns/cache/flush", map[string]string{}, nil)
	return nil
}

// ensurePins keeps static A records for DoH host names and the LAN DNS redirect / DoT block.
func ensureDNSPlumbing(st *State, ros *Ros, cands []string) error {
	statics, err := ros.list("/ip/dns/static", nil)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, it := range statics {
		if it["comment"] == "zr:doh-pin" {
			have[strings.ToLower(it["name"])+"|"+it["address"]] = true
		}
	}
	for _, u := range cands {
		h := hostOf(u)
		ips := dohPins[h]
		if len(ips) == 0 {
			for _, a := range dohLookup(h) {
				ips = append(ips, a.String())
			}
		}
		for _, ip := range ips {
			if !have[h+"|"+ip] {
				if err := ros.add("/ip/dns/static", map[string]string{"name": h, "address": ip, "type": "A", "comment": "zr:doh-pin"}); err != nil {
					return fmt.Errorf("pin %s: %v", h, err)
				}
			}
		}
	}
	// bigger cache (default 2 MiB fills up and evicts the VPN address-list entries)
	if cfg, err := ros.obj("/ip/dns"); err == nil {
		// keep resolved VPN addresses in the lists longer than the DNS TTL: browsers and apps cache
		// answers and reuse connections, otherwise they go direct after the entry expired
		if et := cfg["address-list-extra-time"]; et == "0s" || et == "" || et == "00:00:00" {
			if err := ros.do("POST", "/ip/dns/set", map[string]string{"address-list-extra-time": "1d"}, nil); err != nil {
				st.event("DNS: address-list-extra-time: %v", err)
			}
		}
		cs := cfg["cache-size"]
		n := -1
		switch {
		case strings.HasSuffix(cs, "MiB"):
			if v, err := strconv.Atoi(strings.TrimSuffix(cs, "MiB")); err == nil {
				n = v * 1024
			}
		case strings.HasSuffix(cs, "KiB"):
			n, _ = strconv.Atoi(strings.TrimSuffix(cs, "KiB"))
		default:
			n, _ = strconv.Atoi(cs) // REST gives plain KiB
		}
		if n > 0 && n < 8192 {
			if err := ros.do("POST", "/ip/dns/set", map[string]string{"cache-size": "8192KiB"}, nil); err != nil {
				st.event("DNS: cache-size: %v", err)
			}
		}
	}
	// LAN DNS → router; DoT blocked
	nat, err := ros.list("/ip/firewall/nat", nil)
	if err != nil {
		return err
	}
	hasNat := map[string]bool{}
	for _, r := range nat {
		hasNat[r["comment"]] = true
	}
	for _, p := range []string{"udp", "tcp"} {
		cm := "zr: dns to router " + p
		if !hasNat[cm] {
			if err := ros.add("/ip/firewall/nat", map[string]string{"chain": "dstnat", "action": "redirect", "to-ports": "53",
				"protocol": p, "dst-port": "53", "in-interface-list": st.cfg.LanList, "comment": cm}); err != nil {
				return fmt.Errorf("dns redirect: %v", err)
			}
		}
	}
	flt, err := ros.list("/ip/firewall/filter", nil)
	if err != nil {
		return err
	}
	hasF, hasIn, dropID := false, false, ""
	for _, r := range flt {
		hasF = hasF || r["comment"] == "zr: block DoT"
		hasIn = hasIn || r["comment"] == "zr: container dns"
		if dropID == "" && r["chain"] == "input" && (r["action"] == "drop" || r["action"] == "reject") && boolish(r["disabled"]) != "true" && r["dynamic"] != "true" {
			dropID = r[".id"]
		}
	}
	// the container must be able to ask the router's resolver (health check)
	if !hasIn {
		src := "172.17.0.2"
		if c, err := net.Dial("udp", net.JoinHostPort(rosHostOf(st.cfg), "53")); err == nil {
			src = c.LocalAddr().(*net.UDPAddr).IP.String()
			c.Close()
		}
		for _, p := range []string{"udp", "tcp"} {
			rule := map[string]string{"chain": "input", "action": "accept", "protocol": p, "dst-port": "53",
				"src-address": src, "comment": "zr: container dns"}
			if dropID != "" {
				rule["place-before"] = dropID
			}
			if err := ros.add("/ip/firewall/filter", rule); err != nil {
				return fmt.Errorf("container dns rule: %v", err)
			}
		}
	}
	if !hasF {
		if err := ros.add("/ip/firewall/filter", map[string]string{"chain": "forward", "action": "reject", "reject-with": "tcp-reset",
			"protocol": "tcp", "dst-port": "853", "in-interface-list": st.cfg.LanList, "comment": "zr: block DoT"}); err != nil {
			return fmt.Errorf("block DoT: %v", err)
		}
	}
	return nil
}

func dnsGuardLoop(st *State, ros *Ros) {
	g := st.dns
	time.Sleep(40 * time.Second)
	host := rosHostOf(st.cfg)
	for {
		cands := dohCandidates(st.cfg, ros, st.set)
		if err := ensureDNSPlumbing(st, ros, cands); err != nil {
			st.event("DNS: настройка роутера: %v", err)
		}
		// current router setting
		cur := -1
		if cfg, err := ros.obj("/ip/dns"); err == nil {
			for i, u := range cands {
				if cfg["use-doh-server"] == u {
					cur = i
				}
			}
		}
		g.mu.Lock()
		g.cands = cands
		if g.betterOK == nil {
			g.betterOK = map[int]int{}
		}
		g.active = cur
		g.mu.Unlock()

		health := make([]error, len(cands))
		for i, u := range cands {
			health[i] = probeDoH(u)
		}
		routerErr := probeRouter(host)

		g.mu.Lock()
		switchTo := -2 // -2 = keep
		if cur >= 0 && (health[cur] != nil || routerErr != nil) {
			g.fails++
		} else if cur >= 0 {
			g.fails = 0
		}
		for i := range cands { // candidates that failed on the router recover slowly (−5 → 0)
			if g.betterOK[i] < 0 {
				g.betterOK[i]++
			}
		}
		if cur < 0 || g.fails >= 2 {
			for i := range cands {
				if health[i] == nil && i != cur && g.betterOK[i] >= 0 {
					switchTo = i
					break
				}
			}
			if switchTo == -2 && cur >= 0 && g.fails >= 2 {
				switchTo = -1 // nothing healthy → plain DNS
			}
		} else {
			// a better candidate healthy twice in a row → go back to it
			for i := 0; i < cur; i++ {
				if g.betterOK[i] < 0 {
					continue
				}
				if health[i] == nil {
					g.betterOK[i]++
					if g.betterOK[i] >= 2 {
						switchTo = i
						break
					}
				} else {
					g.betterOK[i] = 0
				}
			}
		}
		g.mu.Unlock()

		if switchTo != -2 && !(switchTo == -1 && cur == -1) {
			prev := "обычный DNS"
			if cur >= 0 {
				prev = hostOf(cands[cur])
			}
			if err := g.apply(st, ros, switchTo); err != nil {
				st.event("DNS: не смог переключить: %v", err)
			} else {
				var verr error
				for try := 0; try < 3; try++ {
					time.Sleep(4 * time.Second)
					if verr = probeRouter(host); verr == nil {
						break
					}
				}
				if verr != nil && switchTo >= 0 {
					// verify failed (e.g. router cannot validate the certificate) → roll back
					_ = g.apply(st, ros, cur)
					st.event("DNS: %s не заработал на роутере (%v), остаюсь на %s", hostOf(cands[switchTo]), verr, prev)
					g.mu.Lock()
					g.betterOK[switchTo] = -5 // don't retry it for a few rounds
					g.mu.Unlock()
				} else {
					g.mu.Lock()
					g.active, g.fails = switchTo, 0
					for k, v := range g.betterOK {
						if v > 0 {
							delete(g.betterOK, k)
						}
					}
					g.mu.Unlock()
					if switchTo < 0 {
						st.event("ALERT: DNS: все DoH-серверы недоступны — работаю через обычный DNS без шифрования")
					} else {
						st.event("DNS: %s → %s", prev, hostOf(cands[switchTo]))
					}
				}
			}
		}
		g.mu.Lock()
		g.lastCheck = time.Now()
		var parts []string
		for i, u := range cands {
			s := "ок"
			if health[i] != nil {
				s = shortErr(health[i])
			}
			parts = append(parts, hostOf(u)+": "+s)
		}
		if routerErr != nil {
			parts = append(parts, "роутер: "+shortErr(routerErr))
		}
		g.status = strings.Join(parts, " · ")
		g.health = nil
		for i := range cands {
			h := "ок"
			if health[i] != nil {
				h = shortErr(health[i])
			}
			g.health = append(g.health, h)
		}
		g.mu.Unlock()
		select {
		case <-time.After(st.cfg.DNSCheckEvery):
		case <-dnsNow:
		}
	}
}

// dohLookup resolves a host name through Cloudflare DoH by IP (works even when the router's DNS is broken).
func dohLookup(host string) []net.IP {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "cloudflare-dns.com"}, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			return dialer.DialContext(ctx, network, net.JoinHostPort("1.1.1.1", port))
		}}
	c := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	q := base64.RawURLEncoding.EncodeToString(dnsQuery(host, 1))
	req, _ := http.NewRequest("GET", "https://cloudflare-dns.com/dns-query?dns="+q, nil)
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.Do(req)
	if err != nil {
		if addrs, err2 := net.LookupIP(host); err2 == nil {
			var v4 []net.IP
			for _, a := range addrs {
				if a.To4() != nil {
					v4 = append(v4, a)
				}
			}
			return v4
		}
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	ips, _ := parseA(b)
	return ips
}

// resetHistory: after the DoH order changed, indexes mean other servers — forget per-index state.
func (g *DNSGuard) resetHistory() {
	g.mu.Lock()
	g.betterOK = map[int]int{}
	g.fails = 0
	g.mu.Unlock()
}
