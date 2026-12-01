package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Node is one server from the subscription.
type Node struct {
	Proto  string // vless | vmess | trojan | ss | raw (Xray JSON outbound kept as is)
	Name   string
	UUID   string // id or password
	Host   string
	Port   int
	Params url.Values     // share-link style parameters
	Raw    map[string]any // Proto == "raw" (Xray outbound) or "sbraw" (sing-box outbound)
	sbPort int            // local sing-box socks port for hy2/tuic/sbraw (set before building configs)
}

func (n Node) key() string  { return fmt.Sprintf("%s@%s:%d", n.Name, n.Host, n.Port) }
func (n Node) addr() string { return fmt.Sprintf("%s:%d", n.Host, n.Port) }

// conf: everything that ends up in the Xray outbound (UUID, Reality keys, SNI, transport…).
func (n Node) conf() string {
	raw := ""
	if n.Raw != nil {
		b, _ := json.Marshal(n.Raw)
		raw = string(b)
	}
	return n.Proto + "|" + n.key() + "|" + n.UUID + "|" + n.Params.Encode() + "|" + raw
}

// isInlineLinks: instead of a subscription URL the user pasted the server links themselves.
func isInlineLinks(s string) bool {
	s = strings.TrimSpace(s)
	return isShareLink(s) || strings.Contains(s, "\n")
}

const uaHapp = "Happ/3.0.0"

func uaFor(mode string) string {
	switch strings.TrimSpace(mode) {
	case "", "happ":
		return uaHapp
	case "router":
		return "mikrotik-vless"
	}
	return strings.TrimSpace(mode)
}

func fetchSubscription(c Config, client *http.Client) ([]byte, error) {
	if isInlineLinks(c.SubURL) {
		return []byte(c.SubURL), nil
	}
	if c.SubUA == "" {
		c.SubUA = uaHapp
	}
	req, err := http.NewRequest("GET", strings.TrimSpace(c.SubURL), nil)
	if err != nil {
		return nil, err
	}
	if err := internalHost(req.URL.Hostname()); err != nil {
		return nil, err
	}
	cc := *client
	base := http.DefaultTransport.(*http.Transport)
	if client.Transport != nil {
		var ok bool
		base, ok = client.Transport.(*http.Transport)
		if !ok {
			return nil, errors.New("неподдерживаемый транспорт подписки")
		}
	}
	cc.Transport = subscriptionTransport{base}
	prev := cc.CheckRedirect
	cc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if err := internalHost(r.URL.Hostname()); err != nil {
			return err
		}
		if prev != nil {
			return prev(r, via)
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	client = &cc
	req.Header.Set("User-Agent", c.SubUA)
	req.Header.Set("x-hwid", c.SubHWID)
	req.Header.Set("x-device-os", "Linux")
	req.Header.Set("x-device-model", "MikroTik mikrotik-vless")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

// subscriptionTransport проверяет адрес каждого соединения, в том числе после редиректа.
// Отдельный транспорт не использует соединения, открытые клиентом без проверки.
type subscriptionTransport struct {
	base *http.Transport
}

func (s subscriptionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr := s.base.Clone()
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	var proxyURL *url.URL
	if tr.Proxy != nil {
		var err error
		proxyURL, err = tr.Proxy(req)
		if err != nil {
			return nil, err
		}
	}
	tr.Proxy = http.ProxyURL(proxyURL)
	// только HTTP/1.1: транспорт одноразовый, пул HTTP/2 после ответа не закрывался бы
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if proxyURL == nil || (proxyURL.Scheme != "socks5" && proxyURL.Scheme != "socks5h") {
		// Control получает уже разрешённый IP и проверяет его до connect (как для ping URL).
		// Для прочих прокси (не SOCKS5) остаётся закрытым по умолчанию.
		tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, Control: subscriptionControl}).DialContext
		tr.DialTLS = nil
		tr.DialTLSContext = nil
	}
	// Через SOCKS5 к узлу имя разрешает и соединение открывает сам узел в своей сети, а не роутер:
	// локально имя не резолвим (иначе подменённый DNS ломает запасной путь), литералы и редиректы проверяет internalHost.
	return tr.RoundTrip(req)
}

func subscriptionControl(_, addr string, _ syscall.RawConn) error {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	h, _, _ = strings.Cut(h, "%")
	ip := net.ParseIP(h)
	if ip == nil {
		return errors.New("не удалось определить IP адреса подписки")
	}
	return internalHost(ip.String())
}

// parseVless is kept for tests and old callers.
func parseVless(link string) (Node, error) { return parseURLNode(link, "vless") }

// orderNodes keeps only nodes matching the priority list, in that order.
// A pattern matches if the node name equals it or ends with it after the flag emoji
// (names look like "🇩🇪 Demo Германия 2"). Exact match on the tail wins over substring.
func orderNodes(all []Node, priority []string) []Node {
	if len(priority) == 0 {
		return all
	}
	used := map[int]bool{}
	var out []Node
	for _, p := range priority {
		p = strings.TrimSpace(p)
		best := -1
		if hostPortRe.MatchString(p) { // "1.2.3.4:2443" or ":2450" — ASCII-only, safe for RouterOS envs
			for i, n := range all {
				hp := fmt.Sprintf("%s:%d", n.Host, n.Port)
				if !used[i] && (hp == p || (strings.HasPrefix(p, ":") && strings.HasSuffix(hp, p))) {
					best = i
					break
				}
			}
			if best >= 0 {
				used[best] = true
				out = append(out, all[best])
			}
			continue
		}
		p = normName(p)
		for i, n := range all {
			if used[i] {
				continue
			}
			name := normName(n.Name)
			if strings.HasSuffix(name, " "+p) || name == p {
				best = i
				break
			}
		}
		if best < 0 {
			for i, n := range all {
				if !used[i] && strings.Contains(normName(n.Name), p) {
					best = i
					break
				}
			}
		}
		if best >= 0 {
			used[best] = true
			out = append(out, all[best])
		}
	}
	return out
}

// subConfig: the current subscription settings (the page can change URL and User-Agent at any time).
func (st *State) subConfig() Config {
	st.mu.Lock()
	c := st.cfg
	st.mu.Unlock()
	if c.SubUA == "" && st.set != nil {
		c.SubUA = uaFor(st.set.get().SubUA)
	}
	return c
}

func subLoop(st *State, c0 Config) {
	client := &http.Client{Timeout: 30 * time.Second}
	fails := 0
	for {
		c := st.subConfig()
		body, err := fetchSubscription(c, client)
		if err != nil {
			// subscription host is in RU (MSK), but try through the tunnel too
			if px := st.mainProxyClient(30 * time.Second); px != nil {
				body, err = fetchSubscription(c, px)
			}
		}
		if err == nil {
			var nodes []Node
			nodes, err = parseSubscription(body)
			if err == nil {
				var skipped int
				nodes, skipped = dropUnsupported(nodes)
				st.mu.Lock()
				first := skipped > 0 && st.sbSkipped == 0
				st.sbSkipped = skipped
				st.mu.Unlock()
				if first {
					st.event("в подписке %d серверов Hysteria2/TUIC — для них нужен полный образ (Настройки → «Hysteria2 и TUIC»)", skipped)
				}
				if len(nodes) == 0 {
					err = fmt.Errorf("в подписке только Hysteria2/TUIC — включи полный образ в настройках")
				}
			}
			if err == nil {
				ordered := orderNodes(nodes, st.priority())
				if st.pageOrder() {
					ordered = appendMissing(ordered, nodes)
				}
				st.mu.Lock()
				st.allNodes = append([]Node(nil), ordered...)
				st.mu.Unlock()
				ordered = st.dropDisabled(ordered)
				if len(ordered) == 0 {
					err = fmt.Errorf("NODE_PRIORITY matched none of %d nodes", len(nodes))
				} else {
					st.setNodes(ordered)
				}
			}
		}
		wait := c0.SubEvery
		if err != nil {
			st.event("subscription: %v", err)
			st.mu.Lock()
			empty := len(st.nodes) == 0
			st.mu.Unlock()
			if empty { // e.g. the internet came up after the container: retry soon, not in hours
				if fails++; fails < 10 {
					wait = time.Duration(fails) * 30 * time.Second
				} else {
					wait = 5 * time.Minute
				}
			}
		} else {
			fails = 0
		}
		select {
		case <-time.After(wait):
		case <-subNow:
		}
	}
}

// normName drops flag emoji / variation selectors and collapses spaces:
// "🇷🇺 Demo Москва → 🇩🇪 Германия 2" -> "Demo Москва → Германия 2".
func normName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 0x1F1E6 && r <= 0x1F1FF) || r == 0xFE0F || r == 0x200D {
			continue
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

var hostPortRe = regexp.MustCompile(`^[A-Za-z0-9.-]*:[0-9]+$`)

// appendMissing: nodes of the subscription that the saved order does not mention go to the end.
func appendMissing(ordered, all []Node) []Node {
	seen := map[string]bool{}
	for _, n := range ordered {
		seen[n.addr()] = true
	}
	for _, n := range all {
		if !seen[n.addr()] {
			ordered = append(ordered, n)
			seen[n.addr()] = true
		}
	}
	return ordered
}

// internalHost: ссылка подписки (и её перенаправления) не должна вести на сам контейнер или loopback.
func internalHost(h string) error {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	// зона IPv6 (fe80::1%eth0) не меняет принадлежность адреса к запрещённой сети
	h, _, _ = strings.Cut(h, "%")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return errors.New("адрес подписки указывает на этот же контейнер")
	}
	if ip := net.ParseIP(h); ip != nil {
		if blockedIP(ip) {
			return errors.New("адрес подписки указывает на этот же контейнер или роутер")
		}
	}
	return nil
}

// blockedIP: loopback, сеть 0.0.0.0/8, multicast/broadcast, link-local и сеть контейнера (172.17.0.1 — REST роутера,
// 172.17.0.2 — сам контейнер), в том числе в виде IPv4-совместимых/NAT64-адресов; остальная локальная сеть разрешена:
// подписка может лежать на домашнем сервере.
func blockedIP(ip net.IP) bool {
	if v4 := embeddedV4(ip); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || containerNet.Contains(ip) {
		return true
	}
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || v4.Equal(net.IPv4bcast)) {
		return true
	}
	return false
}

// embeddedV4 достаёт IPv4 из ::a.b.c.d и 64:ff9b::/96 (иначе nil).
func embeddedV4(ip net.IP) net.IP {
	if ip.To4() != nil || len(ip) != net.IPv6len {
		return nil
	}
	zero := true
	for _, b := range ip[:12] {
		if b != 0 {
			zero = false
			break
		}
	}
	nat64 := ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b
	if nat64 {
		for _, b := range ip[4:12] {
			if b != 0 {
				nat64 = false
				break
			}
		}
	}
	if zero || nat64 {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	return nil
}

var _, containerNet, _ = net.ParseCIDR("172.17.0.0/24")
