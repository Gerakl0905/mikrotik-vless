package main

// Any subscription: share links (vless, vmess, trojan, ss — plain or base64 list), Clash/Mihomo YAML,
// Xray JSON (one config or Remnawave's array of configs) and sing-box JSON. Everything becomes a Node;
// share-link style parameters (type, security, sni, fp, pbk, sid, flow, path, host, serviceName…) are
// the common form, Xray JSON outbounds are kept as they are (Raw).

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var clashRe = regexp.MustCompile(`(?m)^proxies:`)

// maxNodes: more would only exhaust memory/ports (probe ports are 11000+i, sing-box 12000+k).
const maxNodes = 300

// badHost: a subscription must not point exits at the router, the container itself or the LAN.
func badHost(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	h, _, _ = strings.Cut(h, "%") // IPv6 zone
	if h == "localhost" || strings.HasPrefix(h, "/") || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") ||
		strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".home.arpa") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast())
}

// scrubRaw removes fields of a foreign outbound that read local files or reroute the connection.
var rawDeny = map[string]bool{"certificates": true, "certificatefile": true, "keyfile": true, "certificate_path": true,
	"key_path": true, "dialerproxy": true, "sockopt": true, "proxysettings": true, "detour": true,
	"downloadsettings": true, "bind_interface": true, "routing_mark": true, "interface": true, "fwmark": true,
	"sendthrough": true, "inet4_bind_address": true, "inet6_bind_address": true, "domain_resolver": true,
	// поля, из-за которых Xray/sing-box пишут или читают файлы контейнера (например, masterKeyLog дописывает ключи TLS в указанный путь)
	"masterkeylog": true, "domainresolver": true, "key_log_path": true, "keylogpath": true, "config_path": true}

func scrubRaw(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			if !rawDeny[strings.ToLower(k)] { // Go JSON (Xray, sing-box) matches field names case-insensitively
				out[k] = scrubRaw(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = scrubRaw(e)
		}
		return out
	}
	return v
}

var supportedSchemes = []string{"vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://"}

func isShareLink(s string) bool {
	for _, p := range supportedSchemes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func b64decode(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(s); err == nil {
			return string(dec), true
		}
	}
	return "", false
}

// parseSubscription detects the format and returns usable nodes.
func parseSubscription(body []byte) ([]Node, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	var nodes []Node
	var err error
	switch {
	case strings.HasPrefix(text, "{") || strings.HasPrefix(text, "["):
		nodes, err = parseJSONConfigs(text)
	case clashRe.MatchString(text):
		nodes, err = parseClash(text)
	default:
		if !strings.Contains(text, "://") {
			if dec, ok := b64decode(strings.Join(strings.Fields(text), "")); ok {
				text = dec
			}
		}
		nodes = parseLinks(text)
	}
	if err != nil {
		return nil, err
	}
	var out []Node
	seen := map[string]bool{}
	for _, n := range nodes {
		if n.Host == "" || badHost(n.Host) || n.Port <= 1 || n.Port > 65535 { // Remnawave stub "App not supported"
			continue
		}
		if seen[n.conf()] {
			continue
		}
		seen[n.conf()] = true
		out = append(out, n)
		if len(out) >= maxNodes {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("в подписке нет поддерживаемых серверов (VLESS, VMess, Trojan, Shadowsocks)")
	}
	return out, nil
}

func parseLinks(text string) []Node {
	var nodes []Node
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		var n Node
		var err error
		switch {
		case strings.HasPrefix(line, "vless://"):
			n, err = parseURLNode(line, "vless")
		case strings.HasPrefix(line, "trojan://"):
			n, err = parseURLNode(line, "trojan")
			if err == nil && n.Params.Get("security") == "" {
				n.Params.Set("security", "tls")
			}
		case strings.HasPrefix(line, "vmess://"):
			n, err = parseVmess(line)
		case strings.HasPrefix(line, "ss://"):
			n, err = parseSS(line)
		case strings.HasPrefix(line, "hysteria2://"), strings.HasPrefix(line, "hy2://"):
			n, err = parseHy2(line)
		case strings.HasPrefix(line, "tuic://"):
			n, err = parseTuic(line)
		default:
			continue
		}
		if err == nil {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

func parseURLNode(link, proto string) (Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return Node{}, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Node{}, err
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	id := u.User.Username()
	if p, ok := u.User.Password(); ok && proto == "trojan" { // trojan://user:pass@ is rare but exists
		id = id + ":" + p
	}
	return Node{Proto: proto, Name: strings.TrimSpace(name), UUID: id, Host: u.Hostname(), Port: port, Params: u.Query()}, nil
}

func parseVmess(link string) (Node, error) {
	raw := strings.TrimPrefix(link, "vmess://")
	dec, ok := b64decode(raw)
	if !ok {
		// vmess://uuid@host:port?… (rare "standard" form)
		return parseURLNode(link, "vmess")
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(dec), &v); err != nil {
		return Node{}, err
	}
	s := func(k string) string { return strings.TrimSpace(fmt.Sprint(orEmpty(v[k]))) }
	port, err := strconv.Atoi(s("port"))
	if err != nil {
		return Node{}, err
	}
	q := url.Values{}
	net := s("net")
	if net == "" {
		net = "tcp"
	}
	q.Set("type", net)
	if t := s("tls"); t == "tls" || t == "reality" || t == "true" || t == "1" {
		if t == "true" || t == "1" {
			t = "tls"
		}
		q.Set("security", t)
	}
	setIf(q, "sni", s("sni"))
	setIf(q, "fp", s("fp"))
	setIf(q, "alpn", s("alpn"))
	setIf(q, "host", s("host"))
	setIf(q, "pbk", s("pbk"))
	setIf(q, "sid", s("sid"))
	if net == "grpc" {
		setIf(q, "serviceName", s("path"))
	} else {
		setIf(q, "path", s("path"))
	}
	if net == "tcp" && s("type") == "http" {
		q.Set("headerType", "http")
	}
	setIf(q, "aid", s("aid"))
	setIf(q, "scy", s("scy"))
	name := s("ps")
	if name == "" {
		name = s("add")
	}
	return Node{Proto: "vmess", Name: name, UUID: s("id"), Host: s("add"), Port: port, Params: q}, nil
}

func parseSS(link string) (Node, error) {
	rest := strings.TrimPrefix(link, "ss://")
	name := ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		name, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query, rest = rest[i+1:], rest[:i]
	}
	q, _ := url.ParseQuery(query)
	if pl := q.Get("plugin"); pl != "" && pl != "none" {
		return Node{}, fmt.Errorf("ss plugin %q not supported", pl)
	}
	var userinfo, hostport string
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		userinfo, hostport = rest[:i], rest[i+1:]
		if dec, ok := b64decode(userinfo); ok && strings.Contains(dec, ":") {
			userinfo = dec
		} else if u, err := url.PathUnescape(userinfo); err == nil {
			userinfo = u
		}
	} else { // whole thing base64: method:pass@host:port
		dec, ok := b64decode(rest)
		if !ok {
			return Node{}, fmt.Errorf("bad ss link")
		}
		i := strings.LastIndexByte(dec, '@')
		if i < 0 {
			return Node{}, fmt.Errorf("bad ss link")
		}
		userinfo, hostport = dec[:i], dec[i+1:]
	}
	method, pass, ok := strings.Cut(userinfo, ":")
	if !ok {
		return Node{}, fmt.Errorf("bad ss userinfo")
	}
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		return Node{}, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return Node{}, err
	}
	if name == "" {
		name = host
	}
	p := url.Values{}
	p.Set("method", method)
	return Node{Proto: "ss", Name: strings.TrimSpace(name), UUID: pass, Host: host, Port: port, Params: p}, nil
}

func setIf(q url.Values, k, v string) {
	if v != "" && v != "<nil>" {
		q.Set(k, v)
	}
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return v
}

// ---------- Clash / Mihomo ----------

func parseClash(text string) ([]Node, error) {
	doc, err := yamlParse(text)
	if err != nil {
		return nil, fmt.Errorf("clash yaml: %v", err)
	}
	root, _ := doc.(map[string]any)
	list, _ := root["proxies"].([]any)
	var nodes []Node
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if n, err := clashNode(m); err == nil {
			nodes = append(nodes, n)
		}
	}
	return nodes, nil
}

func str(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(orEmpty(v)))
}

func sub(m map[string]any, k string) map[string]any {
	if m == nil {
		return nil
	}
	s, _ := m[k].(map[string]any)
	return s
}

func clashNode(m map[string]any) (Node, error) {
	typ := strings.ToLower(str(m, "type"))
	port, err := strconv.Atoi(str(m, "port"))
	if err != nil {
		return Node{}, err
	}
	n := Node{Name: str(m, "name"), Host: str(m, "server"), Port: port, Params: url.Values{}}
	q := n.Params
	switch typ {
	case "vless":
		n.Proto, n.UUID = "vless", str(m, "uuid")
		setIf(q, "flow", str(m, "flow"))
	case "vmess":
		n.Proto, n.UUID = "vmess", str(m, "uuid")
		setIf(q, "aid", str(m, "alterId"))
		setIf(q, "scy", str(m, "cipher"))
	case "trojan":
		n.Proto, n.UUID = "trojan", str(m, "password")
		q.Set("security", "tls")
	case "hysteria2":
		n.Proto, n.UUID = "hy2", str(m, "password")
		setIf(q, "sni", str(m, "sni"))
		setIf(q, "obfs", str(m, "obfs"))
		setIf(q, "obfs-password", str(m, "obfs-password"))
		if b, ok := m["skip-cert-verify"].(bool); ok && b {
			q.Set("insecure", "1")
		}
		setIf(q, "upmbps", str(m, "up"))
		setIf(q, "downmbps", str(m, "down"))
		return n, nil
	case "tuic":
		n.Proto, n.UUID = "tuic", str(m, "uuid")+":"+str(m, "password")
		setIf(q, "sni", str(m, "sni"))
		setIf(q, "congestion_control", str(m, "congestion-controller"))
		setIf(q, "udp_relay_mode", str(m, "udp-relay-mode"))
		if b, ok := m["skip-cert-verify"].(bool); ok && b {
			q.Set("insecure", "1")
		}
		if a, ok := m["alpn"].([]any); ok {
			var al []string
			for _, x := range a {
				al = append(al, fmt.Sprint(x))
			}
			q.Set("alpn", strings.Join(al, ","))
		}
		return n, nil
	case "ss":
		if pl := str(m, "plugin"); pl != "" {
			return Node{}, fmt.Errorf("ss plugin %q not supported", pl)
		}
		n.Proto, n.UUID = "ss", str(m, "password")
		q.Set("method", str(m, "cipher"))
		return n, nil
	default:
		return Node{}, fmt.Errorf("clash type %q not supported", typ)
	}
	if b, ok := m["tls"].(bool); ok && b {
		q.Set("security", "tls")
	}
	if ro := sub(m, "reality-opts"); ro != nil {
		q.Set("security", "reality")
		setIf(q, "pbk", str(ro, "public-key"))
		setIf(q, "sid", str(ro, "short-id"))
	}
	sni := str(m, "servername")
	if sni == "" {
		sni = str(m, "sni")
	}
	setIf(q, "sni", sni)
	setIf(q, "fp", str(m, "client-fingerprint"))
	if b, ok := m["skip-cert-verify"].(bool); ok && b {
		q.Set("allowInsecure", "1")
	}
	if a, ok := m["alpn"].([]any); ok {
		var al []string
		for _, x := range a {
			al = append(al, fmt.Sprint(x))
		}
		q.Set("alpn", strings.Join(al, ","))
	}
	netw := str(m, "network")
	if netw == "" {
		netw = "tcp"
	}
	q.Set("type", netw)
	switch netw {
	case "ws":
		w := sub(m, "ws-opts")
		setIf(q, "path", str(w, "path"))
		setIf(q, "host", str(sub(w, "headers"), "Host"))
	case "grpc":
		setIf(q, "serviceName", str(sub(m, "grpc-opts"), "grpc-service-name"))
	case "xhttp":
		x := sub(m, "xhttp-opts")
		setIf(q, "path", str(x, "path"))
		setIf(q, "host", str(x, "host"))
		setIf(q, "mode", str(x, "mode"))
	case "h2", "http":
		return Node{}, fmt.Errorf("network %q not supported", netw)
	}
	return n, nil
}

// ---------- Xray / sing-box JSON ----------

func parseJSONConfigs(text string) ([]Node, error) {
	var any0 any
	if err := json.Unmarshal([]byte(text), &any0); err != nil {
		return nil, fmt.Errorf("json: %v", err)
	}
	var configs []map[string]any
	switch v := any0.(type) {
	case []any: // Remnawave "Xray JSON": an array of full configs, one per server
		for _, c := range v {
			if m, ok := c.(map[string]any); ok {
				configs = append(configs, m)
			}
		}
	case map[string]any:
		configs = append(configs, v)
	}
	var nodes, multi []Node
	for _, c := range configs {
		remarks := str(c, "remarks")
		obs, _ := c["outbounds"].([]any)
		var found []Node
		for _, o := range obs {
			om, ok := o.(map[string]any)
			if !ok {
				continue
			}
			var n Node
			var err error
			if _, isSB := om["type"]; isSB {
				n, err = singboxNode(om)
			} else {
				n, err = xrayNode(om)
			}
			if err != nil {
				continue
			}
			found = append(found, n)
		}
		if len(found) == 1 {
			if remarks != "" && len(configs) > 1 {
				found[0].Name = remarks
			}
			nodes = append(nodes, found[0])
		} else {
			// a config with several servers is a balancer ("🌐 Авто"): its servers usually also come
			// one by one — take only the ones not seen otherwise, under their own tags
			multi = append(multi, found...)
		}
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		seen[n.addr()] = true
	}
	for _, n := range multi {
		if !seen[n.addr()] {
			seen[n.addr()] = true
			nodes = append(nodes, n)
		}
	}
	return nodes, nil
}

// xrayNode keeps an Xray outbound as it is; only host/port/name are read for the page and ordering.
func xrayNode(o map[string]any) (Node, error) {
	proto := str(o, "protocol")
	set := sub(o, "settings")
	var host string
	var port int
	bad := false
	pick := func(list []any) {
		for i, e := range list { // every retained server must be a public address, not only the first
			if m, ok := e.(map[string]any); ok {
				if badHost(str(m, "address")) {
					bad = true
				}
				if i == 0 {
					host = str(m, "address")
					port, _ = strconv.Atoi(str(m, "port"))
				}
			}
		}
	}
	switch proto {
	case "vless", "vmess":
		vn, _ := set["vnext"].([]any)
		pick(vn)
		if host == "" { // new flat form: settings.address/port
			host = str(set, "address")
			port, _ = strconv.Atoi(str(set, "port"))
		}
	case "trojan", "shadowsocks":
		sv, _ := set["servers"].([]any)
		pick(sv)
		if host == "" {
			host = str(set, "address")
			port, _ = strconv.Atoi(str(set, "port"))
		}
	default:
		return Node{}, fmt.Errorf("outbound %q skipped", proto)
	}
	if host == "" || bad {
		return Node{}, fmt.Errorf("no usable address")
	}
	name := str(o, "tag")
	if name == "" || name == "proxy" {
		name = host
	}
	raw, _ := scrubRaw(o).(map[string]any)
	delete(raw, "tag")
	delete(raw, "mux")
	return Node{Proto: "raw", Name: name, Host: host, Port: port, Raw: raw, Params: url.Values{}}, nil
}

func singboxNode(o map[string]any) (Node, error) {
	typ := str(o, "type")
	port, err := strconv.Atoi(str(o, "server_port"))
	if err != nil {
		return Node{}, err
	}
	n := Node{Name: str(o, "tag"), Host: str(o, "server"), Port: port, Params: url.Values{}}
	q := n.Params
	switch typ {
	case "vless":
		n.Proto, n.UUID = "vless", str(o, "uuid")
		setIf(q, "flow", str(o, "flow"))
	case "vmess":
		n.Proto, n.UUID = "vmess", str(o, "uuid")
		setIf(q, "aid", str(o, "alter_id"))
		setIf(q, "scy", str(o, "security"))
	case "trojan":
		n.Proto, n.UUID = "trojan", str(o, "password")
	case "hysteria2", "tuic":
		raw, _ := scrubRaw(o).(map[string]any)
		delete(raw, "tag")
		n.Proto, n.Raw = "sbraw", raw
		if n.Name == "" {
			n.Name = n.Host
		}
		return n, nil
	case "shadowsocks":
		if str(o, "plugin") != "" {
			return Node{}, fmt.Errorf("ss plugin not supported")
		}
		n.Proto, n.UUID = "ss", str(o, "password")
		q.Set("method", str(o, "method"))
		return n, nil
	default:
		return Node{}, fmt.Errorf("sing-box %q not supported", typ)
	}
	if tls := sub(o, "tls"); tls != nil {
		if b, _ := tls["enabled"].(bool); b {
			q.Set("security", "tls")
		}
		setIf(q, "sni", str(tls, "server_name"))
		setIf(q, "fp", str(sub(tls, "utls"), "fingerprint"))
		if r := sub(tls, "reality"); r != nil {
			if b, _ := r["enabled"].(bool); b {
				q.Set("security", "reality")
				setIf(q, "pbk", str(r, "public_key"))
				setIf(q, "sid", str(r, "short_id"))
			}
		}
		if b, _ := tls["insecure"].(bool); b {
			q.Set("allowInsecure", "1")
		}
	}
	q.Set("type", "tcp")
	if tr := sub(o, "transport"); tr != nil {
		switch t := str(tr, "type"); t {
		case "ws":
			q.Set("type", "ws")
			setIf(q, "path", str(tr, "path"))
			setIf(q, "host", str(sub(tr, "headers"), "Host"))
		case "grpc":
			q.Set("type", "grpc")
			setIf(q, "serviceName", str(tr, "service_name"))
		case "httpupgrade":
			q.Set("type", "httpupgrade")
			setIf(q, "path", str(tr, "path"))
			setIf(q, "host", str(tr, "host"))
		default:
			return Node{}, fmt.Errorf("transport %q not supported", t)
		}
	}
	if n.Name == "" {
		n.Name = n.Host
	}
	return n, nil
}

// hysteria2://password@host:port[,ports]/?sni=&insecure=1&obfs=salamander&obfs-password=#name
func parseHy2(link string) (Node, error) {
	link = strings.Replace(link, "hy2://", "hysteria2://", 1)
	u, err := url.Parse(fixMultiPort(link))
	if err != nil {
		return Node{}, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Node{}, err
	}
	pass := u.User.Username()
	if p, ok := u.User.Password(); ok {
		pass += ":" + p
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	return Node{Proto: "hy2", Name: strings.TrimSpace(name), UUID: pass, Host: u.Hostname(), Port: port, Params: u.Query()}, nil
}

// tuic://uuid:password@host:port?congestion_control=bbr&alpn=h3&sni=#name
func parseTuic(link string) (Node, error) {
	u, err := url.Parse(link)
	if err != nil {
		return Node{}, err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return Node{}, err
	}
	pw, _ := u.User.Password()
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	return Node{Proto: "tuic", Name: strings.TrimSpace(name), UUID: u.User.Username() + ":" + pw, Host: u.Hostname(), Port: port, Params: u.Query()}, nil
}

// fixMultiPort: "host:443,20000-30000" (port hopping) → "host:443".
func fixMultiPort(link string) string {
	at := strings.LastIndex(link, "@")
	if at < 0 {
		return link
	}
	rest := link[at+1:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	hp := rest[:end]
	if i := strings.IndexByte(hp, ','); i >= 0 {
		hp = hp[:i]
	}
	if i := strings.LastIndexByte(hp, ':'); i >= 0 {
		if j := strings.IndexByte(hp[i+1:], '-'); j >= 0 {
			hp = hp[:i+1+j]
		}
	}
	return link[:at+1] + hp + rest[end:]
}

// dropUnsupported: without sing-box (lite image) Hysteria2/TUIC nodes can't run.
func dropUnsupported(nodes []Node) ([]Node, int) {
	if singboxAvailable() {
		return nodes, 0
	}
	var out []Node
	for _, n := range nodes {
		if !isSBProto(n.Proto) {
			out = append(out, n)
		}
	}
	return out, len(nodes) - len(out)
}
