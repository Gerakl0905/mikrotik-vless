package main

// Detector: finds sites that do not open from Russia and routes them via VPN.
//
// Every DETECT_EVERY it reads the router DNS cache (/ip/dns/cache), takes A records
// for names not yet routed via VPN and probes them:
//   direct    — HTTPS to the IP the router resolved, SNI = name, certificate verified;
//   via VPN   — the same URL through the active Xray exit (remote DNS).
// Direct fails twice (timeout, reset, TLS/cert error = ISP stub) and VPN works →
// the site's base domain is added to the VPN list (dns static FWD, comment zr:auto)
// and its current IPs go straight into the address-list for a day, so the site
// starts working without waiting for a new DNS lookup.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const commentAuto = "zr:auto"

type verdict struct {
	State   string    `json:"state"` // direct | added | both_fail | excluded
	At      time.Time `json:"at"`
	Reason  string    `json:"reason,omitempty"`
	IPs     []string  `json:"ips,omitempty"`
	Matched string    `json:"matched,omitempty"` // base domain that was added
}

type Detector struct {
	mu       sync.Mutex
	path     string
	Verdicts map[string]verdict `json:"verdicts"` // by host name
	Added    []AutoAdded        `json:"added"`    // newest last
	static   map[string]bool    // names in /ip/dns/static (VPN list)
	staticAt time.Time
}

type AutoAdded struct {
	Domain string    `json:"domain"`
	Host   string    `json:"host"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

func loadDetector(dir string) *Detector {
	d := &Detector{path: filepath.Join(dir, "detector.json"), Verdicts: map[string]verdict{}}
	if b, err := os.ReadFile(d.path); err == nil {
		_ = json.Unmarshal(b, d)
		if d.Verdicts == nil {
			d.Verdicts = map[string]verdict{}
		}
	}
	return d
}

func (d *Detector) save() {
	d.mu.Lock()
	// keep the file small: drop old "direct"/"both_fail" verdicts
	for k, v := range d.Verdicts {
		if (v.State == "direct" && time.Since(v.At) > 3*24*time.Hour) ||
			(v.State == "both_fail" && time.Since(v.At) > 24*time.Hour) {
			delete(d.Verdicts, k)
		}
	}
	if len(d.Added) > 200 {
		d.Added = d.Added[len(d.Added)-200:]
	}
	b, _ := json.Marshal(d)
	d.mu.Unlock()
	_ = writeFileAtomic(d.path, b)
}

func (d *Detector) recent(n int) []AutoAdded {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []AutoAdded{}
	for i := len(d.Added) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, d.Added[i])
	}
	return out
}

// forget removes the domain from the auto-added list (after "Отменить").
func (d *Detector) forget(domain string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := d.Added[:0]
	for _, a := range d.Added {
		if a.Domain != domain {
			kept = append(kept, a)
		}
	}
	d.Added = kept
	for k, v := range d.Verdicts {
		if v.Matched == domain {
			v.State = "excluded"
			d.Verdicts[k] = v
		}
	}
}

var skipSuffixes = []string{".ru", ".su", ".xn--p1ai", ".xn--d1acj3b", ".moscow", ".tatar",
	".local", ".lan", ".arpa", ".home", ".internal", ".localdomain", ".mynetname.net",
	".routingthecloud.net"}

func skipName(name string) bool {
	if name == "" || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return true
	}
	n := "." + name
	for _, s := range skipSuffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// twoLevel are public suffixes where the registrable domain has three labels.
var twoLevel = map[string]bool{"co.uk": true, "com.au": true, "co.jp": true, "com.br": true, "com.tr": true,
	"co.kr": true, "com.cn": true, "com.ua": true, "co.in": true, "com.ar": true, "com.mx": true, "co.il": true,
	"github.io": true, "pages.dev": true, "workers.dev": true, "vercel.app": true, "netlify.app": true,
	"herokuapp.com": true, "appspot.com": true, "blogspot.com": true, "azurewebsites.net": true,
	"cloudfront.net": true, "amazonaws.com": true, "fastly.net": true, "akamaized.net": true}

func baseDomain(host string) string {
	parts := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(parts) <= 2 {
		return host
	}
	last2 := strings.Join(parts[len(parts)-2:], ".")
	// "co.uk", "org.nz", "com.br"…: generic second-level label under a two-letter country TLD
	genericSLD := map[string]bool{"co": true, "com": true, "org": true, "net": true, "gov": true, "edu": true, "ac": true, "or": true, "ne": true, "go": true}
	if (twoLevel[last2] || (len(parts[len(parts)-1]) == 2 && genericSLD[parts[len(parts)-2]])) && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

// coveredBy reports whether host (or one of its parents) is in the VPN list.
func coveredBy(host string, static map[string]bool) bool {
	h := host
	for {
		if static[h] {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return false
		}
		h = h[i+1:]
	}
}

func probeDirect(host, ip string, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig:       &tls.Config{ServerName: host},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	c := &http.Client{Transport: tr, Timeout: timeout + 2*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Head("https://" + host + "/")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func probeVPN(host string, timeout time.Duration) error {
	u, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", mainSocksPort))
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{ServerName: host},
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, DisableKeepAlives: true}
	c := &http.Client{Transport: tr, Timeout: timeout + 4*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Head("https://" + host + "/")
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "таймаут"
	case strings.Contains(s, "reset"):
		return "сброс соединения"
	case strings.Contains(s, "refused"):
		return "отказ в соединении"
	case strings.Contains(s, "certificate"), strings.Contains(s, "x509"):
		return "чужой сертификат (заглушка)"
	case strings.Contains(s, "EOF"):
		return "обрыв"
	}
	return truncate(s, 60)
}

func (d *Detector) refreshStatic(ros *Ros) error {
	d.mu.Lock()
	fresh := time.Since(d.staticAt) < 10*time.Minute && d.static != nil
	d.mu.Unlock()
	if fresh {
		return nil
	}
	items, err := ros.list("/ip/dns/static", nil)
	if err != nil {
		return err
	}
	m := map[string]bool{}
	for _, it := range items {
		if it["address-list"] != "" {
			m[strings.ToLower(it["name"])] = true
		}
	}
	d.mu.Lock()
	d.static, d.staticAt = m, time.Now()
	d.mu.Unlock()
	return nil
}

func (d *Detector) addStatic(name string) {
	d.mu.Lock()
	if d.static != nil {
		d.static[name] = true
	}
	d.mu.Unlock()
}

// cycle runs one pass over the DNS cache.
func (d *Detector) cycle(st *State, ros *Ros) error {
	if st.mainProxyClient(time.Second) == nil {
		return nil // no working exit — cannot compare
	}
	if err := d.refreshStatic(ros); err != nil {
		return err
	}
	cache, err := ros.list("/ip/dns/cache", nil)
	if err != nil {
		return err
	}
	ips := map[string][]string{}
	for _, it := range cache {
		if it["type"] != "A" {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(it["name"], "."))
		ip := it["data"]
		if pip := net.ParseIP(ip); pip == nil || skipName(name) || !pip.IsGlobalUnicast() || pip.IsPrivate() {
			continue // локальные адреса (домашний сервер под публичным именем) в VPN-список не попадают
		}
		ips[name] = append(ips[name], ip)
	}
	d.mu.Lock()
	static := d.static
	var todo []string
	for name := range ips {
		if coveredBy(name, static) {
			continue
		}
		if v, ok := d.Verdicts[name]; ok {
			if v.State != "both_fail" || time.Since(v.At) < 6*time.Hour {
				continue
			}
		}
		todo = append(todo, name)
	}
	d.mu.Unlock()
	sort.Strings(todo)
	if len(todo) > st.cfg.DetectBatch {
		todo = todo[:st.cfg.DetectBatch]
	}

	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, name := range todo {
		wg.Add(1)
		sem <- struct{}{}
		go func(name string, addrs []string) {
			defer func() { <-sem; wg.Done() }()
			d.check(st, ros, name, addrs)
		}(name, ips[name])
	}
	wg.Wait()
	if len(todo) > 0 {
		d.save()
	}
	return nil
}

func (d *Detector) check(st *State, ros *Ros, name string, addrs []string) {
	to := st.cfg.DetectTimeout
	setV := func(v verdict) {
		d.mu.Lock()
		d.Verdicts[name] = v
		d.mu.Unlock()
	}
	ip := addrs[0]
	// direct and VPN in parallel: a site that works directly costs one probe, a blocked one ~5–10 s
	vpnErr := make(chan error, 1)
	go func() { vpnErr <- probeVPN(name, to+4*time.Second) }()
	err1 := probeDirect(name, ip, to)
	if err1 == nil {
		setV(verdict{State: "direct", At: time.Now()})
		return
	}
	errV := <-vpnErr
	if errV != nil {
		setV(verdict{State: "both_fail", At: time.Now(), Reason: shortErr(err1) + " / VPN: " + shortErr(errV)})
		return
	}
	// second direct attempt guards against a one-off hiccup of the home connection
	if err2 := probeDirect(name, ip, to); err2 == nil {
		setV(verdict{State: "direct", At: time.Now()})
		return
	}
	domain := baseDomain(name)
	if st.ov.isExcluded(domain) || st.ov.isExcluded(name) {
		setV(verdict{State: "excluded", At: time.Now()})
		return
	}
	reason := shortErr(err1)
	if !st.cfg.DetectDryRun {
		if err := ros.add("/ip/dns/static", st.fwdEntry(domain, commentAuto)); err != nil && !strings.Contains(err.Error(), "already") {
			st.event("детектор: не смог добавить %s: %v", domain, err)
			return
		}
		for _, a := range addrs {
			_ = ros.add("/ip/firewall/address-list", map[string]string{
				"list": st.cfg.ListName, "address": a, "timeout": "1d", "comment": commentAuto + " " + domain,
			})
		}
	}
	d.addStatic(domain)
	d.mu.Lock()
	d.Verdicts[name] = verdict{State: "added", At: time.Now(), Reason: reason, IPs: addrs, Matched: domain}
	d.Added = append(d.Added, AutoAdded{Domain: domain, Host: name, Reason: reason, At: time.Now()})
	d.mu.Unlock()
	mode := ""
	if st.cfg.DetectDryRun {
		mode = " (тестовый режим, не добавлено)"
	}
	st.event("детектор: %s не открывался из РФ — теперь идёт через VPN, обнови страницу (напрямую: %s)%s", domain, reason, mode)
}

// undoAuto removes an auto-added domain: DNS static entry, its IPs in the list, and remembers the choice.
func undoAuto(st *State, ros *Ros, domain string) error {
	items, err := ros.list("/ip/dns/static", map[string][]string{"name": {domain}})
	if err != nil {
		return err
	}
	for _, it := range items {
		if it["type"] != "FWD" { // never touch other records (e.g. zr:doh-pin)
			continue
		}
		if err := ros.remove("/ip/dns/static", it[".id"]); err != nil {
			return err
		}
	}
	al, err := ros.list("/ip/firewall/address-list", map[string][]string{"list": {st.cfg.ListName}})
	if err == nil {
		for _, it := range al {
			if it["comment"] == commentAuto+" "+domain {
				_ = ros.remove("/ip/firewall/address-list", it[".id"])
			}
		}
	}
	return nil
}

func detectorLoop(st *State, ros *Ros, d *Detector) {
	time.Sleep(90 * time.Second)
	for {
		if err := d.cycle(st, ros); err != nil {
			st.event("детектор: %v", err)
			time.Sleep(5 * time.Minute)
			continue
		}
		time.Sleep(st.cfg.DetectEvery)
	}
}
