package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	commentDomains = "zr:domains" // DNS static FWD entries managed by us
	commentIPs     = "zr:ip"      // address-list CIDRs managed by us
	commentManual  = "zr:manual"  // added by hand / by bot, never removed by sync
)

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func download(urlStr string, st *State) ([]byte, error) {
	get := func(c *http.Client) ([]byte, error) {
		resp, err := c.Get(urlStr)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	}
	b, err := get(&http.Client{Timeout: 30 * time.Second})
	if err != nil {
		if px := st.mainProxyClient(60 * time.Second); px != nil {
			if b2, err2 := get(px); err2 == nil {
				return b2, nil
			}
		}
	}
	return b, err
}

func parseDomains(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		d := strings.ToLower(strings.TrimSpace(sc.Text()))
		if i := strings.IndexAny(d, "# "); i >= 0 {
			d = strings.TrimSpace(d[:i])
		}
		d = strings.TrimPrefix(strings.TrimPrefix(d, "*."), ".")
		if domainRe.MatchString(d) {
			out = append(out, d)
		}
	}
	return out
}

func parseCIDRs(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, n, err := net.ParseCIDR(withMask(s)); err == nil {
			out = append(out, n.String())
		}
	}
	return out
}

func withMask(s string) string {
	if strings.Contains(s, "/") {
		return s
	}
	if strings.Contains(s, ":") {
		return s + "/128"
	}
	return s + "/32"
}

// alPath is the address-list menu for an address family.
func alPath(cidr string) string {
	if strings.Contains(cidr, ":") {
		return "/ipv6/firewall/address-list"
	}
	return "/ip/firewall/address-list"
}

// normCIDR makes RouterOS "1.2.3.4" and "1.2.3.4/32" compare equal.
func normCIDR(s string) string {
	s = withMask(s)
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n.String()
	}
	return s
}

// fwdEntry is a VPN-list DNS static entry; with DNS_FORWARD set, it is resolved via that forwarder (DoH).
func (st *State) fwdEntry(name, comment string) map[string]string {
	return st.fwdEntryList(name, comment, st.cfg.ListName)
}

func (st *State) fwdEntryList(name, comment, list string) map[string]string {
	e := map[string]string{"name": name, "type": "FWD", "match-subdomain": "yes",
		"address-list": list, "comment": comment}
	if st.cfg.DNSForward != "" {
		e["forward-to"] = st.cfg.DNSForward
	}
	return e
}

func (st *State) adopted(comment string) bool {
	if comment == commentDomains || comment == commentIPs {
		return true
	}
	for _, c := range st.cfg.AdoptComments {
		if comment == c {
			return true
		}
	}
	return false
}

// syncLists downloads all sources and makes RouterOS match them.
// If any source fails, nothing is changed (old lists keep working).
// Domains/subnets of "always" services go to zr-force (via VPN for every device), the rest to LIST_NAME.
func syncLists(st *State, ros *Ros) error {
	c := st.cfg
	wantD := map[string]string{} // domain → address-list
	wantI := map[string]string{} // cidr → address-list
	addD := func(u, list string, min int) error {
		b, err := download(u, st)
		if err != nil {
			return fmt.Errorf("%s: %v", u, err)
		}
		ds := parseDomains(b)
		if len(ds) < min {
			return fmt.Errorf("%s: only %d domains, refusing", u, len(ds))
		}
		for _, d := range ds {
			if !st.ov.isExcluded(d) && wantD[d] != listForce {
				wantD[d] = list
			}
		}
		return nil
	}
	addI := func(u, list string) error {
		b, err := download(u, st)
		if err != nil {
			return fmt.Errorf("%s: %v", u, err)
		}
		ips := parseCIDRs(b)
		if len(ips) == 0 {
			return fmt.Errorf("%s: empty", u)
		}
		for _, n := range ips {
			if wantI[n] != listForce {
				wantI[n] = list
			}
		}
		return nil
	}
	for _, u := range c.DomainSources {
		min := 1
		if strings.Contains(u, "Russia/") {
			min = 100
		}
		if err := addD(u, c.ListName, min); err != nil {
			return err
		}
	}
	for _, u := range c.IPSources {
		if err := addI(u, c.ListName); err != nil {
			return err
		}
	}
	for _, s := range st.ov.enabledServices() {
		list := c.ListName
		if s.Always {
			list = listForce
		}
		for _, u := range s.Domains {
			if err := addD(u, list, 1); err != nil {
				return err
			}
		}
		for _, d := range s.Extra {
			if st.ov.isExcluded(d) && !s.Always {
				continue
			}
			if wantD[d] != listForce {
				wantD[d] = list
			}
		}
		for _, u := range s.Subnets {
			if err := addI(u, list); err != nil {
				return err
			}
		}
	}

	// --- DNS static FWD entries ---
	statics, err := ros.list("/ip/dns/static", nil)
	if err != nil {
		return err
	}
	have := map[string]rosItem{}
	var delD []rosItem
	managed := 0
	for _, it := range statics {
		name := strings.ToLower(it["name"])
		if it["type"] != "FWD" {
			continue // A/AAAA records (e.g. zr:doh-pin) are not list entries
		}
		have[name] = it
		if !st.adopted(it["comment"]) {
			continue
		}
		managed++
		if _, ok := wantD[name]; !ok {
			delD = append(delD, it)
		}
	}
	if managed > 50 && float64(len(delD)) > c.MaxDeleteShare*float64(managed) {
		return fmt.Errorf("domains: would delete %d of %d, refusing", len(delD), managed)
	}
	addedD, movedD := 0, 0
	for d, list := range wantD {
		if it, ok := have[d]; ok {
			// right list? (only touch entries that are ours or V2rayMik's, or that must become "always")
			if it["address-list"] != list && (st.adopted(it["comment"]) || list == listForce) {
				if err := ros.set("/ip/dns/static", it[".id"], map[string]string{"address-list": list}); err != nil {
					return fmt.Errorf("move %s: %v", d, err)
				}
				movedD++
			}
			continue
		}
		if err := ros.add("/ip/dns/static", st.fwdEntryList(d, commentDomains, list)); err != nil {
			return fmt.Errorf("add %s: %v", d, err)
		}
		addedD++
	}
	for _, it := range delD {
		if err := ros.remove("/ip/dns/static", it[".id"]); err != nil {
			return err
		}
	}
	// point every VPN-list entry (ours, V2rayMik's, auto, manual) at the DoH forwarder
	fixed := 0
	if c.DNSForward != "" {
		gone := map[string]bool{}
		for _, it := range delD {
			gone[it[".id"]] = true
		}
		for _, it := range statics {
			if gone[it[".id"]] || it["forward-to"] == c.DNSForward {
				continue
			}
			if it["address-list"] != c.ListName && it["address-list"] != listForce {
				continue
			}
			_, wanted := wantD[strings.ToLower(it["name"])]
			if wanted || st.adopted(it["comment"]) || it["comment"] == commentAuto || it["comment"] == commentManual {
				if err := ros.set("/ip/dns/static", it[".id"], map[string]string{"forward-to": c.DNSForward}); err != nil {
					return fmt.Errorf("forward-to %s: %v", it["name"], err)
				}
				fixed++
			}
		}
	}

	// --- static CIDRs in both address-lists ---
	addedI, delIn := 0, 0
	for _, fam := range []string{"/ip/firewall/address-list", "/ipv6/firewall/address-list"} {
		for _, list := range []string{c.ListName, listForce} {
			entries, err := ros.list(fam, map[string][]string{"list": {list}})
			if err != nil {
				return err
			}
			haveI := map[string]bool{}
			var delI []rosItem
			for _, it := range entries {
				if it["dynamic"] == "true" {
					continue
				}
				a := normCIDR(it["address"])
				if st.adopted(it["comment"]) && wantI[a] != list {
					// (v6 entries of a v4 pass never match: different menus)
					delI = append(delI, it)
					continue
				}
				haveI[a] = true
			}
			for n, l := range wantI {
				if l != list || haveI[n] || alPath(n) != fam {
					continue
				}
				if err := ros.add(fam, map[string]string{
					"list": list, "address": n, "comment": commentIPs,
				}); err != nil {
					return fmt.Errorf("add %s: %v", n, err)
				}
				addedI++
			}
			if len(delI) <= len(wantI)/2+5 {
				for _, it := range delI {
					if err := ros.remove(fam, it[".id"]); err != nil {
						return err
					}
				}
				delIn += len(delI)
			}
		}
	}

	st.mu.Lock()
	st.listDomains, st.listIPs = len(wantD), len(wantI)
	st.listsSynced, st.listsErr = time.Now(), ""
	st.mu.Unlock()
	if addedD+len(delD)+movedD+addedI+delIn > 0 {
		st.event("списки: домены +%d −%d (перенесено %d), подсети +%d −%d", addedD, len(delD), movedD, addedI, delIn)
	}
	if fixed > 0 {
		st.event("списки: %d доменов переведены на DNS через %s", fixed, c.DNSForward)
	}
	return nil
}

func listsLoop(st *State, ros *Ros) {
	time.Sleep(30 * time.Second) // let the tunnel come up first
	for {
		select {
		case <-listsNow:
		default:
		}
		if err := syncLists(st, ros); err != nil {
			st.mu.Lock()
			st.listsErr = redactURLs(err.Error())
			st.mu.Unlock()
			st.event("списки не обновлены: %v", err)
			time.Sleep(15 * time.Minute)
			continue
		}
		select {
		case <-time.After(st.cfg.ListsEvery):
		case <-listsNow:
		}
	}
}

var listsNow = make(chan struct{}, 1)

func kickLists() {
	select {
	case listsNow <- struct{}{}:
	default:
	}
}
