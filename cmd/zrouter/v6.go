package main

// IPv6 bypass. The router fills the v6 address-lists by itself (DNS FWD address-list adds AAAA answers to
// /ipv6 firewall address-list), so we only need: a v6 link to the container (ULA on veth), the same mangle
// rules in /ipv6 firewall mangle, a v6 default route in the tunnel table, v6 DNS redirect / DoT block,
// and the Russian v6 networks for "all via VPN" devices.
// Device modes in v6 match by MAC (v6 addresses of a device change all the time).
// Nothing is done until the router has IPv6 on the LAN side or IPV6=on.

import (
	"bufio"
	"fmt"
	"net"
	"sort"
	"strings"
)

const (
	v6RouterAddr = "fd17:0:0:1::1/64"
	v6CtAddr     = "fd17:0:0:1::2"
	ruSource6    = "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv6-aggregated.txt"
	v6Comment    = "zr: ipv6"
)

var localNets6 = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}

// lanHasV6: a global (non-ULA) address advertised on a LAN interface.
func lanHasV6(ros *Ros) (bool, []string) {
	addrs, err := ros.list("/ipv6/address", nil)
	if err != nil {
		return false, nil
	}
	var prefixes []string
	has := false
	for _, a := range addrs {
		ip, n, err := net.ParseCIDR(a["address"])
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		if a["interface"] == "bridge" || boolish(a["advertise"]) == "true" {
			has = true
			prefixes = append(prefixes, n.String())
		}
	}
	return has, prefixes
}

func desiredMangle6(st *State, table string) []map[string]string {
	c := st.cfg
	base := func(m map[string]string) map[string]string {
		m["chain"] = "prerouting"
		m["in-interface-list"] = c.LanList
		return m
	}
	mark := c.ConnMark
	var direct, vpn []*Device
	st.ov.mu.Lock()
	for _, d := range st.ov.Devices {
		dd := *d
		switch d.Mode {
		case modeDirect:
			direct = append(direct, &dd)
		case modeVPN:
			vpn = append(vpn, &dd)
		}
	}
	st.ov.mu.Unlock()
	sort.Slice(direct, func(i, j int) bool { return direct[i].MAC < direct[j].MAC })
	sort.Slice(vpn, func(i, j int) bool { return vpn[i].MAC < vpn[j].MAC })
	out := []map[string]string{
		base(map[string]string{"action": "mark-routing", "new-routing-mark": table, "passthrough": "no", "connection-mark": mark, "comment": manglePref + "1 route marked"}),
		base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "dst-address-list": listForce, "comment": manglePref + "2 always-vpn services"}),
	}
	for _, d := range direct {
		out = append(out, base(map[string]string{"action": "accept", "connection-state": "new", "connection-mark": "no-mark", "src-mac-address": d.MAC, "comment": manglePref + "3 direct " + d.Name}))
	}
	out = append(out, base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "dst-address-list": c.ListName, "comment": manglePref + "4 blocked sites"}))
	for _, d := range vpn {
		out = append(out, base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "src-mac-address": d.MAC, "dst-address-list": "!" + listNoVPN, "comment": manglePref + "5 vpn " + d.Name}))
	}
	out = append(out, base(map[string]string{"action": "mark-routing", "new-routing-mark": table, "passthrough": "no", "connection-mark": mark, "comment": manglePref + "6 route new"}))
	return out
}

func syncRules(ros *Ros, path, prefix string, want []map[string]string) (bool, error) {
	rules, err := ros.list(path, nil)
	if err != nil {
		return false, err
	}
	var ours []rosItem
	for _, r := range rules {
		if strings.HasPrefix(r["comment"], prefix) {
			ours = append(ours, r)
		}
	}
	same := len(ours) == len(want)
	for i := 0; same && i < len(want); i++ {
		if boolish(ours[i]["disabled"]) == "true" {
			same = false
			break
		}
		for k, v := range want[i] {
			if k == "src-mac-address" {
				if !strings.EqualFold(ours[i][k], v) {
					same = false
				}
				continue
			}
			if boolish(ours[i][k]) != boolish(v) {
				same = false
				break
			}
		}
	}
	if same {
		return false, nil
	}
	return true, replaceRules(ros, path, ours, want)
}

// replaceRules adds the new set first and only then removes the old one, so marked (VPN) traffic
// never goes without routing rules; if adding fails, the old set stays.
func replaceRules(ros *Ros, path string, old []rosItem, want []map[string]string) error {
	for _, w := range want {
		if err := ros.add(path, w); err != nil {
			// roll back the partial new set, keep the old one working
			if items, lerr := ros.list(path, nil); lerr == nil {
				oldIDs := map[string]bool{}
				for _, o := range old {
					oldIDs[o[".id"]] = true
				}
				for _, it := range items {
					if strings.HasPrefix(it["comment"], manglePref) && !oldIDs[it[".id"]] {
						_ = ros.remove(path, it[".id"])
					}
				}
			}
			return fmt.Errorf("%s %s: %v", path, w["comment"], err)
		}
	}
	for _, r := range old {
		if err := ros.remove(path, r[".id"]); err != nil {
			return err
		}
	}
	return nil
}

// ensureV6 sets up the v6 path to the container and the v6 rules. Returns whether IPv6 is active.
func ensureV6(st *State, ros *Ros) (bool, error) {
	mode := strings.ToLower(st.cfg.IPv6)
	if mode == "off" || mode == "0" {
		return false, nil
	}
	has, prefixes := lanHasV6(ros)
	if !has && mode != "on" {
		return false, nil
	}
	// link to the container: router side ULA on the veth
	veths, err := ros.list("/interface/veth", nil)
	if err != nil {
		return false, err
	}
	iface := ""
	for _, v := range veths {
		if strings.Contains(v["address"], v6CtAddr) {
			iface = v["name"]
		}
	}
	if iface == "" {
		return false, fmt.Errorf("у veth контейнера нет адреса %s — нужен update.rsc новой версии", v6CtAddr)
	}
	addrs, err := ros.list("/ipv6/address", nil)
	if err != nil {
		return false, err
	}
	hasAddr := false
	for _, a := range addrs {
		hasAddr = hasAddr || (a["address"] == v6RouterAddr && a["interface"] == iface)
	}
	if !hasAddr {
		if err := ros.add("/ipv6/address", map[string]string{"address": v6RouterAddr, "interface": iface, "advertise": "no", "comment": v6Comment}); err != nil {
			return false, fmt.Errorf("v6 адрес на %s: %v", iface, err)
		}
	}
	table := routeTable(st, ros)
	routes, err := ros.list("/ipv6/route", map[string][]string{"routing-table": {table}})
	if err != nil {
		return false, err
	}
	hasRoute := false
	for _, r := range routes {
		hasRoute = hasRoute || (r["dst-address"] == "::/0" && strings.HasPrefix(r["gateway"], v6CtAddr))
	}
	if !hasRoute {
		if err := ros.add("/ipv6/route", map[string]string{"dst-address": "::/0", "gateway": v6CtAddr, "routing-table": table, "comment": v6Comment}); err != nil {
			return false, fmt.Errorf("v6 маршрут: %v", err)
		}
	}
	if err := ensureBlackhole(ros, "/ipv6/route", "::/0", table); err != nil {
		return false, fmt.Errorf("v6 blackhole: %v", err)
	}
	if ch, err := syncRules(ros, "/ipv6/firewall/mangle", manglePref, desiredMangle6(st, table)); err != nil {
		return true, err
	} else if ch {
		st.event("IPv6: правила маршрутизации обновлены")
	}
	// DNS to the router / DoT blocked, like v4
	nat, err := ros.list("/ipv6/firewall/nat", nil)
	if err != nil {
		return true, err
	}
	hasNat := map[string]bool{}
	for _, r := range nat {
		hasNat[r["comment"]] = true
	}
	for _, p := range []string{"udp", "tcp"} {
		cm := "zr: dns to router " + p
		if !hasNat[cm] {
			if err := ros.add("/ipv6/firewall/nat", map[string]string{"chain": "dstnat", "action": "redirect", "to-ports": "53",
				"protocol": p, "dst-port": "53", "in-interface-list": st.cfg.LanList, "comment": cm}); err != nil {
				return true, fmt.Errorf("v6 dns redirect: %v", err)
			}
		}
	}
	flt, err := ros.list("/ipv6/firewall/filter", nil)
	if err != nil {
		return true, err
	}
	hasF := false
	for _, r := range flt {
		hasF = hasF || r["comment"] == "zr: block DoT"
	}
	if err := fixFasttrack(ros, "/ipv6/firewall/filter"); err != nil {
		return true, err
	}
	if !hasF {
		if err := ros.add("/ipv6/firewall/filter", map[string]string{"chain": "forward", "action": "reject", "reject-with": "tcp-reset",
			"protocol": "tcp", "dst-port": "853", "in-interface-list": st.cfg.LanList, "comment": "zr: block DoT"}); err != nil {
			return true, fmt.Errorf("v6 block DoT: %v", err)
		}
	}
	st.mu.Lock()
	st.v6Prefixes = prefixes
	st.mu.Unlock()
	return true, nil
}

func firstID(rules []rosItem, chain string) string {
	for _, r := range rules {
		if r["chain"] == chain && r["dynamic"] != "true" {
			return r[".id"]
		}
	}
	return ""
}

// syncNoVPN6: Russian v6 networks + local + our LAN prefixes (for "all via VPN" devices).
func syncNoVPN6(st *State, ros *Ros) error {
	want := map[string]string{}
	for _, n := range localNets6 {
		want[normCIDR(n)] = commentLAN
	}
	st.mu.Lock()
	for _, p := range st.v6Prefixes {
		want[normCIDR(p)] = commentLAN
	}
	st.mu.Unlock()
	b, err := download(ruSource6, st)
	if err != nil {
		// см. syncNoVPN: локальные сети должны быть в списке даже без списка РФ (только добавляем)
		if items, e2 := ros.list("/ipv6/firewall/address-list", map[string][]string{"list": {listNoVPN}}); e2 == nil {
			have := map[string]bool{}
			for _, it := range items {
				have[normCIDR(it["address"])] = true
			}
			for a, cm := range want {
				if !have[a] {
					_ = ros.add("/ipv6/firewall/address-list", map[string]string{"list": listNoVPN, "address": a, "comment": cm})
				}
			}
		}
		return err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	n := 0
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if _, ipn, err := net.ParseCIDR(s); err == nil && ipn.IP.To4() == nil {
			want[ipn.String()] = commentRU
			n++
		}
	}
	if n < 100 {
		return fmt.Errorf("RU v6 list too small (%d)", n)
	}
	_, _, err = syncListFam(ros, "/ipv6/firewall/address-list", listNoVPN, "zr:", want)
	return err
}

// fixFasttrack: fasttracked packets skip mangle and use only the main table, so connections we mark
// for the VPN would leak out directly. Every fasttrack rule must be limited to unmarked connections.
func fixFasttrack(ros *Ros, path string) error {
	rules, err := ros.list(path, nil)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r["action"] == "fasttrack-connection" && r["dynamic"] != "true" && r["connection-mark"] != "no-mark" {
			if err := ros.set(path, r[".id"], map[string]string{"connection-mark": "no-mark"}); err != nil {
				return fmt.Errorf("fasttrack (%s): %v", path, err)
			}
		}
	}
	return nil
}

// resetDeviceConns drops a device's current connections (v4 by its IP, v6 by its neighbor addresses),
// so a new mode applies to traffic that is already flowing; apps simply reconnect.
func resetDeviceConns(ros *Ros, ip, mac string) int {
	srcs := map[string]bool{}
	if ip != "" {
		srcs[ip] = true
	}
	if nb, err := ros.list("/ipv6/neighbor", nil); err == nil {
		for _, n := range nb {
			if strings.EqualFold(n["mac-address"], mac) && n["address"] != "" {
				srcs[n["address"]] = true
			}
		}
	}
	n := 0
	for _, path := range []string{"/ip/firewall/connection", "/ipv6/firewall/connection"} {
		conns, err := ros.list(path, map[string][]string{".proplist": {".id,src-address"}})
		if err != nil {
			continue
		}
		for _, c := range conns {
			a := c["src-address"]
			if h, _, err := net.SplitHostPort(a); err == nil {
				a = h
			} else if i := strings.LastIndex(a, "."); i > strings.LastIndex(a, ":") && strings.Contains(a, ":") {
				a = a[:i] // RouterOS shows v6 as addr.port
			}
			if srcs[a] {
				if ros.remove(path, c[".id"]) == nil {
					n++
				}
			}
		}
	}
	return n
}

// ensureBlackhole: lowest-priority blackhole default in the tunnel table — if the container is down,
// VPN-marked traffic is dropped instead of leaking out directly through "main".
const blackholeComment = "zr: fail closed (container down)"

func ensureBlackhole(ros *Ros, path, dst, table string) error {
	routes, err := ros.list(path, map[string][]string{"routing-table": {table}})
	if err != nil {
		return err
	}
	found := false
	for _, r := range routes {
		if r["dst-address"] != dst || r["comment"] != blackholeComment {
			continue
		}
		if found { // duplicates (REST shows the blackhole flag inconsistently) → keep one
			_ = ros.remove(path, r[".id"])
		}
		found = true
	}
	if found {
		return nil
	}
	return ros.add(path, map[string]string{"dst-address": dst, "blackhole": "yes", "distance": "250",
		"routing-table": table, "comment": blackholeComment})
}
