package main

// Devices and routing rules on the router.
//
// Modes per device (by MAC, IP pinned via a static DHCP lease):
//   normal — blocked sites via VPN (lists + detector)
//   vpn    — everything via VPN except Russian networks and the home network
//   direct — everything directly, except "always" services (Roblox)
//
// The container owns its mangle rules (comment "zr: …") and keeps them in this order:
//   1 route marked   conn-mark → routing-mark (all later packets)
//   2 always-vpn     new, dst in zr-force → conn-mark
//   3 direct devices new, src in zr-dev-direct, not yet marked → accept (stop)
//   4 blocked sites  new, dst in the VPN list → conn-mark
//   5 vpn devices    new, src in zr-dev-vpn, dst not in zr-novpn → conn-mark
//   6 route new      conn-mark → routing-mark (first packet)

import (
	"bufio"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	listForce  = "zr-force"
	listDirect = "zr-dev-direct"
	listAllVPN = "zr-dev-vpn"
	listNoVPN  = "zr-novpn"
	ruSource   = "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt"
	commentDev = "zr:dev"
	commentRU  = "zr:ru"
	commentLAN = "zr:local"
	manglePref = "zr: "
	modeNormal = "normal"
	modeVPN    = "vpn"
	modeDirect = "direct"
)

var localNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"}

type Device struct {
	MAC  string    `json:"mac"`
	Name string    `json:"name"`
	IP   string    `json:"ip"`
	Mode string    `json:"mode"`
	Seen time.Time `json:"seen"`
}

// DeviceView is what the page shows: every DHCP lease plus its mode.
type DeviceView struct {
	MAC, Name, IP, Mode string
	Active              bool
}

func (o *Overrides) deviceMode(mac string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d := o.Devices[mac]; d != nil && d.Mode != "" {
		return d.Mode
	}
	return modeNormal
}

func (o *Overrides) setDeviceMode(mac, name, ip, mode string) {
	o.mu.Lock()
	if o.Devices == nil {
		o.Devices = map[string]*Device{}
	}
	old := o.Devices[mac]
	if mode == modeNormal {
		if old == nil {
			o.mu.Unlock()
			return
		}
		delete(o.Devices, mac)
	} else {
		if old != nil && old.Name == name && old.IP == ip && old.Mode == mode {
			o.mu.Unlock()
			return // nothing changed: don't wear the flash every 30 s
		}
		o.Devices[mac] = &Device{MAC: mac, Name: name, IP: ip, Mode: mode, Seen: time.Now()}
	}
	o.save()
	o.mu.Unlock()
}

func (o *Overrides) anyMode(mode string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, d := range o.Devices {
		if d.Mode == mode {
			return true
		}
	}
	return false
}

// routeTable picks the routing table to the container: zr-tunnel (v2 install) or mik-tunnel (V2rayMik era).
func routeTable(st *State, ros *Ros) string {
	if st.cfg.RouteTable != "" {
		return st.cfg.RouteTable
	}
	tables, err := ros.list("/routing/table", nil)
	if err == nil {
		has := map[string]bool{}
		for _, t := range tables {
			has[t["name"]] = true
		}
		if !has["zr-tunnel"] && has["mik-tunnel"] {
			return "mik-tunnel"
		}
	}
	return "zr-tunnel"
}

func boolish(v string) string {
	switch v {
	case "yes", "true":
		return "true"
	case "no", "false":
		return "false"
	}
	return v
}

func desiredMangle(st *State, table string) []map[string]string {
	c := st.cfg
	base := func(m map[string]string) map[string]string {
		m["chain"] = "prerouting"
		m["in-interface-list"] = c.LanList
		return m
	}
	mark := st.cfg.ConnMark
	return []map[string]string{
		base(map[string]string{"action": "mark-routing", "new-routing-mark": table, "passthrough": "no", "connection-mark": mark, "comment": manglePref + "1 route marked"}),
		base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "dst-address-list": listForce, "comment": manglePref + "2 always-vpn services"}),
		base(map[string]string{"action": "accept", "connection-state": "new", "connection-mark": "no-mark", "src-address-list": listDirect, "comment": manglePref + "3 direct devices"}),
		base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "dst-address-list": c.ListName, "comment": manglePref + "4 blocked sites"}),
		base(map[string]string{"action": "mark-connection", "new-connection-mark": mark, "passthrough": "yes", "connection-state": "new", "src-address-list": listAllVPN, "dst-address-list": "!" + listNoVPN, "comment": manglePref + "5 vpn devices"}),
		base(map[string]string{"action": "mark-routing", "new-routing-mark": table, "passthrough": "no", "connection-mark": mark, "comment": manglePref + "6 route new"}),
	}
}

// ensureMangle makes the router's mangle rules match desiredMangle; old V2rayMik rules are disabled.
func ensureMangle(st *State, ros *Ros) (bool, error) {
	table := routeTable(st, ros)
	want := desiredMangle(st, table)
	rules, err := ros.list("/ip/firewall/mangle", nil)
	if err != nil {
		return false, err
	}
	var ours []rosItem
	for _, r := range rules {
		if strings.HasPrefix(r["comment"], manglePref) {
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
			if boolish(ours[i][k]) != boolish(v) {
				same = false
				break
			}
		}
	}
	changed := false
	if !same {
		if err := replaceRules(ros, "/ip/firewall/mangle", ours, want); err != nil {
			return false, err
		}
		changed = true
	}
	if err := fixFasttrack(ros, "/ip/firewall/filter"); err != nil {
		return changed, err
	}
	if err := ensureBlackhole(ros, "/ip/route", "0.0.0.0/0", table); err != nil {
		return changed, fmt.Errorf("blackhole: %v", err)
	}
	migrated := false
	for _, r := range rules {
		if (r["comment"] == "mik-russia-inside-conn" || r["comment"] == "mik-russia-inside-route") && boolish(r["disabled"]) != "true" {
			if err := ros.set("/ip/firewall/mangle", r[".id"], map[string]string{"disabled": "yes"}); err != nil {
				return changed, err
			}
			changed, migrated = true, true
		}
	}
	if migrated || changed {
		// long-lived connections (apps, websockets) marked by old rules would stay unrouted — drop them, they reconnect
		for _, old := range []string{"mik-conn"} {
			if old == st.cfg.ConnMark {
				continue
			}
			conns, err := ros.list("/ip/firewall/connection", map[string][]string{"connection-mark": {old}})
			if err == nil {
				for _, cn := range conns {
					_ = ros.remove("/ip/firewall/connection", cn[".id"])
				}
			}
		}
	}
	return changed, nil
}

// syncList makes a static address-list contain exactly want (address → comment) for entries with our comment prefix.
func syncList(ros *Ros, list, prefix string, want map[string]string) (int, int, error) {
	return syncListFam(ros, "/ip/firewall/address-list", list, prefix, want)
}

func syncListFam(ros *Ros, path, list, prefix string, want map[string]string) (int, int, error) {
	items, err := ros.list(path, map[string][]string{"list": {list}})
	if err != nil {
		return 0, 0, err
	}
	have := map[string]bool{}
	removed := 0
	for _, it := range items {
		if it["dynamic"] == "true" {
			continue
		}
		a := normCIDR(it["address"])
		if _, ok := want[a]; ok && !have[a] {
			have[a] = true
			continue
		}
		if strings.HasPrefix(it["comment"], prefix) {
			if err := ros.remove(path, it[".id"]); err != nil {
				return 0, removed, err
			}
			removed++
		}
	}
	added := 0
	for a, cm := range want {
		if have[a] {
			continue
		}
		if err := ros.add(path, map[string]string{"list": list, "address": a, "comment": cm}); err != nil {
			return added, removed, fmt.Errorf("%s %s: %v", list, a, err)
		}
		added++
	}
	return added, removed, nil
}

func normMAC(m string) string { return strings.ToUpper(strings.TrimSpace(m)) }

// syncDevices reads DHCP leases, applies hostname inheritance, pins IPs and fills device address-lists.
func syncDevices(st *State, ros *Ros) error {
	leases, err := ros.list("/ip/dhcp-server/lease", nil)
	if err != nil {
		return err
	}
	ov := st.ov
	// inheritance: a new MAC with the name of a known non-normal device takes over its mode
	ov.mu.Lock()
	byName := map[string]*Device{}
	for _, d := range ov.Devices {
		if d.Name != "" {
			byName[strings.ToLower(d.Name)] = d
		}
	}
	ov.mu.Unlock()
	present := map[string]bool{}
	for _, l := range leases {
		if l["status"] == "bound" {
			present[normMAC(l["mac-address"])] = true
		}
	}
	var views []DeviceView
	for _, l := range leases {
		mac := normMAC(l["mac-address"])
		if mac == "" {
			continue
		}
		name := l["host-name"]
		if name == "" {
			name = l["comment"]
		}
		mode := ov.deviceMode(mac)
		if mode == modeNormal && name != "" {
			if old := byName[strings.ToLower(name)]; old != nil && old.MAC != mac && !present[old.MAC] {
				ov.mu.Lock()
				delete(ov.Devices, old.MAC)
				ov.mu.Unlock()
				ov.setDeviceMode(mac, name, l["address"], old.Mode)
				mode = old.Mode
				st.event("устройство %s сменило MAC (%s → %s), режим сохранён", name, old.MAC, mac)
			}
		}
		if mode != modeNormal {
			if l["dynamic"] == "true" {
				_ = ros.do("POST", "/ip/dhcp-server/lease/make-static", map[string]string{"numbers": l[".id"]}, nil)
			}
			ov.setDeviceMode(mac, name, l["address"], mode)
		}
		views = append(views, DeviceView{MAC: mac, Name: name, IP: l["address"], Mode: mode, Active: l["status"] == "bound"})
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Active != views[j].Active {
			return views[i].Active
		}
		return strings.ToLower(views[i].Name) < strings.ToLower(views[j].Name)
	})
	st.mu.Lock()
	st.devices = views
	st.mu.Unlock()

	wantDirect, wantVPN := map[string]string{}, map[string]string{}
	ov.mu.Lock()
	for _, d := range ov.Devices {
		if net.ParseIP(d.IP) == nil {
			continue
		}
		ip := normCIDR(d.IP)
		switch d.Mode {
		case modeDirect:
			wantDirect[ip] = commentDev + " " + d.Name
		case modeVPN:
			wantVPN[ip] = commentDev + " " + d.Name
		}
	}
	ov.mu.Unlock()
	if _, _, err := syncList(ros, listDirect, commentDev, wantDirect); err != nil {
		return err
	}
	_, _, err = syncList(ros, listAllVPN, commentDev, wantVPN)
	return err
}

// ensureLocalNoVPN добавляет локальные сети IPv4 в zr-novpn (только добавляет, ничего не удаляет).
func ensureLocalNoVPN(ros *Ros) bool {
	ok := true
	for _, n := range localNets {
		a := normCIDR(n)
		items, err := ros.list("/ip/firewall/address-list", map[string][]string{"list": {listNoVPN}, "address": {a}})
		if err != nil {
			ok = false
			continue
		}
		if len(items) == 0 {
			if err := ros.add("/ip/firewall/address-list", map[string]string{"list": listNoVPN, "address": a, "comment": commentLAN}); err != nil {
				ok = false
			}
		}
	}
	return ok
}

// syncNoVPN keeps zr-novpn = Russian networks + local networks (only needed when a device is in "vpn" mode).
func syncNoVPN(st *State, ros *Ros) error {
	want := map[string]string{}
	for _, n := range localNets {
		want[normCIDR(n)] = commentLAN
	}
	b, err := download(ruSource, st)
	if err != nil {
		// Без списка РФ-сетей локальные сети всё равно должны быть в zr-novpn
		// (иначе режим «всё через VPN» утянет в туннель домашнюю сеть). Только добавляем, ничего не удаляем.
		if items, e2 := ros.list("/ip/firewall/address-list", map[string][]string{"list": {listNoVPN}}); e2 == nil {
			have := map[string]bool{}
			for _, it := range items {
				have[normCIDR(it["address"])] = true
			}
			for a, cm := range want {
				if !have[a] {
					_ = ros.add("/ip/firewall/address-list", map[string]string{"list": listNoVPN, "address": a, "comment": cm})
				}
			}
		}
		return err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	n := 0
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, ipn, err := net.ParseCIDR(s); err == nil && ipn.IP.To4() != nil {
			want[ipn.String()] = commentRU
			n++
		}
	}
	if n < 1000 {
		return fmt.Errorf("RU list too small (%d)", n)
	}
	added, removed, err := syncList(ros, listNoVPN, "zr:", want)
	if err == nil && added+removed > 0 {
		st.event("российские сети для режима «всё через VPN»: +%d −%d", added, removed)
	}
	return err
}

func routerLoop(st *State, ros *Ros) {
	time.Sleep(20 * time.Second)
	var ruSynced, ru6Synced time.Time
	lastV6Err := ""
	localOK := false
	for {
		// локальные сети должны быть в zr-novpn РАНЬШЕ, чем устройство попадёт в режим «всё через VPN» (иначе до загрузки списка РФ
		// оно теряет доступ к роутеру и этой странице)
		if !localOK && st.ov.anyMode(modeVPN) {
			localOK = ensureLocalNoVPN(ros)
		}
		if changed, err := ensureMangle(st, ros); err != nil {
			st.event("правила маршрутизации: %v", err)
		} else if changed {
			st.event("правила маршрутизации на роутере обновлены")
		}
		if err := syncDevices(st, ros); err != nil {
			st.event("устройства: %v", err)
		}
		v6, err := ensureV6(st, ros)
		if err != nil && err.Error() != lastV6Err {
			st.event("IPv6: %v", err)
		}
		if err != nil {
			lastV6Err = err.Error()
		} else {
			lastV6Err = ""
		}
		st.mu.Lock()
		st.v6On = v6
		st.mu.Unlock()
		if v6 && st.ov.anyMode(modeVPN) && time.Since(ru6Synced) > 24*time.Hour {
			if err := syncNoVPN6(st, ros); err != nil {
				st.event("российские сети v6: %v", err)
			} else {
				ru6Synced = time.Now()
			}
		}
		if st.ov.anyMode(modeVPN) && time.Since(ruSynced) > 24*time.Hour {
			if err := syncNoVPN(st, ros); err != nil {
				st.event("российские сети: %v", err)
			} else {
				ruSynced = time.Now()
			}
		}
		select {
		case <-time.After(30 * time.Second):
		case <-routerNow:
		}
	}
}

var routerNow = make(chan struct{}, 1)

func kickRouter() {
	select {
	case routerNow <- struct{}{}:
	default:
	}
}
