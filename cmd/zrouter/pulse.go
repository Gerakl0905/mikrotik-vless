package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Overrides are user decisions that list sync must respect. Persisted in DATA_DIR.
type Overrides struct {
	mu       sync.Mutex
	path     string
	Excluded map[string]bool    `json:"excluded"` // never route these domains via VPN
	Pinned   string             `json:"pinned"`   // "host:port" of a manually chosen exit, "" = auto
	Services map[string]bool    `json:"services"` // page «Сервисы»: id → on/off (absent = default)
	Devices  map[string]*Device `json:"devices"`  // MAC → non-normal mode
}

func (o *Overrides) pinned() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.Pinned
}

func (o *Overrides) setPinned(hp string) {
	o.mu.Lock()
	o.Pinned = hp
	o.save()
	o.mu.Unlock()
}

func loadOverrides(dir string) *Overrides {
	o := &Overrides{path: filepath.Join(dir, "overrides.json"), Excluded: map[string]bool{}}
	if b, err := os.ReadFile(o.path); err == nil {
		_ = json.Unmarshal(b, o)
		if o.Excluded == nil {
			o.Excluded = map[string]bool{}
		}
	}
	return o
}

func (o *Overrides) save() {
	b, _ := json.MarshalIndent(o, "", "  ")
	_ = writeFileAtomic(o.path, b)
}

func (o *Overrides) isExcluded(d string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.Excluded[d]
}

type Command struct {
	ID   string `json:"id"`
	Type string `json:"type"` // add_domain | remove_domain | sync_lists
	Arg  string `json:"arg"`
}

type pulseReply struct {
	Commands []Command `json:"commands"`
}

type nodeStatus struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	NodeHealth
}

type Status struct {
	RouterID    string       `json:"router_id"`
	Pinned      string       `json:"pinned,omitempty"`
	Version     string       `json:"version"`
	Uptime      string       `json:"uptime"`
	Active      string       `json:"active"`
	Nodes       []nodeStatus `json:"nodes"`
	ListDomains int          `json:"list_domains"`
	ListIPs     int          `json:"list_ips"`
	ListsSynced time.Time    `json:"lists_synced"`
	ListsErr    string       `json:"lists_error,omitempty"`
	Events      []Event      `json:"events"`
	AutoAdded   []AutoAdded  `json:"auto_added,omitempty"`
	DNS         DNSStatus    `json:"dns"`
	IPv6        []string     `json:"ipv6,omitempty"`
	DetectOn    bool         `json:"detect_on"`
	DetectDry   bool         `json:"detect_dry_run,omitempty"`
	Done        []string     `json:"done,omitempty"`
}

func (st *State) status(withEvents bool) Status {
	st.mu.Lock()
	defer st.mu.Unlock()
	s := Status{
		RouterID: st.cfg.RouterID, Version: version,
		Uptime:      time.Since(st.started).Round(time.Second).String(),
		ListDomains: st.listDomains, ListIPs: st.listIPs,
		ListsSynced: st.listsSynced, ListsErr: st.listsErr,
	}
	if st.active >= 0 && st.active < len(st.nodes) {
		s.Active = st.nodes[st.active].Name
	}
	s.Pinned = st.ov.pinned()
	for i, n := range st.nodes {
		s.Nodes = append(s.Nodes, nodeStatus{Name: n.Name, Addr: n.addr(), NodeHealth: st.health[i]})
	}
	if withEvents {
		s.Events = append([]Event(nil), st.events...)
	}
	s.DetectOn, s.DetectDry = st.cfg.DetectOn && st.cfg.RosUser != "", st.cfg.DetectDryRun
	if st.v6On {
		s.IPv6 = append([]string{}, st.v6Prefixes...)
	}
	st.mu.Unlock()
	s.DNS = st.dns.view()
	st.mu.Lock()
	return s
}

func execCommand(st *State, ros *Ros, ov *Overrides, cmd Command) error {
	d := strings.ToLower(strings.TrimSpace(cmd.Arg))
	switch cmd.Type {
	case "add_domain":
		if !domainRe.MatchString(d) {
			return fmt.Errorf("bad domain %q", cmd.Arg)
		}
		ov.mu.Lock()
		delete(ov.Excluded, d)
		ov.save()
		ov.mu.Unlock()
		items, err := ros.list("/ip/dns/static", map[string][]string{"name": {d}})
		if err != nil {
			return err
		}
		for _, it := range items {
			if it["type"] == "FWD" && it["address-list"] != "" {
				return nil // already routed via VPN
			}
		}
		st.event("добавлен вручную: %s", d)
		st.det.addStatic(d)
		return ros.add("/ip/dns/static", st.fwdEntry(d, commentManual))
	case "remove_domain":
		if !domainRe.MatchString(d) {
			return fmt.Errorf("bad domain %q", cmd.Arg)
		}
		ov.mu.Lock()
		ov.Excluded[d] = true
		ov.save()
		ov.mu.Unlock()
		if err := undoAuto(st, ros, d); err != nil {
			return err
		}
		st.det.forget(d)
		st.det.save()
		st.event("убран из VPN: %s", d)
		return nil
	case "set_exit":
		st.ov.setPinned(strings.TrimSpace(cmd.Arg))
		st.event("выход выбран вручную: %s", orAuto(cmd.Arg))
		return nil
	case "sync_lists":
		return syncLists(st, ros)
	}
	return fmt.Errorf("unknown command %q", cmd.Type)
}

// pulseLoop posts status to the server (MSK) and runs the commands it returns.
func pulseLoop(st *State, ros *Ros, ov *Overrides) {
	c := st.cfg
	if c.PulseURL == "" {
		return
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	var done []string
	for {
		s := st.status(false)
		st.mu.Lock()
		s.Events = append([]Event(nil), st.outbox...)
		st.mu.Unlock()
		sort.Slice(s.Events, func(i, j int) bool { return s.Events[i].At.Before(s.Events[j].At) })
		s.Done = done
		body, _ := json.Marshal(s)
		req, _ := http.NewRequest("POST", c.PulseURL, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.PulseToken)
		resp, err := hc.Do(req)
		if err == nil && resp.StatusCode == 200 {
			var rep pulseReply
			_ = json.NewDecoder(resp.Body).Decode(&rep)
			resp.Body.Close()
			// drop exactly what was sent (new events may have arrived, old ones may have been trimmed)
			var lastSent int64
			for _, e := range s.Events {
				if e.Seq > lastSent {
					lastSent = e.Seq
				}
			}
			st.mu.Lock()
			keep := st.outbox[:0:0]
			for _, e := range st.outbox {
				if e.Seq > lastSent {
					keep = append(keep, e)
				}
			}
			st.outbox = keep
			st.mu.Unlock()
			done = nil
			for _, cmd := range rep.Commands {
				if err := execCommand(st, ros, ov, cmd); err != nil {
					st.event("команда %s %s: %v", cmd.Type, cmd.Arg, err)
				}
				done = append(done, cmd.ID)
			}
		} else if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(c.PulseEvery)
	}
}

func orAuto(s string) string {
	if strings.TrimSpace(s) == "" {
		return "авто"
	}
	return s
}
