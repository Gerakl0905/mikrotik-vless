package main

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"
)

type NodeHealth struct {
	OK        bool      `json:"ok"`
	Fails     int       `json:"fails"`
	OKs       int       `json:"oks"`
	LatencyMs int64     `json:"latency_ms"`
	LastErr   string    `json:"last_error,omitempty"`
	Checked   time.Time `json:"checked"`
}

type Event struct {
	At  time.Time `json:"at"`
	Msg string    `json:"msg"`
	Seq int64     `json:"-"`
}

// State is shared between loops.
type State struct {
	mu      sync.Mutex
	cfg     Config
	xray    *Xray
	nodes   []Node
	health  []NodeHealth
	active  int // index in nodes, -1 = none healthy
	events  []Event
	started time.Time

	listDomains, listIPs int
	listsSynced          time.Time
	listsErr             string
	outbox               []Event // events not yet delivered by pulse
	ov                   *Overrides
	det                  *Detector
	devices              []DeviceView
	dns                  *DNSGuard
	v6Prefixes           []string
	v6On                 bool
	latest               string
	set                  *Settings
	sb                   *SingBox
	sbSkipped            int    // Hysteria2/TUIC nodes skipped (lite image)
	allNodes             []Node // whole subscription (incl. exits switched off on the page)
	gen                  int    // node list generation (probes started on an older list are dropped)
	evSeq                int64
}

func newState(c Config) *State {
	s := &State{cfg: c, active: 0, started: time.Now(), ov: loadOverrides(c.DataDir), det: loadDetector(c.DataDir), dns: &DNSGuard{active: -1}}
	s.xray = &Xray{bin: c.XrayBin, state: s}
	if singboxAvailable() {
		s.sb = &SingBox{state: s}
	}
	return s
}

func (s *State) event(format string, a ...any) {
	msg := redactURLs(fmt.Sprintf(format, a...))
	log.Print(msg)
	s.mu.Lock()
	s.evSeq++
	e := Event{At: time.Now(), Msg: msg, Seq: s.evSeq}
	s.events = append(s.events, e)
	if len(s.events) > 200 {
		s.events = s.events[len(s.events)-200:]
	}
	s.outbox = append(s.outbox, e)
	if len(s.outbox) > 100 {
		s.outbox = s.outbox[len(s.outbox)-100:]
	}
	s.mu.Unlock()
}

// setNodes replaces the node list (keeping health of nodes that did not change).
func (s *State) setNodes(nodes []Node) {
	s.mu.Lock()
	oldH := map[string]NodeHealth{}
	for i, n := range s.nodes {
		oldH[n.key()] = s.health[i]
	}
	activeKey := ""
	if s.active >= 0 && s.active < len(s.nodes) {
		activeKey = s.nodes[s.active].key()
	}
	same := len(nodes) == len(s.nodes)
	health := make([]NodeHealth, len(nodes))
	newActive := 0
	if s.active < 0 && len(s.nodes) > 0 {
		newActive = -1 // nothing was healthy: stay "none" until the health loop finds a working exit
	}
	for i, n := range nodes {
		health[i] = oldH[n.key()]
		if same && n.conf() != s.nodes[i].conf() {
			same = false
		}
		if n.key() == activeKey {
			newActive = i
		}
	}
	prevNodes, prevHealth, prevActive, prevGen := s.nodes, s.health, s.active, s.gen
	s.nodes, s.health, s.active = nodes, health, newActive
	if !same {
		s.gen++
	}
	s.mu.Unlock()
	if !same {
		names := make([]string, len(nodes))
		for i, n := range nodes {
			names[i] = n.Name
		}
		s.event("nodes: %v", names)
		if err := s.applyXray(); err != nil && len(prevNodes) > 0 {
			// новый список не принят Xray (он продолжает работать по старому конфигу): возвращаем прежнее состояние,
			// иначе порты проверок и выбор выхода сопоставятся с чужими серверами
			s.mu.Lock()
			s.nodes, s.health, s.active, s.gen = prevNodes, prevHealth, prevActive, prevGen
			s.mu.Unlock()
			s.event("новый список серверов не применён, оставлен прежний")
			_ = s.applyXray() // вернуть и sing-box, и Xray к прежней конфигурации (sing-box мог уже остановиться)
		}
	}
}

func (s *State) applyXray() error {
	s.mu.Lock()
	nodes := append([]Node(nil), s.nodes...)
	active := s.active
	s.mu.Unlock()
	assignSBPorts(nodes)
	if s.sb != nil {
		sbCfg, _ := buildSingboxConfig(nodes)
		if err := s.sb.Apply(sbCfg); err != nil {
			s.event("sing-box: %v (его серверы пока не используются)", err)
			// keep indices (probes and health use them); their local port now refuses connections
			for i := range nodes {
				if isSBProto(nodes[i].Proto) {
					nodes[i].sbPort = 9
				}
			}
		}
	}
	cfg, err := buildXrayConfig(nodes, active)
	if err == nil {
		err = s.xray.Apply(cfg)
	}
	if err != nil {
		s.event("xray apply: %v", err)
	}
	return err
}

func proxyClient(port int, timeout time.Duration) *http.Client {
	u, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
	}
}

// mainProxyClient returns a client through the active node, or nil if none.
func (s *State) mainProxyClient(timeout time.Duration) *http.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active < 0 || len(s.nodes) == 0 {
		return nil
	}
	return proxyClient(mainSocksPort, timeout)
}

func probe(port int, target string, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	resp, err := proxyClient(port, timeout).Get(target)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != 204 && resp.StatusCode != 200 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return time.Since(start), nil
}

// healthLoop probes every node through its own inbound and picks the active one:
// the highest-priority node that is up. Going down needs FailsToDown fails,
// returning to a higher-priority node needs OKsToReturn successes in a row.
func healthLoop(s *State) {
	c := s.cfg
	for {
		s.mu.Lock()
		n := len(s.nodes)
		gen := s.gen
		s.mu.Unlock()
		if n == 0 {
			time.Sleep(3 * time.Second)
			continue
		}
		type res struct {
			i   int
			d   time.Duration
			err error
		}
		ch := make(chan res, n)
		for i := 0; i < n; i++ {
			go func(i int) {
				d, err := probe(probeBasePort+i, c.CheckURL, c.CheckTimeout)
				ch <- res{i, d, err}
			}(i)
		}
		s.mu.Lock()
		if len(s.health) != n || s.gen != gen { // nodes replaced meanwhile
			s.mu.Unlock()
			for i := 0; i < n; i++ {
				<-ch
			}
			continue
		}
		s.mu.Unlock()
		results := make([]res, n)
		for i := 0; i < n; i++ {
			r := <-ch
			results[r.i] = r
		}

		s.mu.Lock()
		if len(s.health) != n || s.gen != gen { // nodes replaced or reordered while probing
			s.mu.Unlock()
			continue
		}
		for _, r := range results {
			h := &s.health[r.i]
			h.Checked = time.Now()
			if r.err == nil {
				h.OKs++
				h.Fails = 0
				h.LatencyMs = r.d.Milliseconds()
				h.LastErr = ""
				if !h.OK && h.OKs >= 1 {
					h.OK = true
				}
			} else {
				h.Fails++
				h.OKs = 0
				h.LastErr = r.err.Error()
				if h.Fails >= c.FailsToDown {
					h.OK = false
				}
			}
		}
		prev := s.active
		next := -1
		if pin := s.ov.pinned(); pin != "" {
			for i, n := range s.nodes {
				if n.addr() == pin && s.health[i].OK {
					next = i
				}
			}
		}
		for i := range s.health {
			if next >= 0 {
				break
			}
			h := s.health[i]
			if !h.OK {
				continue
			}
			// a node above the current one must be stable before we go back to it
			if prev >= 0 && i < prev && s.health[prev].OK && h.OKs < c.OKsToReturn {
				continue
			}
			next = i
			break
		}
		changed := next != prev
		var prevName, nextName string
		if prev >= 0 && prev < len(s.nodes) {
			prevName = s.nodes[prev].Name
		}
		if next >= 0 {
			nextName = s.nodes[next].Name
			s.active = next
		} else {
			s.active = -1
		}
		s.mu.Unlock()

		if changed {
			switch {
			case next < 0:
				// right after boot the router may have no internet yet — don't raise a false alarm
				if time.Since(s.started) > 2*time.Minute {
					s.event("ALERT: все выходы недоступны (последний: %s)", prevName)
				}
			case prev < 0:
				if time.Since(s.started) > 2*time.Minute {
					s.event("выход восстановлен: %s", nextName)
				}
				s.applyXray()
			default:
				s.event("смена выхода: %s → %s", prevName, nextName)
				s.applyXray()
			}
		}
		select {
		case <-time.After(c.CheckEvery):
		case <-healthNow:
		}
	}
}

// healthNow wakes the health loop early (e.g. after a manual exit choice).
var healthNow = make(chan struct{}, 1)

func kickHealth() {
	select {
	case healthNow <- struct{}{}:
	default:
	}
}

// redactURLs hides paths of URLs in messages (subscription link, DoH path and bot token are secrets):
// "https://sub.example.com/api/sub/XYZ" → "https://sub.example.com/…".
var urlRe = regexp.MustCompile(`(https?://[^/?#\s"']+)[/?#][^\s"']*`)

func redactURLs(s string) string {
	s = userinfoRe.ReplaceAllString(s, "${1}***@")
	return urlRe.ReplaceAllString(s, "$1/…")
}

// userinfoRe: https://user:pass@host — логин и пароль внутри адреса тоже секрет
var userinfoRe = regexp.MustCompile(`(https?://)[^/?#\s"'@]+@`)
