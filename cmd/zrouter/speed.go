package main

// Exit speed test: 4-stream download (5 s after 1.5 s warm-up) through each exit (its probe inbound) and directly.
// Once a day at night and on the button. The order does not change by itself — only by «упорядочить по скорости».

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Cloudflare отвечает 403 на запросы от 100 МБ, поэтому каждый поток при необходимости повторяет запрос по 50 МБ.
// Замер: speedStreams параллельных скачиваний, первые speedWarm не считаются (рукопожатия и разгон TCP),
// потом speedWindow считаются байты. Так результат близок к тому, что видит браузер, и не зависит от задержки до сервера.
var speedURL = "https://speed.cloudflare.com/__down?bytes=50000000"

const (
	speedStreams = 4
	speedWarm    = 1500 * time.Millisecond
	speedWindow  = 5 * time.Second
)

type speedState struct {
	mu      sync.Mutex
	mbps    map[string]float64 // node addr or "direct" → Mbit/s (0 = failed)
	at      time.Time
	running bool
}

var speeds = &speedState{mbps: map[string]float64{}}

func measure(c *http.Client) float64 {
	var total atomic.Int64
	start := time.Now()
	warmEnd, end := start.Add(speedWarm), start.Add(speedWarm+speedWindow)
	var counted atomic.Int64 // байты, полученные после разгона
	var wg sync.WaitGroup
	var okStreams atomic.Int32
	for k := 0; k < speedStreams; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithDeadline(context.Background(), end.Add(2*time.Second))
			defer cancel()
			buf := make([]byte, 64<<10)
			first := true
			for time.Now().Before(end) {
				req, err := http.NewRequestWithContext(ctx, "GET", speedURL, nil)
				if err != nil {
					return
				}
				resp, err := c.Do(req)
				if err != nil {
					return
				}
				if resp.StatusCode != 200 {
					resp.Body.Close()
					return
				}
				if first {
					okStreams.Add(1)
					first = false
				}
				for {
					n, err := resp.Body.Read(buf)
					now := time.Now()
					if n > 0 {
						total.Add(int64(n))
						if now.After(warmEnd) && now.Before(end) {
							counted.Add(int64(n))
						}
					}
					if err != nil || !now.Before(end) {
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if okStreams.Load() == 0 || total.Load() < 1<<20 || time.Now().Before(end) {
		// не набрали окно (файл кончился или оборвался) — честно считаем по всему времени
		if total.Load() < 1<<20 {
			return 0
		}
		sec := time.Since(start).Seconds()
		return float64(total.Load()) * 8 / sec / 1e6
	}
	return float64(counted.Load()) * 8 / speedWindow.Seconds() / 1e6
}

func runSpeedTest(st *State) {
	speeds.mu.Lock()
	if speeds.running {
		speeds.mu.Unlock()
		return
	}
	speeds.running = true
	speeds.mu.Unlock()
	defer func() { speeds.mu.Lock(); speeds.running = false; speeds.mu.Unlock() }()

	st.mu.Lock()
	nodes := append([]Node{}, st.nodes...)
	st.mu.Unlock()
	res := map[string]float64{}
	res["direct"] = measure(&http.Client{})
	for i, n := range nodes {
		res[n.addr()] = measure(proxyClient(probeBasePort+i, 0))
	}
	speeds.mu.Lock()
	speeds.mbps, speeds.at = res, time.Now()
	speeds.mu.Unlock()
	best, bestV := "", 0.0
	for _, n := range nodes {
		if v := res[n.addr()]; v > bestV {
			best, bestV = n.Name, v
		}
	}
	st.event("замер скорости: напрямую %s, быстрее всех %s (%s)", fmtSpeed(res["direct"]), best, fmtSpeed(bestV))
}

func fmtSpeed(v float64) string {
	if v <= 0 {
		return "—"
	}
	if v < 10 {
		return fmt.Sprintf("%.1f Мбит/с", v)
	}
	return fmt.Sprintf("%.0f Мбит/с", v)
}

func speedView() (map[string]float64, string, bool) {
	speeds.mu.Lock()
	defer speeds.mu.Unlock()
	m := map[string]float64{}
	for k, v := range speeds.mbps {
		m[k] = v
	}
	at := ""
	if !speeds.at.IsZero() {
		at = speeds.at.Format("02.01 15:04")
	}
	return m, at, speeds.running
}

// speedLoop: nightly test at 05:30.
func speedLoop(st *State) {
	time.Sleep(5 * time.Minute)
	for {
		time.Sleep(time.Until(nextAt("05:30", time.Now())))
		runSpeedTest(st)
	}
}

// order helpers for the «Выходы» tab: the order is saved as a list of host:port.
func currentOrder(st *State) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []string
	for _, n := range st.nodes {
		out = append(out, n.addr())
	}
	return out
}

func sortBySpeed(order []string) []string {
	m, _, _ := speedView()
	out := append([]string{}, order...)
	sort.SliceStable(out, func(i, j int) bool { return m[out[i]] > m[out[j]] })
	return out
}

func (st *State) pageOrder() bool {
	return st.set != nil && len(st.set.get().NodePriority) > 0
}

// priority: the page order wins over NODE_PRIORITY.
func (st *State) priority() []string {
	if st.set != nil {
		if p := st.set.get().NodePriority; len(p) > 0 {
			return p
		}
	}
	return st.cfg.Priority
}

var subNow = make(chan struct{}, 1)

func kickSub() {
	select {
	case subNow <- struct{}{}:
	default:
	}
}

// dropDisabled removes exits switched off on the page (never all of them).
func (st *State) dropDisabled(nodes []Node) []Node {
	if st.set == nil {
		return nodes
	}
	off := map[string]bool{}
	for _, a := range st.set.get().Disabled {
		off[a] = true
	}
	if len(off) == 0 {
		return nodes
	}
	var out []Node
	for _, n := range nodes {
		if !off[n.addr()] {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nodes
	}
	return out
}

// firstSpeedSort: right after setup (or a new subscription) — wait for the exits, measure once,
// order by speed. Later the order changes only by hand.
func firstSpeedSort(st *State, set *Settings) {
	for i := 0; i < 40; i++ { // up to ~4 min for the subscription and first health checks
		time.Sleep(6 * time.Second)
		st.mu.Lock()
		ok := len(st.nodes) > 0 && st.active >= 0
		st.mu.Unlock()
		if ok {
			break
		}
	}
	time.Sleep(20 * time.Second)
	runSpeedTest(st)
	if _, at, _ := speedView(); at == "" {
		return
	}
	order := sortBySpeed(currentOrder(st))
	set.update(func(s *SettingsData) { s.NodePriority = order })
	st.event("выходы упорядочены по скорости (первый замер)")
	kickSub()
}
