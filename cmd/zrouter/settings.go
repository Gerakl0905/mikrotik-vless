package main

// Settings made on the page (setup wizard, access lock, own Telegram bot, updates).
// Env values (SUB_URL, NODE_PRIORITY…) win over the page when set — old installs keep working.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Settings struct {
	mu    sync.Mutex
	path  string
	d     SettingsData
	onErr func(error) // вызывается, если настройки не удалось записать на диск (например, нет места)
}

type SettingsData struct {
	SubURL       string   `json:"sub_url,omitempty"`
	NodePriority []string `json:"node_priority,omitempty"`
	BotToken     string   `json:"bot_token,omitempty"`
	BotChat      string   `json:"bot_chat,omitempty"`
	AutoUpdate   bool     `json:"auto_update"`
	UpdateTime   string   `json:"update_time,omitempty"` // "04:00"
	Admins       []string `json:"admins,omitempty"`      // MACs allowed to open the page when locked
	Locked       bool     `json:"locked"`
	UpdateAt     string   `json:"update_at,omitempty"`   // one-off "tonight" update: RFC3339
	UpdateTo     string   `json:"update_to,omitempty"`   // version the scheduled update was for
	BadVersion   string   `json:"bad_version,omitempty"` // rolled back from: auto-update skips it
	DoHOrder     []string `json:"doh_order,omitempty"`   // DNS tab; empty = automatic order
	SubUA        string   `json:"sub_ua,omitempty"`      // "" / "happ" | "router" | custom User-Agent
	Disabled     []string `json:"disabled,omitempty"`    // host:port of exits not to use
	PassHash     string   `json:"pass_hash,omitempty"`   // optional page password (PBKDF2-SHA256)
	SessKey      string   `json:"sess_key,omitempty"`    // HMAC key of login cookies
	PingURL      string   `json:"ping_url,omitempty"`    // dead-man's-switch URL (Healthchecks.io, Uptime Kuma push…): GET once a minute while the router works
}

func loadSettings(dir string) *Settings {
	s := &Settings{path: filepath.Join(dir, "settings.json"), d: SettingsData{UpdateTime: "04:00"}}
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, &s.d)
	}
	if s.d.UpdateTime == "" {
		s.d.UpdateTime = "04:00"
	}
	return s
}

func (s *Settings) save() error {
	b, _ := json.MarshalIndent(s.d, "", "  ")
	return writeFileAtomic(s.path, b)
}

// update применяет изменение и сохраняет файл. Если записать не удалось, прежнее состояние остаётся
// (иначе страница сообщила бы об успехе, а после перезапуска защита пропала бы).
func (s *Settings) update(f func(*SettingsData)) {
	s.mu.Lock()
	old := s.d
	old.Admins = append([]string{}, s.d.Admins...)
	old.DoHOrder = append([]string{}, s.d.DoHOrder...)
	old.Disabled = append([]string{}, s.d.Disabled...)
	f(&s.d)
	err := s.save()
	if err != nil {
		s.d = old
	}
	hook := s.onErr
	s.mu.Unlock()
	if err != nil && hook != nil {
		hook(err)
	}
}

func (s *Settings) get() SettingsData {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.d
	c.Admins = append([]string{}, s.d.Admins...)
	c.DoHOrder = append([]string{}, s.d.DoHOrder...)
	c.Disabled = append([]string{}, s.d.Disabled...)
	return c
}

// ---------- access lock ----------

// clientMAC finds the MAC of a LAN client by its IP (DHCP leases known to the controller, then ARP).
func clientMAC(st *State, ros *Ros, r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	st.mu.Lock()
	for _, d := range st.devices {
		if d.IP == ip && d.Active { // сохранённая, но неактивная аренда — не доказательство (адрес могли занять другим устройством)
			st.mu.Unlock()
			return d.MAC
		}
	}
	st.mu.Unlock()
	if ros != nil {
		if arp, err := ros.list("/ip/arp", map[string][]string{"address": {ip}}); err == nil && len(arp) > 0 {
			return normMAC(arp[0]["mac-address"])
		}
	}
	return ""
}

const lockedPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<body style="font-family:system-ui;background:#111;color:#ddd;max-width:640px;margin:40px auto;padding:0 12px">
<h2>Страница закрыта</h2><p>Настройки обхода можно менять только с устройств-администраторов.</p>
<p>Открыть её снова: в терминале роутера (WinBox → New Terminal) выполни</p>
<pre style="background:#1c1c1c;padding:10px;border-radius:6px">/file add name=zr-unlock</pre>
<p><small>Через минуту страница откроется для всех; закрыть снова — кнопкой на ней.</small></p></body>`

func lockGuard(st *State, ros *Ros, set *Settings, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localHost(r.Host) { // DNS rebinding: a public name must not reach this page
			http.Error(w, "открывай страницу по IP-адресу роутера или контейнера", http.StatusMisdirectedRequest)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		}
		if r.Method == http.MethodPost && !sameOrigin(r) {
			http.Error(w, "запрос с чужой страницы отклонён", http.StatusForbidden)
			return
		}
		s := set.get()
		if s.Locked && r.URL.Path != "/health" {
			mac := clientMAC(st, ros, r)
			ok := false
			for _, a := range s.Admins {
				ok = ok || (mac != "" && strings.EqualFold(a, mac))
			}
			if !ok {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, lockedPage)
				return
			}
		}
		if s.PassHash != "" && r.URL.Path != "/health" && r.URL.Path != "/login" && !authed(s, r) {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(w, "нужен вход", http.StatusUnauthorized)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

// localHost: the page is addressed by an IP or a local name (no dots, .lan, .local, .home.arpa).
func localHost(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") {
		return true
	}
	return strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".home.arpa")
}

// sameOrigin: a POST must come from this page itself (CSRF). Browsers send Origin (or at least Referer)
// on every form post, so a request with neither is refused.
func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" || src == "null" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return false
	}
	u, err := url.Parse(src)
	return err == nil && u.Host == r.Host
}

// unlockLoop: ":global zrUnlock yes" in the router terminal opens the page again.
func unlockLoop(st *State, ros *Ros, set *Settings) {
	for {
		time.Sleep(20 * time.Second)
		found := false
		// 1) a file "zr-unlock" (/file add name=zr-unlock) — visible to the REST user on every RouterOS
		if files, err := ros.list("/file", nil); err == nil {
			for _, f := range files {
				if n := strings.TrimSuffix(f["name"], ".txt"); n == "zr-unlock" || strings.HasSuffix(n, "/zr-unlock") {
					_ = ros.remove("/file", f[".id"])
					found = true
				}
			}
		}
		// 2) ":global zrUnlock yes" — works where the REST user can see other users' globals
		if vars, err := ros.list("/system/script/environment", map[string][]string{"name": {"zrUnlock"}}); err == nil {
			for _, v := range vars {
				_ = ros.remove("/system/script/environment", v[".id"])
				found = true
			}
		}
		if found {
			if s := set.get(); s.Locked || s.PassHash != "" {
				set.update(func(s *SettingsData) { s.Locked, s.PassHash, s.SessKey = false, "", "" })
				st.event("страница открыта командой на роутере (блокировка по MAC и пароль сброшены)")
			}
		}
	}
}

// ---------- setup wizard ----------

const setupPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>mikrotik-vless — настройка</title>
<body style="font-family:system-ui;background:#111;color:#ddd;max-width:640px;margin:30px auto;padding:0 12px">
<style>input[type=text]{width:100%;box-sizing:border-box;background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:8px}
button{background:#2d6;border:0;border-radius:6px;padding:9px 16px;font-weight:600}label{display:block;margin:10px 0}</style>
<h2>Настройка обхода</h2>
{{if .Err}}<p style="color:#f66">{{.Err}}</p>{{end}}
<form method="post" action="/setup">
<label>1. Ссылка подписки VPN (https://…) — или сами ссылки серверов (vless://, vmess://, trojan://, ss://), по одной на строку
<textarea name="sub" rows="4" required style="width:100%;box-sizing:border-box;background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:8px">{{.Sub}}</textarea></label>
<label>Как представляться провайдеру подписки: <select name="sub_ua" style="background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:4px">
<option value="happ">как приложение Happ (подходит почти всем)</option><option value="router">как mikrotik-vless</option></select></label>
<label>2. Свой Telegram-бот для уведомлений — <small>необязательно. Токен от @BotFather и твой chat id (узнать: @userinfobot). Боту надо написать /start.</small>
<input type="text" name="bot_token" placeholder="123456:ABC…"><input type="text" name="bot_chat" placeholder="chat id" value="{{.BotChat}}" style="margin-top:6px"></label>
<label><input type="checkbox" name="auto_update"> 3. Обновлять автоматически ночью в <input type="text" name="update_time" value="04:00" style="width:70px"> <small>— по умолчанию выключено: обновление запускает скрипт, скачанный с GitHub. Без галочки обновлять можно кнопкой в «Настройках».</small></label>
<label><input type="checkbox" name="lock"> 4. После настройки закрыть страницу для всех, кроме этого устройства{{if .MAC}} ({{.MAC}}){{end}}</label>
<label>5. Пароль на страницу — <small>необязательно, можно пропустить и задать позже в «Настройках». Не короче 6 символов.</small>
<input type="password" name="page_pass" autocomplete="new-password" style="width:100%;box-sizing:border-box;background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:8px"></label>
<p><small>Сервисы (Telegram, Discord, YouTube, Roblox…) и режимы устройств — на главной странице после настройки.
Если сайт не открывается: в браузере выключи «Безопасный DNS» (DNS over HTTPS) — тогда работает обход роутера.</small></p>
<button>Сохранить и запустить</button></form></body>`

type setupData struct {
	Err, Sub, BotToken, BotChat, MAC string
}

// checkSubscription makes sure the link gives at least one usable node.
func checkSubscription(c Config, u string) (int, error) {
	u = strings.TrimSpace(u)
	if !isInlineLinks(u) {
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
			return 0, fmt.Errorf("это не похоже ни на ссылку подписки, ни на ссылки серверов")
		}
		u = pu.String()
	}
	c.SubURL = u
	body, err := fetchSubscription(c, &http.Client{Timeout: 20 * time.Second})
	if err != nil {
		return 0, fmt.Errorf("подписка не скачалась: %s", redactURLs(err.Error()))
	}
	nodes, err := parseSubscription(body)
	if err != nil {
		return 0, err
	}
	return len(nodes), nil // Hysteria2/TUIC-only is accepted: the controller then asks for the full image on the Settings page
}

// ---------- own Telegram bot ----------

func botLoop(st *State, set *Settings) {
	var last int64 = -1
	for {
		time.Sleep(10 * time.Second)
		s := set.get()
		st.mu.Lock()
		evs := append([]Event{}, st.events...)
		st.mu.Unlock()
		if len(evs) == 0 {
			continue
		}
		top := evs[len(evs)-1].Seq
		if last < 0 || s.BotToken == "" || s.BotChat == "" {
			last = top // start from "now"
			continue
		}
		var lines []string
		for _, e := range evs {
			if e.Seq <= last {
				continue
			}
			for _, p := range forwardPrefixes {
				if strings.HasPrefix(e.Msg, p) {
					lines = append(lines, e.Msg)
					break
				}
			}
		}
		if len(lines) > 0 {
			if err := botSend(st, s.BotToken, s.BotChat, "🛡 роутер: "+strings.Join(lines, "\n")); err != nil {
				continue // retry next round
			}
		}
		last = top
	}
}

// Messages worth a push (the same set the MSK pulse forwards).
var forwardPrefixes = []string{"детектор: ", "смена выхода", "ALERT", "выход восстановлен", "DNS: ", "обновление", "откат"}

func botSend(st *State, token, chat, text string) error {
	body, _ := json.Marshal(map[string]string{"chat_id": chat, "text": text})
	u := "https://api.telegram.org/bot" + token + "/sendMessage"
	try := func(c *http.Client) error {
		resp, err := c.Post(u, "application/json", bytes.NewReader(body))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
			return fmt.Errorf("telegram %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return nil
	}
	// Telegram is blocked in RU: through the tunnel first, direct as a fallback
	if px := st.mainProxyClient(15 * time.Second); px != nil {
		if err := try(px); err == nil {
			return nil
		}
	}
	return try(&http.Client{Timeout: 15 * time.Second})
}

// ---------- updates ----------

func latestVersion(st *State) (string, error) {
	if st.cfg.Base == "" {
		return "", fmt.Errorf("не задан адрес обновлений (ZR_BASE)")
	}
	b, err := download(st.cfg.Base+"/VERSION", st)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// cancelUpdate removes the planned update job from RouterOS.
func cancelUpdate(ros *Ros) {
	old, _ := ros.list("/system/scheduler", map[string][]string{"name": {"zr-update"}})
	for _, o := range old {
		_ = ros.remove("/system/scheduler", o[".id"])
	}
}

// scheduleUpdate asks RouterOS to run update.rsc at `at` (it outlives this container).
func scheduleUpdate(st *State, ros *Ros, at time.Time) error {
	if err := validBase(st.cfg.Base); err != nil {
		return err
	}
	old, _ := ros.list("/system/scheduler", map[string][]string{"name": {"zr-update"}})
	for _, o := range old {
		_ = ros.remove("/system/scheduler", o[".id"])
	}
	at = routerTime(ros, at)
	ev := fmt.Sprintf(`/tool fetch check-certificate=yes url="%s/update.rsc" dst-path=zr-update.rsc; /import zr-update.rsc`, st.cfg.Base)
	return ros.add("/system/scheduler", map[string]string{"name": "zr-update", "start-date": at.Format("2006-01-02"),
		"start-time": at.Format("15:04:05"), "interval": "0s", "on-event": ev, "comment": "mikrotik-vless: обновление"})
}

func nextAt(hhmm string, now time.Time) time.Time {
	t, err := time.ParseInLocation("15:04", hhmm, time.Local)
	if err != nil {
		t, _ = time.ParseInLocation("15:04", "04:00", time.Local)
	}
	at := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, time.Local)
	if !at.After(now.Add(time.Minute)) {
		at = at.Add(24 * time.Hour)
	}
	return at
}

// updateLoop: once an hour checks VERSION; with auto-update on, plans the update for the night.
func updateLoop(st *State, ros *Ros, set *Settings) {
	time.Sleep(3 * time.Minute)
	for {
		if v, err := latestVersion(st); err == nil {
			st.mu.Lock()
			st.latest = v
			st.mu.Unlock()
			s := set.get()
			// an update to UpdateTo was due, but we are still (or again) on another version → it was rolled back
			// The old container is stopped within ~1 min of UpdateAt; if after 3 min we still (or again,
			// after the rollback) run another version, the attempt failed. Until that is decided, the
			// pending attempt is not overwritten.
			pending := false
			if s.UpdateTo != "" && s.UpdateTo != version && s.UpdateAt != "" {
				if at, err := time.Parse(time.RFC3339, s.UpdateAt); err == nil && time.Now().After(at) {
					if time.Since(at) > 3*time.Minute {
						bad := s.UpdateTo
						set.update(func(d *SettingsData) { d.BadVersion, d.UpdateTo, d.UpdateAt = bad, "", "" })
						st.event("откат: версия %s не прошла проверку, автообновление её пропустит", bad)
						s = set.get()
					} else {
						pending = true
					}
				}
			} else if s.UpdateTo == version {
				// We run the new version, but RouterOS checks /health only ~5 min after the update and may still roll
				// back. Keep the record (so the old version can mark this one bad) until the check surely passed.
				if at, err := time.Parse(time.RFC3339, s.UpdateAt); err == nil && time.Since(at) < 15*time.Minute {
					pending = true
				} else {
					set.update(func(d *SettingsData) { d.UpdateTo, d.UpdateAt = "", "" }) // update succeeded
					s = set.get()
				}
			}
			if !pending && v != "" && v != version && v != s.BadVersion && s.AutoUpdate {
				at := nextAt(s.UpdateTime, time.Now())
				if s.UpdateAt != at.Format(time.RFC3339) || s.UpdateTo != v {
					if err := scheduleUpdate(st, ros, at); err == nil {
						set.update(func(s *SettingsData) { s.UpdateAt, s.UpdateTo = at.Format(time.RFC3339), v })
						st.event("обновление %s запланировано на %s", v, at.Format("02.01 15:04"))
					} else {
						st.event("обновление: %v", err)
					}
				}
			}
		}
		time.Sleep(time.Hour)
	}
}

// healthy: an exit works and the router resolves names — used by the post-update check.
func (st *State) healthy() bool {
	st.mu.Lock()
	ok := st.active >= 0 && st.active < len(st.nodes) && st.active < len(st.health) && st.health[st.active].OK
	st.mu.Unlock()
	if !ok {
		return false
	}
	return probeRouter(rosHostOf(st.cfg)) == nil
}

var botTokRe = regexp.MustCompile(`^[0-9]{5,12}:[A-Za-z0-9_-]{30,60}$`)
var botChatRe = regexp.MustCompile(`^(-?[0-9]{3,20}|@[A-Za-z0-9_]{4,32})$`)

var settingsTpl = template.Must(template.New("s").Parse(setupPage))

// validBase: ZR_BASE goes into a RouterOS script, so only a plain https URL is accepted.
var baseRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$`)

func validBase(b string) error {
	if b == "" {
		return fmt.Errorf("не задан адрес обновлений (ZR_BASE)")
	}
	if !baseRe.MatchString(b) {
		return fmt.Errorf("ZR_BASE должен быть простым https-адресом")
	}
	return nil
}

// routerTime converts a moment to the router's own clock: the scheduler takes local date/time of the
// router, whose time zone may differ from the container's (CHR and fresh routers often run UTC).
func routerTime(ros *Ros, at time.Time) time.Time {
	ck, err := ros.obj("/system/clock")
	if err != nil {
		return at.In(time.Local)
	}
	rt, err := time.ParseInLocation("2006-01-02 15:04:05", ck["date"]+" "+ck["time"], time.UTC)
	if err != nil {
		// older RouterOS: "nov/29/2026"
		if rt, err = time.ParseInLocation("Jan/02/2006 15:04:05", strings.Title(ck["date"])+" "+ck["time"], time.UTC); err != nil {
			return at.In(time.Local)
		}
	}
	if rt.Year() < 2025 { // no RTC and no NTP yet: the clock is not usable
		return at.In(time.Local)
	}
	// router wall clock written as if it were UTC, minus real UTC now = router's offset
	off := rt.Sub(time.Now().UTC()).Round(15 * time.Minute)
	return at.UTC().Add(off)
}

// ---------- external monitoring ----------

// validPingURL: only https to a public host name (the page is open to the LAN; no pokes at the router or LAN).
func validPingURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || len(raw) > 300 {
		return fmt.Errorf("нужен https-адрес")
	}
	h := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return fmt.Errorf("адрес из локальной сети не подходит")
		}
	} else if !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") {
		return fmt.Errorf("нужно имя сайта из интернета")
	}
	return nil
}

// pingLoop: while the router works (container up, an exit alive) GET the user's own monitoring URL once a minute;
// when the pings stop, that service alerts the owner. Nothing is sent but an empty GET; no data goes to us.
func pingLoop(st *State, set *Settings) {
	// no redirects, and the connection itself refuses local/private addresses (a public name may resolve to one)
	hc := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{
			Control: func(_, addr string, _ syscall.RawConn) error {
				h, _, _ := net.SplitHostPort(addr)
				if ip := net.ParseIP(h); ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
					return fmt.Errorf("local address refused")
				}
				return nil
			}}).DialContext}}
	for {
		time.Sleep(time.Minute)
		u := set.get().PingURL
		if u == "" || validPingURL(u) != nil || !st.healthy() {
			continue
		}
		resp, err := hc.Get(u)
		if err != nil && !strings.Contains(err.Error(), "local address refused") {
			if px := st.mainProxyClient(20 * time.Second); px != nil {
				px.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
				resp, err = px.Get(u)
			}
		}
		if err == nil {
			resp.Body.Close()
		}
	}
}
