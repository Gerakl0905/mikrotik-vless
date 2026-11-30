package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

var version = "dev"

const page = `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>mikrotik-vless</title>
{{if eq .Tab "main"}}<meta http-equiv="refresh" content="15">{{end}}
<style>` + pageCSS + `</style></head><body>
<h1>mikrotik-vless <small>{{.Version}} · работает {{.Uptime}}</small></h1>
` + navHTML + `
{{if eq .Tab "main"}}
<p>Выход: {{if .Active}}<b class="ok">{{.Active}}</b>{{else}}<b class="bad">нет рабочих выходов</b>{{end}}
· {{if .Pinned}}выбран <b>вручную</b>{{else}}<b>авто</b> по приоритету{{end}} <small>(<a href="/exits">выходы</a>)</small></p>
<p>DNS: <b>{{.DNS.Active}}</b> <small>(<a href="/dns">настроить</a>)</small></p>
<p>IPv6: {{if .IPv6}}<b>включён</b>, тоже идёт по спискам <small>({{range .IPv6}}{{.}} {{end}})</small>{{else}}выключен{{end}}</p>
<p>Списки: доменов {{.ListDomains}}, подсетей {{.ListIPs}}{{if not .ListsSynced.IsZero}} · обновлены {{.ListsSynced.Format "02.01 15:04"}}{{end}}
{{if .ListsErr}}<br><span class="bad">{{.ListsErr}}</span>{{end}}</p>
<p>Версия {{.Version}}{{if .Latest}}{{if ne .Latest .Version}}, доступна <b>{{.Latest}}</b> <small>(<a href="/settings">обновить</a>)</small>{{end}}{{end}}</p>
<h3>События</h3>{{range .Events}}<div><small>{{.At.Format "02.01 15:04:05"}}</small> {{.Msg}}</div>{{end}}
{{end}}

{{if eq .Tab "exits"}}
<p>Выход: {{if .Active}}<b class="ok">{{.Active}}</b>{{else}}<b class="bad">нет рабочих выходов</b>{{end}}
· режим: {{if .Pinned}}<b>вручную</b> <form method="post" action="/select" style="display:inline"><button name="addr" value="">вернуть авто</button></form>{{else}}<b>авто</b> — первый рабочий сверху{{end}}</p>
<table><tr><th>Выход</th><th>Статус</th><th>Задержка</th><th>Скорость</th><th></th></tr>
{{range $i, $n := .Nodes}}<tr class="{{if eq .Name $.Active}}act{{end}}"><td>{{.Name}}{{if .LastErr}}<br><small class="bad">{{.LastErr}}</small>{{end}}</td>
<td>{{if .OK}}<span class="ok">✓</span>{{else}}<span class="bad">✗</span>{{end}}</td>
<td>{{if .OK}}{{.LatencyMs}} мс{{end}}</td><td>{{if .OK}}{{speed $.Speeds .Addr}}{{end}}</td>
<td style="white-space:nowrap"><form method="post" action="/exits" style="display:inline"><button name="up" value="{{.Addr}}" title="выше">↑</button><button name="down" value="{{.Addr}}" title="ниже">↓</button></form>
{{if eq .Addr $.Pinned}}<small>выбран</small>{{else}}<form method="post" action="/select" style="display:inline"><button name="addr" value="{{.Addr}}">выбрать</button></form>{{end}}</td></tr>{{end}}
<tr><td><small>напрямую (без VPN)</small></td><td></td><td></td><td>{{speed $.Speeds "direct"}}</td><td></td></tr></table>
<form method="post" action="/exits" style="margin:10px 0"><button name="speed" value="1">замерить скорость</button>
<button name="sort" value="1">упорядочить по скорости</button>{{if .Set.NodePriority}} <button name="reset" value="1">порядок по умолчанию</button>{{end}}</form>
{{if gt (len .AllNodes) 1}}<h3>Какие серверы использовать</h3>
<form method="post" action="/exits"><input type="hidden" name="use" value="1">
{{range .AllNodes}}<label style="display:block;margin:3px 0"><input type="checkbox" name="on_{{.Addr}}" {{if .On}}checked{{end}}> {{.Name}} <small>{{.Addr}}{{if ne .Proto "vless"}} · {{.Proto}}{{end}}</small></label>{{end}}
<button>сохранить</button> <small>выключенные не проверяются и не используются</small></form>{{end}}
<p><small>{{if .SpeedAt}}Замер {{.SpeedAt}}{{if .SpeedRunning}} — идёт…{{end}}. {{else if .SpeedRunning}}Замер идёт (около минуты)… {{end}}Скорость — скачивание в 4 потока около 5 секунд через каждый выход (как в браузере, без учёта рукопожатий); замеряется раз в сутки ночью и по кнопке. Это ёмкость канала в данный момент, а не гарантия: числа могут плавать на 20–30 %. Порядок сам не меняется.</small></p>
{{end}}

{{if eq .Tab "sites"}}
<form method="post" action="/add"><input name="domain" placeholder="example.com" style="width:220px"> <button>добавить в VPN</button></form>
<p><small>Детектор: {{if .DetectOn}}включён{{if .DetectDry}} (тестовый режим — только пишет, не добавляет){{end}}: сайты, которые не открываются напрямую, но открываются через VPN, добавляются сами.{{else}}выключен{{end}}</small></p>
{{if .AutoAdded}}<table><tr><th>Добавлено автоматически</th><th>Почему</th><th>Когда</th><th></th></tr>
{{range .AutoAdded}}<tr><td>{{.Domain}}<br><small>{{.Host}}</small></td><td><small>{{.Reason}}</small></td><td><small>{{.At.Format "02.01 15:04"}}</small></td>
<td><form method="post" action="/undo"><button name="domain" value="{{.Domain}}">отменить</button></form></td></tr>{{end}}</table>{{else}}<p><small>Детектор пока ничего не добавлял.</small></p>{{end}}
<p><small>Всего в списках: доменов {{.ListDomains}}, подсетей {{.ListIPs}}. Если сайт всё равно не открывается — в браузере выключи «Безопасный DNS» и перезапусти браузер.</small></p>
{{end}}

{{if eq .Tab "services"}}
<p><small>Отмеченные сервисы всегда идут через VPN.</small></p>
<form method="post" action="/services">
{{range .Services}}<label style="display:block;margin:5px 0"><input type="checkbox" name="svc_{{.ID}}" {{if .On}}checked{{end}}> {{.Title}}</label>{{end}}
<button>сохранить</button> <small>списки обновятся в течение минуты</small></form>
{{end}}

{{if eq .Tab "devices"}}
<p><small>«Как все» — заблокированное через VPN. «Всё через VPN» — весь интернет устройства через VPN, кроме российских сайтов и домашней сети. «Всё напрямую» — мимо VPN (кроме сервисов «на всех устройствах, всегда»).</small></p>
<table><tr><th>Устройство</th><th>IP</th><th>Режим</th></tr>
{{range .Devices}}<tr><td>{{if .Name}}{{.Name}}{{else}}<small>без имени</small>{{end}}{{if not .Active}} <small>(не в сети)</small>{{end}}<br><small>{{.MAC}}</small></td><td><small>{{.IP}}</small></td>
<td><form method="post" action="/device"><input type="hidden" name="mac" value="{{.MAC}}">
<select name="mode" onchange="this.form.submit()">
<option value="normal" {{if eq .Mode "normal"}}selected{{end}}>как все</option>
<option value="vpn" {{if eq .Mode "vpn"}}selected{{end}}>всё через VPN</option>
<option value="direct" {{if eq .Mode "direct"}}selected{{end}}>всё напрямую</option></select></form></td></tr>{{end}}</table>
{{end}}

{{if eq .Tab "settings"}}
<h3>Подписка</h3>
{{if .SubFromEnv}}<p><small>Ссылка подписки задана в настройках контейнера на роутере (SUB_URL) — меняется там.</small></p>
{{else}}<form method="post" action="/settings"><input type="hidden" name="act" value="sub">
<textarea name="sub" rows="3" placeholder="новая ссылка подписки или ссылки серверов — по одной на строку" style="width:100%;box-sizing:border-box"></textarea>
<button style="margin-top:6px">заменить</button> <small>сейчас: подписка сохранена (не показываю — это секрет)</small></form>{{end}}
<form method="post" action="/settings" style="margin:8px 0"><input type="hidden" name="act" value="ua">
Представляться провайдеру: <select name="sub_ua">
<option value="happ" {{if or (eq .Set.SubUA "") (eq .Set.SubUA "happ")}}selected{{end}}>как Happ</option>
<option value="router" {{if eq .Set.SubUA "router"}}selected{{end}}>как mikrotik-vless</option>
<option value="custom" {{if and (ne .Set.SubUA "") (ne .Set.SubUA "happ") (ne .Set.SubUA "router")}}selected{{end}}>своё:</option></select>
<input name="ua_custom" value="{{if and (ne .Set.SubUA "") (ne .Set.SubUA "happ") (ne .Set.SubUA "router")}}{{.Set.SubUA}}{{end}}" placeholder="например v2rayN/7.10" style="width:160px">
<button>сохранить</button><br><small>Сейчас: <code>{{.UA}}</code>. Некоторые провайдеры отдают серверы только «знакомым» приложениям.</small></form>
<h3>Hysteria2 и TUIC</h3>
<form method="post" action="/settings"><input type="hidden" name="act" value="flavor">
{{if eq .Flavor "full"}}Включены: стоит полный образ (Xray + sing-box). <button name="to" value="lite">вернуть лёгкий образ</button>
{{else}}Выключены: стоит лёгкий образ.{{if .SBSkipped}} <b>В подписке {{.SBSkipped}} таких серверов — сейчас они не используются.</b>{{end}}
<button name="to" value="full">включить (скачать полный образ, примерно +28 МБ)</button>{{end}}</form>
<p><small>Hysteria2 работает по UDP: на плохом канале быстрее VLESS, но в России UDP часто режут. Нужен, только если у провайдера нет VLESS.</small></p>
<h3>Доступ к странице</h3>
<form method="post" action="/settings" style="margin:6px 0">
{{if .Set.Locked}}Страница закрыта: в локальной сети открывается только с {{range .Set.Admins}}<code>{{.}}</code> {{end}}
<button name="act" value="unlock">открыть для всех</button>
{{else}}Страница открыта всем устройствам в локальной (домашней) сети — из интернета её не видно.{{if not .Set.PassHash}}<br><b>Внимание:</b> пароля нет, любое устройство в сети (гость, умная техника) может менять настройки. Закрой страницу для всех, кроме этого устройства, или задай пароль ниже.{{end}}<br><button name="act" value="lock" style="margin-top:6px">закрыть, оставить доступ этому устройству{{if .MyMAC}} ({{.MyMAC}}){{end}}</button>{{end}}
</form>
{{if .Set.PassHash}}<p>Пароль на страницу включён.</p>
<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="pass_set">сменить: <input type="password" name="cur_pass" placeholder="текущий" autocomplete="current-password" style="width:120px"> <input type="password" name="new_pass" placeholder="новый (от 6 символов)" autocomplete="new-password" style="width:170px"> <button>сменить</button></form>
<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="pass_clear">убрать пароль: <input type="password" name="cur_pass" placeholder="текущий" autocomplete="current-password" style="width:120px"> <button>убрать</button></form>
<form method="post" action="/logout" style="margin:6px 0"><button>выйти</button></form>
{{else}}<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="pass_set">Пароль на страницу (необязательно): <input type="password" name="new_pass" placeholder="от 6 символов" autocomplete="new-password" style="width:150px"> <button>задать пароль</button></form>{{end}}
<p><small>Если закрыл или забыл пароль и потерял доступ: в терминале роутера <code>/file add name=zr-unlock</code> (сбросит и блокировку по MAC, и пароль)</small></p>
<h3>Уведомления</h3>
<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="bot">
Свой Telegram-бот: <input name="bot_token" placeholder="{{if .Set.BotToken}}токен сохранён{{else}}токен от @BotFather{{end}}" style="width:190px">
<input name="bot_chat" placeholder="chat id" value="{{.Set.BotChat}}" style="width:110px"> <button>сохранить и проверить</button></form>
<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="ping">
Внешний контроль (необязательно): <input name="ping_url" placeholder="{{if .Set.PingURL}}адрес сохранён (вставь новый, чтобы заменить){{else}}https://hc-ping.com/…{{end}}" style="width:260px"> {{if .Set.PingURL}}<label><input type="checkbox" name="clear" value="1"> убрать</label> {{end}}<button>сохранить</button><br>
<small>Адрес «пинга» из своего сервиса (Healthchecks.io, Uptime Kuma и т.п.). Пока роутер работает, он раз в минуту открывает этот адрес; если пинги пропали — сервис сам напишет тебе. Больше ничего никуда не отправляется.</small></form>
<h3>Обновления</h3>
<form method="post" action="/settings" style="margin:6px 0"><input type="hidden" name="act" value="auto">
<label><input type="checkbox" name="auto_update" {{if .Set.AutoUpdate}}checked{{end}}> обновлять автоматически ночью в</label>
<input name="update_time" value="{{.Set.UpdateTime}}" style="width:60px"> <button>сохранить</button></form>
<form method="post" action="/settings" style="margin:6px 0">Версия {{.Version}}{{if .Latest}}{{if ne .Latest .Version}}, доступна <b>{{.Latest}}</b>{{else}} — последняя{{end}}{{end}}.<br>
<button name="act" value="update_now">обновить сейчас</button> <button name="act" value="update_night">обновить ночью</button>
<button name="act" value="rollback" onclick="return confirm('Откатить на предыдущую версию?')">откатить</button></form>
<p><small>После обновления роутер 5 минут проверяет, что всё работает, и сам откатывает, если нет.</small></p>
{{end}}
</body></html>`

const pageCSS = `body{font:15px system-ui,sans-serif;background:#111;color:#ddd;max-width:780px;margin:20px auto;padding:0 12px}
h1{font-size:20px}h3{margin-top:22px}table{width:100%;border-collapse:collapse}td,th{padding:6px;border-bottom:1px solid #333;text-align:left}
button{background:#2a2a2a;color:#ddd;border:1px solid #444;border-radius:6px;padding:3px 10px;cursor:pointer}button:hover{background:#3a3a3a}
input,select{background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:4px 8px}a{color:#8af}
.tabs{margin:0 0 14px;border-bottom:1px solid #333;display:flex;flex-wrap:wrap}.tabs a{padding:6px 12px;color:#aaa;text-decoration:none;border:1px solid transparent;border-bottom:0;border-radius:6px 6px 0 0}
.tabs a.on{color:#fff;border-color:#333;background:#1a1a1a}.ok{color:#5c5}.bad{color:#e55}.act{font-weight:bold}small{color:#888}`

const navHTML = `<nav class="tabs"><a href="/" {{if eq .Tab "main"}}class="on"{{end}}>Главная</a><a href="/exits" {{if eq .Tab "exits"}}class="on"{{end}}>Выходы</a>` +
	`<a href="/sites" {{if eq .Tab "sites"}}class="on"{{end}}>Сайты</a><a href="/services" {{if eq .Tab "services"}}class="on"{{end}}>Сервисы</a>` +
	`<a href="/devices" {{if eq .Tab "devices"}}class="on"{{end}}>Устройства</a><a href="/dns" {{if eq .Tab "dns"}}class="on"{{end}}>DNS</a>` +
	`<a href="/settings" {{if eq .Tab "settings"}}class="on"{{end}}>Настройки</a></nav>`

func main() {
	// diagnostics: zrouter -parse FILE → what the subscription parser sees (no secrets printed)
	if len(os.Args) == 3 && os.Args[1] == "-parse" {
		b, err := os.ReadFile(os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		nodes, err := parseSubscription(b)
		if err != nil {
			log.Fatal(err)
		}
		for _, n := range nodes {
			o, _ := json.Marshal(outboundFor("x", n))
			fmt.Printf("%-5s %-28s %s:%d outbound=%dB\n", n.Proto, n.Name, n.Host, n.Port, len(o))
		}
		assignSBPorts(nodes)
		cfg, err := buildXrayConfig(nodes, 0)
		fmt.Printf("nodes=%d xray-config=%dB err=%v\n", len(nodes), len(cfg), err)
		if sbc, k := buildSingboxConfig(nodes); k > 0 {
			_ = os.WriteFile("/tmp/zr-parse-singbox.json", sbc, 0600)
			fmt.Printf("sing-box nodes=%d\n", k)
		}
		if len(os.Args) > 0 {
			_ = os.WriteFile("/tmp/zr-parse-xray.json", cfg, 0600)
		}
		return
	}
	c := loadConfig()
	set := loadSettings(c.DataDir)
	if c.SubURL == "" {
		c.SubURL = set.get().SubURL
	}
	st := newState(c)
	st.set = set
	set.onErr = func(err error) {
		st.event("настройки НЕ сохранены: %v (проверь свободное место)", err)
	}
	ros := newRos(c)
	st.event("mikrotik-vless %s запущен", version)

	var once sync.Once
	start := func() { once.Do(func() { startLoops(st, ros, set) }) }
	if c.SubURL != "" {
		start()
	} else {
		st.event("ждёт настройки: открой эту страницу и вставь ссылку подписки")
	}
	if c.RosUser != "" {
		go unlockLoop(st, ros, set)
	}

	tpl := template.Must(template.New("p").Funcs(pageFuncs).Parse(page))
	mux := http.NewServeMux()
	render := func(tab string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if tab == "main" && r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			if st.subConfig().SubURL == "" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_ = settingsTpl.Execute(w, setupData{MAC: clientMAC(st, ros, r)})
				return
			}
			s := st.status(true)
			s.AutoAdded = st.det.recent(30)
			// newest first
			for i, j := 0, len(s.Events)-1; i < j; i, j = i+1, j-1 {
				s.Events[i], s.Events[j] = s.Events[j], s.Events[i]
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			pd := pageData(st, s)
			pd.Tab = tab
			pd.Set = set.get()
			pd.MyMAC = clientMAC(st, ros, r)
			pd.Speeds, pd.SpeedAt, pd.SpeedRunning = speedView()
			off := map[string]bool{}
			for _, a := range pd.Set.Disabled {
				off[a] = true
			}
			st.mu.Lock()
			for _, n := range st.allNodes {
				pd.AllNodes = append(pd.AllNodes, NodeOpt{Name: n.Name, Addr: n.addr(), Proto: n.Proto, On: !off[n.addr()]})
			}
			pd.SubFromEnv = st.cfg.SubURL != "" && st.set.get().SubURL == ""
			st.mu.Unlock()
			pd.UA = uaFor(pd.Set.SubUA)
			pd.Flavor = flavor()
			st.mu.Lock()
			pd.SBSkipped = st.sbSkipped
			st.mu.Unlock()
			st.mu.Lock()
			pd.Latest = st.latest
			st.mu.Unlock()
			_ = tpl.Execute(w, pd)
		}
	}
	mux.HandleFunc("/", render("main"))
	mux.HandleFunc("/sites", render("sites"))
	mux.HandleFunc("/devices", render("devices"))
	mux.HandleFunc("/exits", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			render("exits")(w, r)
			return
		}
		order := currentOrder(st)
		move := func(addr string, d int) {
			for i, a := range order {
				if a == addr && i+d >= 0 && i+d < len(order) {
					order[i], order[i+d] = order[i+d], order[i]
					set.update(func(s *SettingsData) { s.NodePriority = order })
					st.event("порядок выходов изменён вручную")
					kickSub()
					return
				}
			}
		}
		switch {
		case r.FormValue("up") != "":
			move(r.FormValue("up"), -1)
		case r.FormValue("down") != "":
			move(r.FormValue("down"), 1)
		case r.FormValue("speed") != "":
			go runSpeedTest(st)
		case r.FormValue("sort") != "":
			if _, at, _ := speedView(); at == "" {
				go runSpeedTest(st)
				st.event("сначала замер скорости — нажми «упорядочить» ещё раз через минуту")
			} else {
				order = sortBySpeed(order)
				set.update(func(s *SettingsData) { s.NodePriority = order })
				st.event("выходы упорядочены по скорости")
				kickSub()
			}
		case r.FormValue("reset") != "":
			set.update(func(s *SettingsData) { s.NodePriority = nil })
			st.event("порядок выходов по умолчанию")
			kickSub()
		case r.FormValue("use") != "":
			_ = r.ParseForm()
			st.mu.Lock()
			all := append([]Node(nil), st.allNodes...)
			st.mu.Unlock()
			var off []string
			for _, n := range all {
				if r.FormValue("on_"+n.addr()) == "" {
					off = append(off, n.addr())
				}
			}
			if len(off) >= len(all) {
				st.event("нужен хотя бы один выход — изменения не сохранены")
				break
			}
			set.update(func(s *SettingsData) { s.Disabled = off })
			st.event("выходы: используется %d из %d", len(all)-len(off), len(all))
			kickSub()
		}
		http.Redirect(w, r, "/exits", http.StatusSeeOther)
	})
	mux.HandleFunc("/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || st.subConfig().SubURL != "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		sub := strings.TrimSpace(r.FormValue("sub"))
		pagePass := r.FormValue("page_pass")
		d := setupData{Sub: sub, BotToken: r.FormValue("bot_token"), BotChat: r.FormValue("bot_chat"), MAC: clientMAC(st, ros, r)}
		cc := st.cfg
		if ua := r.FormValue("sub_ua"); cc.SubUA == "" && (ua == "happ" || ua == "router") {
			cc.SubUA = uaFor(ua) // the choice made in the wizard applies to its own check (SUB_UA env still wins)
		}
		if pagePass != "" {
			if e := validNewPass(pagePass); e != "" {
				d.Err = e
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_ = settingsTpl.Execute(w, d)
				return
			}
		}
		n, err := checkSubscription(cc, sub)
		if err != nil {
			d.Err = err.Error()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = settingsTpl.Execute(w, d)
			return
		}
		set.update(func(s *SettingsData) {
			s.SubURL = sub
			s.BotToken, s.BotChat = strings.TrimSpace(d.BotToken), strings.TrimSpace(d.BotChat)
			s.AutoUpdate = r.FormValue("auto_update") != ""
			if t := strings.TrimSpace(r.FormValue("update_time")); t != "" {
				if _, err := time.Parse("15:04", t); err == nil {
					s.UpdateTime = t
				}
			}
			if r.FormValue("lock") != "" && d.MAC != "" {
				s.Admins, s.Locked = []string{d.MAC}, true
			}
			if ua := r.FormValue("sub_ua"); ua == "happ" || ua == "router" {
				s.SubUA = ua
			}
			if pagePass != "" {
				s.PassHash, s.SessKey = hashPass(pagePass), randB64(32)
			}
		})
		if pagePass != "" {
			setSession(w, set.get()) // the person who just set the password stays logged in
		}
		st.mu.Lock()
		st.cfg.SubURL = sub
		st.mu.Unlock()
		st.event("настройка завершена: серверов в подписке %d", n)
		start()
		go firstSpeedSort(st, set)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/login", loginHandler(set, st))
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			clearSession(w)
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
	mux.HandleFunc("/settings", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			render("settings")(w, r)
			return
		}
		mac := clientMAC(st, ros, r)
		switch r.FormValue("act") {
		case "lock":
			if mac == "" {
				st.event("не удалось определить MAC этого устройства — страница не закрыта")
				break
			}
			set.update(func(s *SettingsData) {
				if mac != "" && !containsFold(s.Admins, mac) {
					s.Admins = append(s.Admins, mac)
				}
				s.Locked = len(s.Admins) > 0
			})
			st.event("страница закрыта для всех, кроме устройств-администраторов")
		case "unlock":
			set.update(func(s *SettingsData) { s.Locked = false })
			st.event("страница открыта для всех")
		case "pass_set", "pass_clear":
			cur, np := set.get(), r.FormValue("new_pass")
			if cur.PassHash != "" && !checkPass(cur.PassHash, r.FormValue("cur_pass")) {
				time.Sleep(400 * time.Millisecond)
				st.event("пароль не изменён: текущий пароль неверен")
				break
			}
			if r.FormValue("act") == "pass_clear" {
				set.update(func(s *SettingsData) { s.PassHash, s.SessKey = "", "" })
				clearSession(w)
				st.event("пароль на страницу убран")
				break
			}
			if e := validNewPass(np); e != "" {
				st.event("пароль не задан: %s", strings.ToLower(e))
				break
			}
			h, k := hashPass(np), randB64(32)
			set.update(func(s *SettingsData) { s.PassHash, s.SessKey = h, k })
			setSession(w, set.get()) // other sessions end with the old key; this one continues
			st.event("пароль на страницу задан")
		case "bot":
			tok, chat := strings.TrimSpace(r.FormValue("bot_token")), strings.TrimSpace(r.FormValue("bot_chat"))
			if (tok != "" && !botTokRe.MatchString(tok)) || (chat != "" && !botChatRe.MatchString(chat)) {
				st.event("бот: токен или chat id выглядят неверно")
				break
			}
			set.update(func(s *SettingsData) {
				if tok != "" || r.FormValue("bot_clear") != "" {
					s.BotToken = tok
				}
				s.BotChat = chat
			})
			if s := set.get(); s.BotToken != "" && s.BotChat != "" {
				if err := botSend(st, s.BotToken, s.BotChat, "✅ mikrotik-vless: уведомления работают"); err != nil {
					st.event("бот: проверка не прошла: %v", err)
				} else {
					st.event("бот: тестовое сообщение отправлено")
				}
			}
		case "sub":
			sub := strings.TrimSpace(r.FormValue("sub"))
			if sub == "" {
				break
			}
			if n, err := checkSubscription(st.subConfig(), sub); err != nil {
				st.event("подписка не заменена: %v", err)
			} else {
				set.update(func(s *SettingsData) { s.SubURL, s.NodePriority, s.Disabled = sub, nil, nil })
				st.mu.Lock()
				st.cfg.SubURL = sub
				st.mu.Unlock()
				st.event("подписка заменена: серверов %d", n)
				kickSub()
				go firstSpeedSort(st, set)
			}
		case "ua":
			ua := r.FormValue("sub_ua")
			if ua == "custom" {
				ua = strings.TrimSpace(r.FormValue("ua_custom"))
				if ua == "" || strings.ContainsAny(ua, "\r\n") || len(ua) > 100 {
					st.event("User-Agent не сохранён")
					break
				}
			}
			set.update(func(s *SettingsData) { s.SubUA = ua })
			st.event("подписка: представляюсь как %s", uaFor(ua))
			kickSub()
		case "flavor":
			to := r.FormValue("to")
			if to != "full" && to != "lite" {
				break
			}
			envs, err := ros.list("/container/envs", map[string][]string{"key": {"ZR_FLAVOR"}})
			// запоминаем прежний образ: если переход не удастся, rollback.rsc вернёт именно его (а не «full-prev» вместо лёгкого)
			prevFlavor := "lite"
			for _, e := range envs {
				if (e["list"] == "zr" || e["name"] == "zr") && e["value"] == "full" {
					prevFlavor = "full"
				}
			}
			if old, e2 := ros.list("/container/envs", map[string][]string{"key": {"ZR_PREV_FLAVOR"}}); e2 == nil {
				for _, e := range old {
					_ = ros.remove("/container/envs", e[".id"])
				}
			}
			if err := ros.add("/container/envs", map[string]string{"list": "zr", "key": "ZR_PREV_FLAVOR", "value": prevFlavor}); err != nil {
				_ = ros.add("/container/envs", map[string]string{"name": "zr", "key": "ZR_PREV_FLAVOR", "value": prevFlavor})
			}
			if err == nil {
				for _, e := range envs {
					if e["list"] == "zr" || e["name"] == "zr" {
						_ = ros.remove("/container/envs", e[".id"])
					}
				}
			}
			if to == "full" {
				if err := ros.add("/container/envs", map[string]string{"list": "zr", "key": "ZR_FLAVOR", "value": "full"}); err != nil {
					// RouterOS 7.20+ names the field "name" instead of "list"
					if err2 := ros.add("/container/envs", map[string]string{"name": "zr", "key": "ZR_FLAVOR", "value": "full"}); err2 != nil {
						st.event("образ: не смог записать настройку: %v", err)
						break
					}
				}
			}
			if err := scheduleUpdate(st, ros, time.Now().Add(15*time.Second)); err != nil {
				st.event("образ: %v", err)
			} else {
				st.event("переключаю на %s образ — роутер скачает его и перезапустит контейнер (около минуты)", map[string]string{"full": "полный", "lite": "лёгкий"}[to])
			}
		case "ping":
			u := strings.TrimSpace(r.FormValue("ping_url"))
			if u == "" && r.FormValue("clear") == "" {
				break // field left empty = keep the saved address
			}
			if u != "" {
				if err := validPingURL(u); err != nil {
					st.event("внешний контроль: %v", err)
					break
				}
			}
			set.update(func(s *SettingsData) { s.PingURL = u })
			st.event("внешний контроль: %s", map[bool]string{true: "включён", false: "выключен"}[u != ""])
		case "auto":
			set.update(func(s *SettingsData) {
				s.AutoUpdate = r.FormValue("auto_update") != ""
				if t := strings.TrimSpace(r.FormValue("update_time")); t != "" {
					if _, err := time.Parse("15:04", t); err == nil {
						s.UpdateTime = t
					}
				}
				s.UpdateAt = ""
			})
			cancelUpdate(ros) // a night job planned earlier must not outlive the switch (updateLoop re-plans if enabled)
			st.event("автообновление: %v, время %s", set.get().AutoUpdate, set.get().UpdateTime)
		case "update_now", "update_night":
			at := time.Now().Add(15 * time.Second)
			if r.FormValue("act") == "update_night" {
				at = nextAt(set.get().UpdateTime, time.Now())
			}
			if err := scheduleUpdate(st, ros, at); err != nil {
				st.event("обновление: %v", err)
			} else {
				st.mu.Lock()
				to := st.latest
				st.mu.Unlock()
				set.update(func(s *SettingsData) { s.UpdateAt, s.UpdateTo = at.Format(time.RFC3339), to })
				st.event("обновление запланировано на %s", at.Format("02.01 15:04:05"))
			}
		case "rollback":
			if err := validBase(st.cfg.Base); err != nil {
				st.event("откат: %v", err)
			} else {
				if old, err := ros.list("/system/scheduler", map[string][]string{"name": {"zr-rollback"}}); err == nil {
					for _, o := range old {
						_ = ros.remove("/system/scheduler", o[".id"])
					}
				}
				ev := fmt.Sprintf(`/tool fetch check-certificate=yes url="%s/rollback.rsc" dst-path=zr-rollback.rsc; /import zr-rollback.rsc`, st.cfg.Base)
				at := routerTime(ros, time.Now().Add(10*time.Second))
				if err := ros.add("/system/scheduler", map[string]string{"name": "zr-rollback", "start-date": at.Format("2006-01-02"),
					"start-time": at.Format("15:04:05"), "interval": "0s", "on-event": ev}); err != nil {
					st.event("откат: %v", err)
					break
				}
				st.event("откат на предыдущую версию через 10 секунд")
			}
		}
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
	})
	mux.HandleFunc("/dns", dnsHandler(st, ros))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if st.subConfig().SubURL == "" || st.healthy() {
			_, _ = io.WriteString(w, "ok "+version)
			return
		}
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
	})
	registerHandlers(mux, st, ros, render)
	srv := &http.Server{Addr: c.StatusAddr, Handler: lockGuard(st, ros, set, mux),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	if err := srv.ListenAndServe(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

var pageFuncs = template.FuncMap{"speed": func(m map[string]float64, k string) string {
	if v, ok := m[k]; ok {
		return fmtSpeed(v)
	}
	return ""
}}

func containsFold(list []string, v string) bool {
	for _, a := range list {
		if strings.EqualFold(a, v) {
			return true
		}
	}
	return false
}

func startLoops(st *State, ros *Ros, set *Settings) {
	if st.cfg.ListName == "" {
		st.cfg.ListName = "zr-vpn"
		if st.cfg.RosUser != "" {
			if old, err := ros.list("/ip/dns/static", map[string][]string{"address-list": {"mik-vpn-domains"}}); err == nil && len(old) > 0 {
				st.cfg.ListName = "mik-vpn-domains"
			}
		}
	}
	c := st.cfg
	go subLoop(st, c)
	go healthLoop(st)
	go botLoop(st, set)
	go pingLoop(st, set)
	go speedLoop(st)
	if c.RosUser != "" {
		go listsLoop(st, ros)
		go pulseLoop(st, ros, st.ov)
		if c.DetectOn {
			go detectorLoop(st, ros, st.det)
		}
		go routerLoop(st, ros)
		if c.DNSGuardOn {
			go dnsGuardLoop(st, ros)
		}
		go updateLoop(st, ros, set)
	} else {
		st.event("ROS_USER не задан: списки и команды выключены")
	}
}

func registerHandlers(mux *http.ServeMux, st *State, ros *Ros, render func(string) http.HandlerFunc) {
	mux.HandleFunc("/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		addr := r.FormValue("addr")
		_ = execCommand(st, ros, st.ov, Command{Type: "set_exit", Arg: addr})
		kickHealth()
		http.Redirect(w, r, "/exits", http.StatusSeeOther)
	})
	mux.HandleFunc("/add", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := execCommand(st, ros, st.ov, Command{Type: "add_domain", Arg: cleanDomain(r.FormValue("domain"))}); err != nil {
				st.event("добавить: %v", err)
			}
		}
		http.Redirect(w, r, "/sites", http.StatusSeeOther)
	})
	mux.HandleFunc("/undo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := execCommand(st, ros, st.ov, Command{Type: "remove_domain", Arg: cleanDomain(r.FormValue("domain"))}); err != nil {
				st.event("отменить: %v", err)
			}
		}
		http.Redirect(w, r, "/sites", http.StatusSeeOther)
	})
	mux.HandleFunc("/services", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			render("services")(w, r)
			return
		}
		{
			_ = r.ParseForm()
			on := map[string]bool{}
			for _, sv := range serviceCatalog {
				on[sv.ID] = r.FormValue("svc_"+sv.ID) != ""
			}
			st.ov.setServices(on)
			st.event("сервисы изменены")
			kickLists()
		}
		http.Redirect(w, r, "/services", http.StatusSeeOther)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mac, mode := normMAC(r.FormValue("mac")), r.FormValue("mode")
			if mode == modeNormal || mode == modeVPN || mode == modeDirect {
				name, ip := mac, ""
				st.mu.Lock()
				for _, d := range st.devices {
					if d.MAC == mac {
						name, ip = d.Name, d.IP
					}
				}
				st.mu.Unlock()
				st.ov.setDeviceMode(mac, name, ip, mode)
				st.event("устройство %s: режим «%s»", name, modeTitle(mode))
				kickRouter()
				go func() {
					time.Sleep(5 * time.Second) // let the router loop apply the new lists/rules first
					if n := resetDeviceConns(ros, ip, mac); n > 0 {
						st.event("устройство %s: сброшено соединений: %d (переподключатся уже по новому режиму)", name, n)
					}
				}()
			}
		}
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st.status(true))
	})
}

// cleanDomain accepts "https://www.Example.com/path" and returns "example.com"-style host.
func cleanDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#:"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimPrefix(strings.TrimSuffix(s, "."), "www.")
}

type ServiceView struct {
	ID, Title string
	On        bool
}

type NodeOpt struct {
	Name, Addr, Proto string
	On                bool
}

type PageData struct {
	Status
	AllNodes     []NodeOpt
	SubFromEnv   bool
	Flavor       string
	SBSkipped    int
	UA           string
	Tab          string
	Speeds       map[string]float64
	SpeedAt      string
	SpeedRunning bool
	Set          SettingsData
	MyMAC        string
	Latest       string
	Devices      []DeviceView
	Services     []ServiceView
}

func pageData(st *State, s Status) PageData {
	on := map[string]bool{}
	for _, sv := range st.ov.enabledServices() {
		on[sv.ID] = true
	}
	var svcs []ServiceView
	for _, sv := range serviceCatalog {
		svcs = append(svcs, ServiceView{ID: sv.ID, Title: sv.Title, On: on[sv.ID]})
	}
	st.mu.Lock()
	devs := append([]DeviceView(nil), st.devices...)
	st.mu.Unlock()
	// a device switched a moment ago shows its new mode before the next router pass
	for i := range devs {
		devs[i].Mode = st.ov.deviceMode(devs[i].MAC)
	}
	return PageData{Status: s, Devices: devs, Services: svcs}
}

func modeTitle(m string) string {
	switch m {
	case modeVPN:
		return "всё через VPN"
	case modeDirect:
		return "всё напрямую"
	}
	return "как все"
}
