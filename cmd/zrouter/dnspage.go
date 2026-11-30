package main

import (
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const dnsPageSrc = `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>mikrotik-vless — DNS</title>
<style>` + pageCSS + `</style></head><body>
<h1>mikrotik-vless <small>{{.Version}}</small></h1>
` + navHTML + `
<p>Сейчас роутер спрашивает: <b>{{.Active}}</b>{{if .Err}} · <span class="bad">{{.Err}}</span>{{end}}</p>
<p><small>Весь DNS роутера идёт по шифрованному DoH — провайдер не видит и не подменяет ответы.
Серверы проверяются раз в минуту на годность ответов (пустые, 0.0.0.0 и заглушки провайдера — отказ).
Используется первый рабочий по списку; после 2 неудач — следующий, после 2 удачных проверок — возврат наверх.
Если не работает ни один — обычный DNS без шифрования и тревога в бот.</small></p>
<form method="post" action="/dns"><table><tr><th>#</th><th>Сервер</th><th>Проверка</th><th></th></tr>
{{range .List}}<tr><td>{{inc .Idx}}</td><td>{{if .Active}}<b>{{.Short}}</b> <small>сейчас</small>{{else}}{{.Short}}{{end}}</td>
<td>{{if .Health}}{{if .OK}}<span class="ok">✓</span>{{else}}<small class="bad">{{.Health}}</small>{{end}}{{else}}<small>ещё не проверен</small>{{end}}</td>
<td style="white-space:nowrap"><button name="up" value="{{.Idx}}" title="выше">↑</button> <button name="down" value="{{.Idx}}" title="ниже">↓</button>
<button name="del" value="{{.Idx}}" title="убрать" onclick="return confirm('Убрать сервер?')">✕</button></td></tr>{{end}}</table></form>
<form method="post" action="/dns" style="margin:12px 0"><input name="add" placeholder="https://dns.example/dns-query" style="width:300px"> <button>добавить вниз</button></form>
<form method="post" action="/dns" style="margin:12px 0"><button name="check" value="1">проверить сейчас</button>
{{if .Custom}} <button name="reset" value="1">вернуть порядок по умолчанию</button>{{else}} <small>порядок по умолчанию: свой DoH (если есть) → Cloudflare → Google</small>{{end}}</form>
<p><small>Проверки: {{.State}}</small></p>
<p><small>Если на каком-то устройстве сайты не открываются, выключи в браузере «Безопасный DNS» (DNS over HTTPS): тогда браузер спрашивает роутер и работает обход.</small></p>
</body></html>`

var dnsTpl = template.Must(template.New("d").Funcs(template.FuncMap{"inc": func(i int) int { return i + 1 }}).Parse(dnsPageSrc))

type dnsPageData struct {
	Version, Active, State, Err, Tab string
	List                             []DoHView
	Custom                           bool
}

func dnsHandler(st *State, ros *Ros) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		set := st.set
		errMsg := ""
		if r.Method == http.MethodPost {
			cur := dohCandidates(st.cfg, ros, set)
			idx := func(k string) int {
				i, err := strconv.Atoi(r.FormValue(k))
				if err != nil || i < 0 || i >= len(cur) {
					return -1
				}
				return i
			}
			changed := false
			switch {
			case r.FormValue("up") != "":
				if i := idx("up"); i > 0 {
					cur[i-1], cur[i] = cur[i], cur[i-1]
					changed = true
				}
			case r.FormValue("down") != "":
				if i := idx("down"); i >= 0 && i < len(cur)-1 {
					cur[i+1], cur[i] = cur[i], cur[i+1]
					changed = true
				}
			case r.FormValue("del") != "":
				if i := idx("del"); i >= 0 {
					if len(cur) <= 1 {
						errMsg = "последний сервер убрать нельзя"
					} else {
						cur = append(cur[:i], cur[i+1:]...)
						changed = true
					}
				}
			case r.FormValue("add") != "":
				u, err := url.Parse(strings.TrimSpace(r.FormValue("add")))
				if err != nil || u.Scheme != "https" || u.Host == "" {
					errMsg = "нужен адрес вида https://сервер/dns-query"
				} else if perr := probeDoH(u.String()); perr != nil {
					errMsg = "сервер не ответил как DoH: " + shortErr(perr)
				} else {
					cur = append(cur, u.String())
					changed = true
				}
			case r.FormValue("reset") != "":
				set.update(func(s *SettingsData) { s.DoHOrder = nil })
				st.event("DNS: порядок серверов по умолчанию")
				st.dns.resetHistory()
				kickDNS()
			case r.FormValue("check") != "":
				kickDNS()
			}
			if changed {
				set.update(func(s *SettingsData) { s.DoHOrder = cur })
				var hs []string
				for _, u := range cur {
					hs = append(hs, hostOf(u))
				}
				st.event("DNS: новый порядок — %s", strings.Join(hs, " → "))
				st.dns.resetHistory()
				kickDNS()
			}
			if errMsg == "" {
				http.Redirect(w, r, "/dns", http.StatusSeeOther)
				return
			}
		}
		v := st.dns.view()
		list := st.dns.list()
		if len(list) == 0 { // guard has not run yet: show the configured order
			for i, u := range dohCandidates(st.cfg, ros, set) {
				list = append(list, DoHView{Idx: i, Host: hostOf(u), Short: shortDoH(u)})
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = dnsTpl.Execute(w, dnsPageData{Tab: "dns", Version: version, Active: v.Active, State: v.State, Err: errMsg,
			List: list, Custom: len(set.get().DoHOrder) > 0})
	}
}
