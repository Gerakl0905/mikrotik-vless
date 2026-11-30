package main

import (
	"html/template"
	"io"
	"strings"
	"testing"
)

func TestPageRenders(t *testing.T) {
	tpl := template.Must(template.New("p").Funcs(pageFuncs).Parse(page))
	d := PageData{}
	d.IPv6 = []string{"2a02::/64"}
	d.DNS = DNSStatus{Active: "x", State: "y"}
	d.Nodes = []nodeStatus{{Name: "n", Addr: "1.2.3.4:443"}}
	d.Speeds = map[string]float64{"1.2.3.4:443": 55.5}
	for _, tab := range []string{"main", "exits", "sites", "services", "devices", "settings"} {
		d.Tab = tab
		if err := tpl.Execute(io.Discard, d); err != nil {
			t.Fatal(tab, err)
		}
	}
}

func TestDNSPageRenders(t *testing.T) {
	d := dnsPageData{Tab: "dns", Active: "a", List: []DoHView{{Idx: 0, Short: "x/…", Health: "ок", OK: true, Active: true}}}
	if err := dnsTpl.Execute(io.Discard, d); err != nil {
		t.Fatal(err)
	}
	if shortDoH("https://h.net/dns-query/secret") != "h.net/…" {
		t.Fatal("secret path shown")
	}
}

func TestSettingsPagePasswordBlock(t *testing.T) {
	tpl := template.Must(template.New("p").Funcs(pageFuncs).Parse(page))
	render := func(hash string) string {
		var b strings.Builder
		d := PageData{Tab: "settings"}
		d.Set.PassHash = hash
		if err := tpl.Execute(&b, d); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if on := render("x$y"); !strings.Contains(on, "Пароль на страницу включён") || !strings.Contains(on, `value="pass_clear"`) || strings.Contains(on, "x$y") {
		t.Fatal("блок пароля (включён) не отрисован или показывает хэш")
	}
	if off := render(""); !strings.Contains(off, `name="new_pass"`) || strings.Contains(off, `value="pass_clear"`) {
		t.Fatal("блок пароля (выключен) не отрисован")
	}
}

func TestOpenPageWithoutPasswordWarns(t *testing.T) {
	tpl := template.Must(template.New("p").Funcs(pageFuncs).Parse(page))
	render := func(hash string, locked bool) string {
		var b strings.Builder
		d := PageData{Tab: "settings"}
		d.Set.PassHash, d.Set.Locked = hash, locked
		if err := tpl.Execute(&b, d); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if !strings.Contains(render("", false), "пароля нет") {
		t.Fatal("открытая страница без пароля должна предупреждать")
	}
	if strings.Contains(render("x$y", false), "пароля нет") {
		t.Fatal("с паролем предупреждения быть не должно")
	}
	if strings.Contains(render("", true), "пароля нет") {
		t.Fatal("закрытая по MAC страница не предупреждает")
	}
}

func TestAutoUpdateOffByDefault(t *testing.T) {
	s := loadSettings(t.TempDir())
	if s.get().AutoUpdate {
		t.Fatal("автообновление по умолчанию должно быть выключено")
	}
	if s.get().UpdateTime != "04:00" {
		t.Fatal("время по умолчанию 04:00")
	}
}

func TestSettingsKeepOldStateWhenWriteFails(t *testing.T) {
	dir := t.TempDir()
	s := loadSettings(dir)
	var got error
	s.onErr = func(err error) { got = err }
	s.update(func(d *SettingsData) { d.PingURL = "https://a.example/x" })
	if got != nil || s.get().PingURL == "" {
		t.Fatal("обычная запись должна проходить")
	}
	s.path = "/dev/null/x/settings.json" // записать туда нельзя даже от root
	s.update(func(d *SettingsData) { d.PingURL = "https://b.example/y" })
	if got == nil || s.get().PingURL != "https://a.example/x" {
		t.Fatalf("при ошибке записи состояние должно остаться прежним: %v %q", got, s.get().PingURL)
	}
}
