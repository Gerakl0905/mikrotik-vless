package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPassHash(t *testing.T) {
	h := hashPass("correct horse")
	if h == "" || !checkPass(h, "correct horse") {
		t.Fatal("правильный пароль не прошёл")
	}
	for _, bad := range []string{"", "correct horse ", "Correct horse"} {
		if checkPass(h, bad) {
			t.Fatalf("пароль %q прошёл", bad)
		}
	}
	for _, junk := range []string{"", "x", "a$b", "AAAA$AAAA", "$"} {
		if checkPass(junk, "x") {
			t.Fatalf("мусорный хэш %q принят", junk)
		}
	}
	if h == hashPass("correct horse") {
		t.Fatal("хэши одного пароля одинаковы: нет соли")
	}
}

func TestSession(t *testing.T) {
	key, other := []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")
	now := time.Now()
	v := sessionValue(key, now.Add(time.Hour))
	if !sessionValid(key, v, now) {
		t.Fatal("свежая сессия не принята")
	}
	if sessionValid(key, v, now.Add(2*time.Hour)) {
		t.Fatal("просроченная сессия принята")
	}
	if sessionValid(other, v, now) {
		t.Fatal("сессия принята с чужим ключом (после смены пароля должна умирать)")
	}
	if sessionValid(nil, v, now) {
		t.Fatal("сессия принята с пустым ключом")
	}
	// продлить срок подменой первых 8 байт нельзя
	forged := sessionValue(key, now.Add(100*time.Hour))
	if forged[:11] != v[:11] && sessionValid(key, forged[:11]+v[11:], now) {
		t.Fatal("подделанный срок принят")
	}
	for _, junk := range []string{"", "x", "!!!", v[:len(v)-2]} {
		if sessionValid(key, junk, now) {
			t.Fatalf("мусор %q принят", junk)
		}
	}
}

func TestThrottle(t *testing.T) {
	th := &throttle{m: map[string]*attempt{}}
	now := time.Now()
	for i := 0; i < 4; i++ {
		th.fail("1.1.1.1", now)
	}
	if th.blocked("1.1.1.1", now) {
		t.Fatal("заблокирован раньше 5 неудач")
	}
	th.fail("1.1.1.1", now)
	if !th.blocked("1.1.1.1", now.Add(time.Minute)) {
		t.Fatal("после 5 неудач не заблокирован")
	}
	if th.blocked("2.2.2.2", now) {
		t.Fatal("блокировка одного адреса задела другой")
	}
	if th.blocked("1.1.1.1", now.Add(6*time.Minute)) {
		t.Fatal("блокировка не снялась через 5 минут")
	}
}

func authSettings(t *testing.T, pw string) *Settings {
	set := loadSettings(t.TempDir())
	if pw != "" {
		set.update(func(s *SettingsData) { s.PassHash, s.SessKey = hashPass(pw), randB64(32) })
	}
	return set
}

func TestGuardPassword(t *testing.T) {
	set := authSettings(t, "secret123")
	h := lockGuard(nil, nil, set, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("PAGE")) }))
	do := func(method, path string, cookie *http.Cookie, form url.Values) *httptest.ResponseRecorder {
		var r *http.Request
		if form != nil {
			r = httptest.NewRequest(method, "http://172.17.0.2:8080"+path, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", "http://172.17.0.2:8080")
		} else {
			r = httptest.NewRequest(method, "http://172.17.0.2:8080"+path, nil)
		}
		r.RemoteAddr = "192.168.88.10:5555"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/", nil, nil); w.Code != 303 || w.Header().Get("Location") != "/login" {
		t.Fatalf("без входа: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := do("POST", "/settings", nil, url.Values{"act": {"x"}}); w.Code != 401 {
		t.Fatalf("POST без входа: %d", w.Code)
	}
	if w := do("GET", "/health", nil, nil); w.Code != 200 {
		t.Fatalf("/health должен быть открыт: %d", w.Code)
	}
	if w := do("GET", "/status", nil, nil); w.Code == 200 {
		t.Fatal("/status открыт без входа")
	}
	if w := do("GET", "/login", nil, nil); w.Code != 200 {
		t.Fatalf("/login должен быть доступен без входа: %d", w.Code)
	}
}

func TestLoginFlow(t *testing.T) {
	set := authSettings(t, "secret123")
	lh := loginHandler(set, nil)
	r := httptest.NewRequest("POST", "http://172.17.0.2:8080/login", strings.NewReader("password=secret123"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "192.168.88.77:1"
	w := httptest.NewRecorder()
	lh(w, r)
	if w.Code != 303 {
		t.Fatalf("вход: %d", w.Code)
	}
	cs := w.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != cookieName || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", cs)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("PAGE")) })
	g := lockGuard(nil, nil, set, next)
	r2 := httptest.NewRequest("GET", "http://172.17.0.2:8080/", nil)
	r2.AddCookie(cs[0])
	w2 := httptest.NewRecorder()
	g.ServeHTTP(w2, r2)
	if w2.Body.String() != "PAGE" {
		t.Fatalf("с cookie доступа нет: %d", w2.Code)
	}
	// после смены пароля (новый ключ) старая cookie не работает
	set.update(func(s *SettingsData) { s.PassHash, s.SessKey = hashPass("other-pass"), randB64(32) })
	w3 := httptest.NewRecorder()
	g.ServeHTTP(w3, r2)
	if w3.Body.String() == "PAGE" {
		t.Fatal("cookie пережила смену пароля")
	}
}

func TestNoPasswordNoGuard(t *testing.T) {
	set := authSettings(t, "")
	g := lockGuard(nil, nil, set, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("PAGE")) }))
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("GET", "http://172.17.0.2:8080/", nil))
	if w.Body.String() != "PAGE" {
		t.Fatal("без пароля страница должна быть открыта (как раньше)")
	}
	// /login без пароля уходит на главную
	lw := httptest.NewRecorder()
	loginHandler(set, nil)(lw, httptest.NewRequest("GET", "http://172.17.0.2:8080/login", nil))
	if lw.Code != 303 {
		t.Fatalf("/login без пароля: %d", lw.Code)
	}
}

func TestLoginWrongAndLockout(t *testing.T) {
	set := authSettings(t, "secret123")
	lh := loginHandler(set, nil)
	post := func(pw string) int {
		r := httptest.NewRequest("POST", "http://172.17.0.2:8080/login", strings.NewReader("password="+pw))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "192.168.88.200:9"
		w := httptest.NewRecorder()
		lh(w, r)
		return w.Code
	}
	for i := 0; i < 5; i++ {
		if c := post("wrong"); c != 401 {
			t.Fatalf("попытка %d: %d", i, c)
		}
	}
	if c := post("secret123"); c != 429 {
		t.Fatalf("после 5 неудач даже верный пароль должен ждать: %d", c)
	}
}
