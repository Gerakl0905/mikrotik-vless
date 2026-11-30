package main

// Optional password for the settings page. The password is stored as PBKDF2-SHA256 (salted); a login gives
// a signed cookie (HMAC over the expiry with a random per-install key), so sessions survive a restart and
// all of them end when the password is changed or removed. Forgotten password: "/file add name=zr-unlock"
// in the router terminal resets it (whoever can do that already administers the router).

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	passIter   = 100000
	passMin    = 6
	passMax    = 128
	sessTTL    = 30 * 24 * time.Hour
	cookieName = "zr_session"
)

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashPass(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	k, err := pbkdf2.Key(sha256.New, pw, salt, passIter, 32)
	if err != nil {
		return ""
	}
	return base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(k)
}

func checkPass(stored, pw string) bool {
	i := strings.IndexByte(stored, '$')
	if i < 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(stored[:i])
	want, err2 := base64.RawStdEncoding.DecodeString(stored[i+1:])
	if err1 != nil || err2 != nil || len(want) != 32 {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pw, salt, passIter, 32)
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

func sessMAC(key []byte, exp []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("zr-session"))
	m.Write(exp)
	return m.Sum(nil)
}

func sessionValue(key []byte, exp time.Time) string {
	e := make([]byte, 8)
	binary.BigEndian.PutUint64(e, uint64(exp.Unix()))
	return base64.RawURLEncoding.EncodeToString(append(e, sessMAC(key, e)...))
}

func sessionValid(key []byte, v string, now time.Time) bool {
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) != 8+32 || len(key) == 0 {
		return false
	}
	if !now.Before(time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)) {
		return false
	}
	return hmac.Equal(sessMAC(key, raw[:8]), raw[8:])
}

func sessKeyBytes(s SettingsData) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s.SessKey)
	return b
}

func authed(s SettingsData, r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && sessionValid(sessKeyBytes(s), c.Value, time.Now())
}

func setSession(w http.ResponseWriter, s SettingsData) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: sessionValue(sessKeyBytes(s), time.Now().Add(sessTTL)),
		Path: "/", MaxAge: int(sessTTL.Seconds()), HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// validNewPass: the rule for a new password (shared by the wizard and the settings page).
func validNewPass(pw string) string {
	if len(pw) < passMin {
		return "Пароль короче 6 символов"
	}
	if len(pw) > passMax {
		return "Пароль длиннее 128 символов"
	}
	return ""
}

// ---- brute-force throttle: 5 wrong passwords from one address → 5 minutes of refusals ----

type throttle struct {
	mu sync.Mutex
	m  map[string]*attempt
}
type attempt struct {
	n            int
	first, until time.Time
}

var loginThrottle = &throttle{m: map[string]*attempt{}}

func (t *throttle) blocked(ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.m[ip]
	return a != nil && now.Before(a.until)
}

func (t *throttle) fail(ip string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) > 1000 {
		t.m = map[string]*attempt{}
	}
	a := t.m[ip]
	if a == nil || now.Sub(a.first) > 10*time.Minute {
		a = &attempt{first: now}
		t.m[ip] = a
	}
	a.n++
	if a.n >= 5 {
		a.until = now.Add(5 * time.Minute)
	}
}

func (t *throttle) ok(ip string) {
	t.mu.Lock()
	delete(t.m, ip)
	t.mu.Unlock()
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

const loginPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>mikrotik-vless — вход</title>
<body style="font-family:system-ui;background:#111;color:#ddd;max-width:420px;margin:60px auto;padding:0 12px">
<h2>Вход</h2>%s
<form method="post" action="/login"><input type="password" name="password" autofocus required autocomplete="current-password"
style="width:100%%;box-sizing:border-box;background:#1c1c1c;color:#ddd;border:1px solid #444;border-radius:6px;padding:8px">
<button style="margin-top:10px;background:#2d6;border:0;border-radius:6px;padding:9px 16px;font-weight:600">Войти</button></form>
<p><small>Забыл пароль: в терминале роутера (WinBox → New Terminal) выполни <code>/file add name=zr-unlock</code> — пароль сбросится через минуту.</small></p></body>`

func loginHandler(set *Settings, st *State) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := set.get()
		if s.PassHash == "" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		msg, code := "", http.StatusOK
		if r.Method == http.MethodPost {
			ip, now := remoteIP(r), time.Now()
			switch {
			case loginThrottle.blocked(ip, now):
				msg, code = `<p style="color:#f66">Слишком много попыток, подожди 5 минут.</p>`, http.StatusTooManyRequests
			case checkPass(s.PassHash, r.FormValue("password")):
				loginThrottle.ok(ip)
				setSession(w, s)
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			default:
				loginThrottle.fail(ip, now)
				time.Sleep(400 * time.Millisecond)
				msg, code = `<p style="color:#f66">Неверный пароль.</p>`, http.StatusUnauthorized
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, strings.Replace(loginPage, "%s", msg, 1))
	}
}
