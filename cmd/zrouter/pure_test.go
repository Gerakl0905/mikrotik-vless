package main

import (
	"encoding/binary"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPureValidNewPass(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"empty", "", "Пароль короче 6 символов"},
		{"below minimum", "12345", "Пароль короче 6 символов"},
		{"minimum", "123456", ""},
		{"maximum", strings.Repeat("a", 128), ""},
		{"above maximum", strings.Repeat("a", 129), "Пароль длиннее 128 символов"},
		// Length is measured in bytes, despite the messages saying characters.
		{"three Cyrillic characters", "абв", ""},
		{"Unicode maximum", strings.Repeat("я", 64), ""},
		{"Unicode above maximum", strings.Repeat("я", 65), "Пароль длиннее 128 символов"},
		{"spaces accepted", "      ", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := validNewPass(tt.input); got != tt.want {
				t.Errorf("validNewPass(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestPureNormMAC(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"whitespace", " \t\n", ""},
		{"colon", "aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"},
		{"trim Unicode whitespace", "\u00a0Aa:bb:CC:dd:ee:Ff\u2003", "AA:BB:CC:DD:EE:FF"},
		{"hyphens retained", "aa-bb-cc-dd-ee-ff", "AA-BB-CC-DD-EE-FF"},
		{"no validation", "not a mac", "NOT A MAC"},
		{"internal whitespace retained", "aa: bb", "AA: BB"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := normMAC(tt.input); got != tt.want {
				t.Errorf("normMAC(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestPureBoolish(t *testing.T) {
	for _, tt := range []struct{ input, want string }{
		{"", ""}, {"yes", "true"}, {"true", "true"},
		{"no", "false"}, {"false", "false"}, {"YES", "YES"},
		{"True", "True"}, {" yes ", " yes "}, {"1", "1"},
		{"0", "0"}, {"unknown", "unknown"},
	} {
		t.Run(strconv.Quote(tt.input), func(t *testing.T) {
			if got := boolish(tt.input); got != tt.want {
				t.Errorf("boolish(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestPureHosts(t *testing.T) {
	for _, tt := range []struct{ name, input, host, rosHost string }{
		{"empty", "", "", ""},
		{"URL", "https://example.com:8443/dns-query?q=x#f", "example.com", "example.com"},
		{"credentials", "http://user:pass@router.lan:80/", "router.lan", "router.lan"},
		{"IPv4", "http://192.0.2.1:8080", "192.0.2.1", "192.0.2.1"},
		{"IPv6", "https://[2001:db8::1]:443/", "2001:db8::1", "2001:db8::1"},
		{"relative authority", "//router.lan:80/path", "router.lan", "router.lan"},
		{"bare hostname is path", "router.lan", "", ""},
		{"opaque URL", "mailto:user@example.com", "", ""},
		{"case retained", "https://EXAMPLE.COM/", "EXAMPLE.COM", "EXAMPLE.COM"},
		{"bad escape", "%zz", "%zz", "172.17.0.1"},
		{"bad port", "http://router.lan:bad", "http://router.lan:bad", "172.17.0.1"},
		{"bad IPv6", "http://[::1", "http://[::1", "172.17.0.1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := hostOf(tt.input); got != tt.host {
				t.Errorf("hostOf(%q) = %q, want %q", tt.input, got, tt.host)
			}
			if got := rosHostOf(Config{RosURL: tt.input}); got != tt.rosHost {
				t.Errorf("rosHostOf(%q) = %q, want %q", tt.input, got, tt.rosHost)
			}
		})
	}
}

func TestPureShortErr(t *testing.T) {
	for _, tt := range []struct{ name, input, want string }{
		{"empty", "", ""},
		{"timeout", "read timeout", "таймаут"},
		{"deadline", "context deadline exceeded", "таймаут"},
		{"reset", "connection reset by peer", "сброс соединения"},
		{"refused", "connection refused", "отказ в соединении"},
		{"certificate", "invalid certificate", "чужой сертификат (заглушка)"},
		{"x509", "x509: unknown authority", "чужой сертификат (заглушка)"},
		{"EOF", "unexpected EOF", "обрыв"},
		{"timeout wins", "EOF certificate refused reset timeout", "таймаут"},
		{"reset wins", "certificate refused reset", "сброс соединения"},
		{"refused wins", "certificate refused", "отказ в соединении"},
		{"certificate wins", "EOF certificate", "чужой сертификат (заглушка)"},
		{"case sensitive", "Timeout RESET eof", "Timeout RESET eof"},
		{"substring match", "preset", "сброс соединения"},
		{"59 characters", strings.Repeat("a", 59), strings.Repeat("a", 59)},
		{"60 characters", strings.Repeat("a", 60), strings.Repeat("a", 60)},
		{"61 characters", strings.Repeat("a", 61), strings.Repeat("a", 60) + "…"},
		{"Unicode counts runes", strings.Repeat("я", 61), strings.Repeat("я", 60) + "…"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := shortErr(errors.New(tt.input)); got != tt.want {
				t.Errorf("shortErr(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
	// nil is not handled by shortErr: preserve its current panic contract.
	t.Run("nil panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("shortErr(nil) did not panic")
			}
		}()
		shortErr(nil)
	})
}

func TestPureParseA(t *testing.T) {
	// Build wire fixtures locally without using the production DNS encoder.
	packet := func(flags byte, qd, an uint16, body ...byte) []byte {
		m := make([]byte, 12)
		m[2] = flags
		binary.BigEndian.PutUint16(m[4:6], qd)
		binary.BigEndian.PutUint16(m[6:8], an)
		return append(m, body...)
	}
	rr := func(name []byte, typ, class uint16, data ...byte) []byte {
		m := append([]byte(nil), name...)
		h := make([]byte, 10)
		binary.BigEndian.PutUint16(h[0:2], typ)
		binary.BigEndian.PutUint16(h[2:4], class)
		binary.BigEndian.PutUint16(h[8:10], uint16(len(data)))
		return append(append(m, h...), data...)
	}
	question := []byte{1, 'a', 0, 0, 1, 0, 1}
	a := rr([]byte{0xc0, 12}, 1, 1, 192, 0, 2, 1)
	b := rr([]byte{1, 'b', 0}, 1, 1, 198, 51, 100, 2)
	rcode := packet(0x80, 0, 0)
	rcode[3] = 3
	for _, tt := range []struct {
		name string
		wire []byte
		want []string
		err  string
	}{
		{"nil", nil, nil, "short answer"},
		{"empty", []byte{}, nil, "short answer"},
		{"11 bytes", make([]byte, 11), nil, "short answer"},
		{"query", packet(0, 0, 0), nil, "not a response"},
		{"rcode", rcode, nil, "rcode 3"},
		{"empty response", packet(0x80, 0, 0), nil, ""},
		{"question only", packet(0x80, 1, 0, question...), nil, ""},
		{"compressed answer", packet(0x80, 1, 1, append(append([]byte{}, question...), a...)...), []string{"192.0.2.1"}, ""},
		{"multiple name forms", packet(0x80, 0, 2, append(append([]byte{}, a...), b...)...), []string{"192.0.2.1", "198.51.100.2"}, ""},
		{"skip other types", packet(0x80, 0, 2, append(rr([]byte{0}, 28, 1, make([]byte, 16)...), b...)...), []string{"198.51.100.2"}, ""},
		{"skip wrong A length", packet(0x80, 0, 1, rr([]byte{0}, 1, 1, 1, 2, 3)...), nil, ""},
		{"class ignored", packet(0x80, 0, 1, rr([]byte{0}, 1, 3, 192, 0, 2, 3)...), []string{"192.0.2.3"}, ""},
		{"missing question name", packet(0x80, 1, 0), nil, "bad name"},
		{"truncated question label", packet(0x80, 1, 0, 3, 'a'), nil, "bad name"},
		{"short question", packet(0x80, 1, 0, 0, 0, 1, 0), nil, "short question"},
		{"truncated answer label", packet(0x80, 0, 1, 3, 'a'), nil, "bad name"},
		// Truncated records and missing declared answers are silently accepted.
		{"missing answer", packet(0x80, 0, 1), nil, ""},
		{"short record header", packet(0x80, 0, 1, 0, 0, 1), nil, ""},
		{"short record data", packet(0x80, 0, 1, a[:len(a)-1]...), nil, ""},
		{"partial results", packet(0x80, 0, 2, append(append([]byte{}, a...), b[:len(b)-1]...)...), []string{"192.0.2.1"}, ""},
		{"single pointer byte", packet(0x80, 0, 1, 0xc0), nil, ""},
		{"pointer target unchecked", packet(0x80, 0, 1, rr([]byte{0xff, 0xff}, 1, 1, 192, 0, 2, 4)...), []string{"192.0.2.4"}, ""},
		{"TC flag ignored", packet(0x82, 0, 1, a...), []string{"192.0.2.1"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ips, err := parseA(tt.wire)
			if tt.err != "" {
				if err == nil || err.Error() != tt.err {
					t.Fatalf("parseA() error = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, ip := range ips {
				got = append(got, ip.String())
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseA() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPureEnv(t *testing.T) {
	for _, tt := range []struct{ name, value, def, want string }{
		{"empty", "", "fallback", "fallback"},
		{"whitespace", " \t\n", "fallback", "fallback"},
		{"trim", "\u00a0 value \n", "fallback", "value"},
		{"empty default", "", "", ""},
		{"default not trimmed", "", " default ", " default "},
		{"zero", "0", "fallback", "0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ZROUTER_PURE_TEST", tt.value)
			if got := env("ZROUTER_PURE_TEST", tt.def); got != tt.want {
				t.Errorf("env() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPureEnvList(t *testing.T) {
	for _, tt := range []struct {
		name, value, def string
		want             []string
	}{
		{"empty", "", "", nil},
		{"default", " \t", " a, b ", []string{"a", "b"}},
		{"trim and skip empty", " a, ,b,, \t,c ", "fallback", []string{"a", "b", "c"}},
		{"only commas overrides default", ",,", "fallback", nil},
		{"duplicates retained", "a,a,B", "", []string{"a", "a", "B"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ZROUTER_PURE_TEST", tt.value)
			if got := envList("ZROUTER_PURE_TEST", tt.def); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("envList() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestPureEnvDur(t *testing.T) {
	for _, tt := range []struct {
		name, value, def string
		want             time.Duration
	}{
		{"empty", "", "2s", 2 * time.Second},
		{"whitespace", " \t", "2s", 2 * time.Second},
		{"trim and fractional", " 1.5s ", "2s", 1500 * time.Millisecond},
		{"compound", "1h2m3s", "2s", time.Hour + 2*time.Minute + 3*time.Second},
		{"zero", "0", "2s", 0},
		{"negative", "-1s", "2s", -time.Second},
		{"invalid", "bad", "2s", 2 * time.Second},
		{"missing unit", "12", "2s", 2 * time.Second},
		{"maximum", "9223372036854775807ns", "2s", time.Duration(1<<63 - 1)},
		{"overflow", "9223372036854775808ns", "2s", 2 * time.Second},
		{"invalid default", "bad", "also bad", 0},
		{"empty default", "", "", 0},
		{"valid overrides invalid default", "1ns", "bad", time.Nanosecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ZROUTER_PURE_TEST", tt.value)
			if got := envDur("ZROUTER_PURE_TEST", tt.def); got != tt.want {
				t.Errorf("envDur() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPureEnvInt(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	minInt := -maxInt - 1
	for _, tt := range []struct {
		name, value string
		def, want   int
	}{
		{"empty", "", 7, 7}, {"whitespace", " \t", 7, 7},
		{"trim", " 42\n", 7, 42}, {"zero", "0", 7, 0},
		{"negative", "-2", 7, -2}, {"plus", "+2", 7, 2},
		{"leading zero", "010", 7, 10}, {"hex rejected", "0x10", 7, 7},
		{"fraction rejected", "1.5", 7, 7}, {"invalid", "bad", 7, 7},
		{"maximum", strconv.Itoa(maxInt), 7, maxInt},
		{"minimum", strconv.Itoa(minInt), 7, minInt},
		{"positive overflow", strconv.FormatUint(uint64(maxInt)+1, 10), 7, 7},
		{"negative overflow", "-" + strconv.FormatUint(uint64(maxInt)+2, 10), 7, 7},
		{"zero default", "bad", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ZROUTER_PURE_TEST", tt.value)
			if got := envInt("ZROUTER_PURE_TEST", tt.def); got != tt.want {
				t.Errorf("envInt() = %d, want %d", got, tt.want)
			}
		})
	}
}
