package main

import "testing"

func TestDetectorHelpers(t *testing.T) {
	cases := map[string]string{
		"www.youtube.com": "youtube.com", "rr3---sn-abc.googlevideo.com": "googlevideo.com",
		"news.bbc.co.uk": "bbc.co.uk", "x.y.github.io": "y.github.io", "example.com": "example.com",
	}
	for in, want := range cases {
		if got := baseDomain(in); got != want {
			t.Errorf("baseDomain(%s)=%s want %s", in, got, want)
		}
	}
	static := map[string]bool{"youtube.com": true}
	if !coveredBy("i.ytimg.youtube.com", static) || coveredBy("youtube.org", static) {
		t.Error("coveredBy")
	}
	for _, n := range []string{"ya.ru", "mail.xn--p1ai", "router.lan", "1.2.3.4", "home.mynetname.net", "localhost"} {
		if !skipName(n) {
			t.Errorf("skipName(%s) should be true", n)
		}
	}
	if skipName("discord.com") {
		t.Error("discord.com must not be skipped")
	}
	if cleanDomain(" https://www.Example.com/path?q=1 ") != "example.com" {
		t.Error("cleanDomain")
	}
}
