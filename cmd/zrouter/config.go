package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is read from environment variables (RouterOS: /container envs).
type Config struct {
	SubURL   string   // subscription URL (Remnawave)
	SubHWID  string   // value for x-hwid header
	SubUA    string   // User-Agent for subscription (must get base64 vless list)
	Priority []string // node name substrings in priority order
	SubEvery time.Duration

	CheckURL     string
	CheckEvery   time.Duration
	CheckTimeout time.Duration
	FailsToDown  int // consecutive fails before a node is considered down
	OKsToReturn  int // consecutive OKs before switching back to a higher-priority node

	RosURL  string // http://172.17.0.1
	RosUser string
	RosPass string

	ListName       string   // RouterOS address-list used by mangle
	DNSForward     string   // /ip dns forwarders name for VPN-list domains (e.g. DoH), "" = router default
	RouteTable     string   // routing table to the container; "" = auto (zr-tunnel, or mik-tunnel on old installs)
	ConnMark       string   // connection mark for VPN connections
	LanList        string   // interface list of the home network
	DomainSources  []string // plain domain lists
	IPSources      []string // CIDR lists
	ListsEvery     time.Duration
	MaxDeleteShare float64 // refuse sync if it would delete more than this share
	AdoptComments  []string

	PulseURL   string
	PulseToken string
	PulseEvery time.Duration
	RouterID   string

	DNSGuardOn    bool
	Base          string // where update.rsc / VERSION / images live
	IPv6          string
	DoHServers    []string
	DNSCheckEvery time.Duration

	DetectOn      bool
	DetectDryRun  bool
	DetectEvery   time.Duration
	DetectBatch   int
	DetectTimeout time.Duration

	StatusAddr string
	DataDir    string
	XrayBin    string
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envList(k, def string) []string {
	var out []string
	for _, p := range strings.Split(env(k, def), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envDur(k, def string) time.Duration {
	d, err := time.ParseDuration(env(k, def))
	if err != nil {
		d, _ = time.ParseDuration(def)
	}
	return d
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(env(k, "")); err == nil {
		return n
	}
	return def
}

const itdog = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/"

func loadConfig() Config {
	return Config{
		SubURL:   env("SUB_URL", ""),
		SubHWID:  env("SUB_HWID", "mikrotik-vless"),
		SubUA:    env("SUB_UA", ""), // "" = setting on the page (default: Happ)
		Priority: envList("NODE_PRIORITY", ""),
		SubEvery: envDur("SUB_EVERY", "1h"),

		CheckURL:     env("CHECK_URL", "http://cp.cloudflare.com/generate_204"),
		CheckEvery:   envDur("CHECK_EVERY", "20s"),
		CheckTimeout: envDur("CHECK_TIMEOUT", "8s"),
		FailsToDown:  envInt("FAILS_TO_DOWN", 2),
		OKsToReturn:  envInt("OKS_TO_RETURN", 3),

		RosURL:  strings.TrimRight(env("ROS_URL", "http://172.17.0.1"), "/"),
		RosUser: env("ROS_USER", ""),
		RosPass: env("ROS_PASS", ""),

		ListName:   env("LIST_NAME", ""), // "" = mik-vpn-domains on V2rayMik-era routers, else zr-vpn,
		DNSForward: env("DNS_FORWARD", ""),
		RouteTable: env("ROUTE_TABLE", ""),
		ConnMark:   env("CONN_MARK", "zr-conn"),
		LanList:    env("LAN_LIST", "LAN"),
		// base list; services (page «Сервисы») add their own lists on top
		DomainSources:  envList("DOMAIN_SOURCES", itdog+"Russia/inside-raw.lst"),
		IPSources:      envList("IP_SOURCES", ""),
		ListsEvery:     envDur("LISTS_EVERY", "6h"),
		MaxDeleteShare: 0.25,
		AdoptComments:  envList("ADOPT_COMMENTS", "mik-Russia-inside,mik-telegram-ip"),

		PulseURL:   env("PULSE_URL", ""),
		PulseToken: env("PULSE_TOKEN", ""),
		PulseEvery: envDur("PULSE_EVERY", "60s"),
		RouterID:   env("ROUTER_ID", "home"),

		DNSGuardOn:    env("DNS_GUARD", "1") != "0",
		Base:          strings.TrimRight(env("ZR_BASE", ""), "/"),
		IPv6:          env("IPV6", "auto"),
		DoHServers:    envList("DOH_SERVERS", strings.Join(defaultDoH, ",")),
		DNSCheckEvery: envDur("DNS_CHECK_EVERY", "60s"),

		DetectOn:      env("DETECT", "1") != "0",
		DetectDryRun:  env("DETECT_DRY_RUN", "0") == "1",
		DetectEvery:   envDur("DETECT_EVERY", "5s"),
		DetectBatch:   envInt("DETECT_BATCH", 30),
		DetectTimeout: envDur("DETECT_TIMEOUT", "5s"),

		StatusAddr: env("STATUS_ADDR", ":8080"),
		DataDir:    env("DATA_DIR", "/data"),
		XrayBin:    env("XRAY_BIN", "/usr/local/bin/xray"),
	}
}
