package main

// Services: named sets of domains and subnets that always go via VPN, toggled on the page.

type Service struct {
	ID      string
	Title   string
	Domains []string // URLs of plain domain lists
	Extra   []string // extra domains
	Subnets []string // URLs of CIDR lists
	Default bool
	// Always: via VPN for every device, even in "всё напрямую" mode (separate address-list).
	Always bool
}

const itdogSvc = itdog + "Services/"
const itdogNet = itdog + "Subnets/IPv4/"

var serviceCatalog = []Service{
	{ID: "telegram", Title: "Telegram", Domains: []string{itdogSvc + "telegram.lst"}, Subnets: []string{itdogNet + "telegram.lst"}, Default: true},
	{ID: "discord", Title: "Discord (включая голос)", Domains: []string{itdogSvc + "discord.lst"}, Subnets: []string{itdogNet + "discord.lst"}, Default: true},
	{ID: "youtube", Title: "YouTube", Domains: []string{itdogSvc + "youtube.lst"}, Default: true},
	{ID: "meta", Title: "Instagram, WhatsApp, Facebook", Domains: []string{itdogSvc + "meta.lst"}, Subnets: []string{itdogNet + "meta.lst"}, Default: true},
	{ID: "roblox", Title: "Roblox и Roblox Studio (на всех устройствах, всегда)", Domains: []string{itdogSvc + "roblox.lst"},
		Extra:   []string{"roblox.com", "rbxcdn.com", "robloxdev.com", "rbxinfra.net", "rbxinfra.com", "robloxlabs.com", "roblox.qq.com", "arkoselabs.com", "arkoselabs.io"},
		Subnets: []string{itdogNet + "roblox.lst"}, Default: true, Always: true},
	{ID: "twitter", Title: "X (Twitter)", Domains: []string{itdogSvc + "twitter.lst"}, Subnets: []string{itdogNet + "twitter.lst"}},
	{ID: "tiktok", Title: "TikTok", Domains: []string{itdogSvc + "tiktok.lst"}},
	{ID: "ai", Title: "ChatGPT, Claude, Gemini и другие ИИ", Domains: []string{itdogSvc + "google_ai.lst"},
		Extra: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
			"anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "perplexity.ai", "x.ai", "grok.com"}},
	{ID: "spotify", Title: "Spotify", Extra: []string{"spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "spoti.fi", "audio-ak-spotify-com.akamaized.net"}},
	{ID: "hdrezka", Title: "HDrezka", Domains: []string{itdogSvc + "hdrezka.lst"}},
	{ID: "google_play", Title: "Google Play (обновления приложений)", Domains: []string{itdogSvc + "google_play.lst"}},
	{ID: "google_meet", Title: "Google Meet", Domains: []string{itdogSvc + "google_meet.lst"}, Subnets: []string{itdogNet + "google_meet.lst"}},
}

func serviceByID(id string) *Service {
	for i := range serviceCatalog {
		if serviceCatalog[i].ID == id {
			return &serviceCatalog[i]
		}
	}
	return nil
}

// enabledServices returns the services switched on (user choice, else the default).
func (o *Overrides) enabledServices() []Service {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []Service
	for _, s := range serviceCatalog {
		on, set := o.Services[s.ID]
		if (set && on) || (!set && s.Default) {
			out = append(out, s)
		}
	}
	return out
}

func (o *Overrides) setServices(on map[string]bool) {
	o.mu.Lock()
	if o.Services == nil {
		o.Services = map[string]bool{}
	}
	for _, s := range serviceCatalog {
		o.Services[s.ID] = on[s.ID]
	}
	o.save()
	o.mu.Unlock()
}
