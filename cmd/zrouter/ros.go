package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Ros is a minimal RouterOS REST API client (RouterOS 7, /rest).
type Ros struct {
	base, user, pass string
	hc               *http.Client
}

func newRos(c Config) *Ros {
	return &Ros{base: c.RosURL + "/rest", user: c.RosUser, pass: c.RosPass,
		hc: &http.Client{Timeout: 60 * time.Second}}
}

func (r *Ros) do(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.base+path, rd)
	if err != nil {
		return err
	}
	req.SetBasicAuth(r.user, r.pass)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, truncate(string(data), 300))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

type rosItem map[string]string

func (r *Ros) list(path string, filter url.Values) ([]rosItem, error) {
	q := ""
	if len(filter) > 0 {
		q = "?" + filter.Encode()
	}
	var raw []map[string]any
	if err := r.do("GET", path+q, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]rosItem, 0, len(raw))
	for _, m := range raw {
		it := rosItem{}
		for k, v := range m {
			it[k] = fmt.Sprint(v)
		}
		out = append(out, it)
	}
	return out, nil
}

// obj reads a singleton menu like /ip/dns (REST returns an object, not a list).
func (r *Ros) obj(path string) (rosItem, error) {
	var raw map[string]any
	if err := r.do("GET", path, nil, &raw); err != nil {
		return nil, err
	}
	it := rosItem{}
	for k, v := range raw {
		it[k] = fmt.Sprint(v)
	}
	return it, nil
}

func (r *Ros) add(path string, item map[string]string) error {
	return r.do("PUT", path, item, nil)
}

func (r *Ros) set(path, id string, item map[string]string) error {
	return r.do("PATCH", path+"/"+id, item, nil)
}

func (r *Ros) remove(path, id string) error {
	// RouterOS ids look like "*6"; the "*" must stay literal (escaped %2A is rejected)
	return r.do("DELETE", path+"/"+id, nil, nil)
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
