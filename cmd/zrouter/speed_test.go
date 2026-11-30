package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Сервер с задержкой до первого байта и общим ограничением ~100 Мбит/с на все соединения:
// замер должен показать близкое к 100, а не занижать из-за рукопожатий.
func TestMeasureNearLinkRate(t *testing.T) {
	const rate = 12.5e6 // байт/с = 100 Мбит/с
	var mu sync.Mutex
	next := time.Now()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		chunk := make([]byte, 32<<10)
		for sent := 0; sent < 12<<20; sent += len(chunk) { // файл конечный (как у Cloudflare: до 50 МБ), поток запрашивает его снова
			mu.Lock()
			now := time.Now()
			if next.Before(now) {
				next = now
			}
			next = next.Add(time.Duration(float64(len(chunk)) / rate * float64(time.Second)))
			wait := time.Until(next)
			mu.Unlock()
			time.Sleep(wait)
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	old := speedURL
	speedURL = srv.URL
	defer func() { speedURL = old }()
	got := measure(&http.Client{})
	if got < 80 || got > 115 {
		t.Fatalf("замер %.1f Мбит/с при канале 100", got)
	}
}

func TestMeasureFailedServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	old := speedURL
	speedURL = srv.URL
	defer func() { speedURL = old }()
	if got := measure(&http.Client{}); got != 0 {
		t.Fatalf("ожидали 0, получили %.1f", got)
	}
}
