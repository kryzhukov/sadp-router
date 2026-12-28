package updatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.6.0", "0.5.9", 1},
		{"v0.6.0", "0.6", 0},
		{"0.5.9", "0.6.0", -1},
		{"0.6.0", "0.6.0", 0},
		{"1.0", "0.99.99", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCheckURL(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/kryzhukov/sadp-router/releases/tag/v9.9.9","published_at":"2026-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()
	info := CheckURL(context.Background(), srv.URL, "0.6.0")
	if !info.Available || info.Latest != "9.9.9" || info.URL == "" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if len(gotUA) < 11 || gotUA[:11] != "sadp-router" {
		t.Fatalf("user-agent = %q", gotUA)
	}
}

func TestCheckURLSameVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v0.6.0","html_url":"https://github.com/kryzhukov/sadp-router/releases/tag/v0.6.0"}`))
	}))
	defer srv.Close()
	info := CheckURL(context.Background(), srv.URL, "0.6.0")
	if info.Available {
		t.Fatalf("same version reported as update: %+v", info)
	}
}
