package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sadp-web/internal/hik"
	"sadp-web/internal/ndmauth"
	"sadp-web/internal/sadp"
)

func TestStaticLoginSession(t *testing.T) {
	s := &server{
		sessions:   newSessionStore(),
		authMode:   "static",
		staticUser: "admin",
		staticPass: "secret",
	}
	h := sessionAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), s.sessions)

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"missing", `{}`, http.StatusBadRequest},
		{"bad", `{"login":"admin","password":"wrong"}`, http.StatusUnauthorized},
		{"good", `{"login":"admin","password":"secret"}`, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(tc.body))
		s.apiLogin(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: login status %d, want %d", tc.name, rec.Code, tc.want)
		}
		if tc.want == http.StatusOK {
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "sadp_session" || cookies[0].Value == "" {
				t.Fatalf("login did not set a session cookie: %#v", cookies)
			}
			req = httptest.NewRequest(http.MethodGet, "/api/devices", nil)
			req.AddCookie(cookies[0])
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("session request status %d, want 200", rec.Code)
			}
		}
	}

	// No route may emit a Basic challenge; otherwise browsers open their native
	// login dialog for the page or a missing favicon.
	for _, path := range []string{"/", "/favicon.ico", "/api/session"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("%s emitted WWW-Authenticate: %q", path, rec.Header().Get("WWW-Authenticate"))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status %d, want 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("public index status %d, want 200", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers = %v", rec.Header())
	}
}

func TestScanRejectsBadSeconds(t *testing.T) {
	s := &server{scanner: sadp.NewScanner(sadp.Options{Duration: time.Second})}
	for _, body := range []string{`{"seconds":31}`, `{"seconds":-2}`, `{bad`} {
		req := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.apiScan(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: code %d, want 400", body, rec.Code)
		}
	}
}

func TestSplitTargets(t *testing.T) {
	got := splitTargets(" 127.0.0.1:37020, ,192.168.1.1:37020 ")
	if len(got) != 2 || got[0] != "127.0.0.1:37020" || got[1] != "192.168.1.1:37020" {
		t.Fatalf("got %#v", got)
	}
	if splitTargets("  ") != nil {
		t.Fatal("empty input should be nil")
	}
}

func TestRouterLoginSession(t *testing.T) {
	ndm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("WWW-Authenticate", `x-ndw2-interactive realm="Keenetic Giga" challenge="abc"`)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-value"})
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Login    string `json:"login"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if body.Login == "admin" && body.Password == "cca54c004fa597af005554ab53b78bd2a44a723056bb83eb57a0528f431daa8c" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ndm.Close()

	s := &server{auth: ndmauth.New(ndm.URL), sessions: newSessionStore(), authMode: "router"}
	h := sessionAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), s.sessions)

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"missing", `{}`, http.StatusBadRequest},
		{"bad", `{"login":"admin","password":"wrong"}`, http.StatusUnauthorized},
		{"good", `{"login":"admin","password":"secret"}`, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(tc.body))
		s.apiLogin(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: login status %d, want %d", tc.name, rec.Code, tc.want)
		}
		if tc.want == http.StatusOK {
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "sadp_session" || cookies[0].Value == "" {
				t.Fatalf("login did not set a session cookie: %#v", cookies)
			}
			req = httptest.NewRequest(http.MethodGet, "/api/devices", nil)
			req.AddCookie(cookies[0])
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("session request status %d, want 200", rec.Code)
			}
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/devices", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status %d, want 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("public index status %d, want 200", rec.Code)
	}
}

func TestDeviceActionRequiresConfirmation(t *testing.T) {
	s := &server{scanner: sadp.NewScanner(sadp.Options{Duration: time.Second})}
	body := `{"action":"activate","mac":"AA:BB:CC:DD:EE:FF","password":"admin123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/device/action", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.apiDeviceAction(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestDeviceActionUnknownDevice(t *testing.T) {
	s := &server{scanner: sadp.NewScanner(sadp.Options{Duration: time.Second})}
	body := `{"action":"questions","mac":"AA:BB:CC:DD:EE:FF"}`
	req := httptest.NewRequest(http.MethodPost, "/api/device/action", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.apiDeviceAction(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Results []deviceActionResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 1 || got.Results[0].Error == "" {
		t.Fatalf("results = %#v", got.Results)
	}
}

func TestPasswordCommandStatus(t *testing.T) {
	for _, tc := range []struct {
		res  *hik.Result
		want string
	}{
		{&hik.Result{StatusCode: 1, Status: "OK"}, "success"},
		{&hik.Result{StatusCode: 1, Status: ""}, "success"},
		{&hik.Result{StatusCode: 6, Status: "Invalid Operation"}, "Invalid Operation"},
		{nil, "success"},
	} {
		if got := passwordCommandStatus(tc.res); got != tc.want {
			t.Fatalf("status(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
}
