package ndmauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProofVector(t *testing.T) {
	got := proof("admin", "Keenetic Giga", "secret", "abc")
	want := "cca54c004fa597af005554ab53b78bd2a44a723056bb83eb57a0528f431daa8c"
	if got != want {
		t.Fatalf("proof = %q, want %q", got, want)
	}
}

func TestNDW2Challenge(t *testing.T) {
	headers := []string{
		`x-ndw4-interactive endpoint="/auth" data="e30="`,
		`x-ndw2-interactive realm="Keenetic Giga" challenge="abc" session_id="sid"`,
	}
	realm, challenge := ndw2Challenge(headers)
	if realm != "Keenetic Giga" || challenge != "abc" {
		t.Fatalf("realm=%q challenge=%q", realm, challenge)
	}
	if realm, challenge = ndw2Challenge([]string{"Basic realm=\"x\""}); realm != "" || challenge != "" {
		t.Fatalf("unexpected parse: %q %q", realm, challenge)
	}
}

func srvURL(r *http.Request) string {
	return "http://" + r.Host
}

func TestValidator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("X-NDM-Realm", "Keenetic Giga")
			w.Header().Set("X-NDM-Challenge", "abc")
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-value"})
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Origin") != srvURL(r) || r.Header.Get("Referer") != srvURL(r)+"/" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Cookie") != "sid=cookie-value" {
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
		if body.Login == "admin" && body.Password == proof("admin", "Keenetic Giga", "secret", "abc") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	v := New(srv.URL)
	if !v.Check("admin", "secret") {
		t.Fatal("valid credentials rejected")
	}
	if v.Check("admin", "wrong") {
		t.Fatal("invalid credentials accepted")
	}
	if v.Check("", "secret") {
		t.Fatal("empty login accepted")
	}
}
