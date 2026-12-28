package hik

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateFirmwareDigest(t *testing.T) {
	const realm, nonce, login, password = "test-realm", "abcdef0123456789", "admin", "secret"
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("WWW-Authenticate", `Digest realm="`+realm+`", qop="auth", nonce="`+nonce+`", opaque=""`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		if r.ContentLength != 8 {
			t.Errorf("content length = %d", r.ContentLength)
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<ResponseStatus><statusCode>1</statusCode><statusString>OK</statusString></ResponseStatus>`))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "digicap.dav")
	if err := os.WriteFile(path, []byte("firmware"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := UpdateFirmware(context.Background(), "127.0.0.1", port, login, password, path)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 1 || res.Status != "OK" {
		t.Fatalf("status = %+v", res)
	}
	if !strings.HasPrefix(gotAuth, "Digest ") || !strings.Contains(gotAuth, `username="admin"`) {
		t.Fatalf("authorization = %q", gotAuth)
	}
	// Verify the RFC 2617 qop=auth response independently.
	ha1 := md5hex(login + ":" + realm + ":" + password)
	ha2 := md5hex("PUT:/ISAPI/System/updateFirmware")
	parts := strings.Split(gotAuth, ",")
	nc, cnonce, response := "", "", ""
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "nc=") {
			nc = strings.TrimPrefix(p, "nc=")
		}
		if strings.HasPrefix(p, `cnonce="`) {
			cnonce = strings.Trim(p[len(`cnonce="`):], `"`)
		}
		if strings.HasPrefix(p, `response="`) {
			response = strings.Trim(p[len(`response="`):], `"`)
		}
	}
	want := md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":auth:" + ha2)
	if response != want {
		t.Fatalf("digest response = %q, want %q (auth %q)", response, want, gotAuth)
	}
}
