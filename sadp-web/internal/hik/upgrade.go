// Package hik uploads a Hikvision firmware image through the device ISAPI.
//
// SADP itself discovers devices; firmware files are delivered by the camera/NVR
// web service.  This package implements the HTTP Digest handshake and streams
// digicap.dav without loading it into memory.
package hik

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxReplyBytes = 1 << 20

// Result is the device's XML acknowledgement.
type Result struct {
	StatusCode int
	Status     string
	Raw        string
}

// UpdateFirmware PUTs path to /ISAPI/System/updateFirmware.
func UpdateFirmware(ctx context.Context, host, httpPort, username, password, path string) (*Result, error) {
	if host == "" {
		return nil, errors.New("device address is empty")
	}
	if username == "" || password == "" {
		return nil, errors.New("device login and password are required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, errors.New("firmware file is empty or not regular")
	}
	if httpPort == "" {
		httpPort = "80"
	}
	base := "http://" + net.JoinHostPort(host, httpPort)
	target := base + "/ISAPI/System/updateFirmware"

	client := &http.Client{Timeout: 15 * time.Minute}
	challenge, err := digestChallenge(ctx, client, target)
	if err != nil {
		return nil, err
	}
	auth := digestAuthorization(challenge, username, password, http.MethodPut, "/ISAPI/System/updateFirmware")

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, f)
	if err != nil {
		return nil, err
	}
	req.ContentLength = st.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", auth)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("device rejected the login or password (HTTP 401)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("firmware upload failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	res := &Result{Raw: string(body)}
	res.StatusCode, res.Status = parseStatus(body)
	if res.StatusCode != 0 && res.StatusCode != 1 && res.StatusCode != 4 {
		return res, fmt.Errorf("device status %d: %s", res.StatusCode, res.Status)
	}
	return res, nil
}

type challenge struct {
	realm, nonce, qop, opaque, algorithm string
}

func digestChallenge(ctx context.Context, client *http.Client, target string) (challenge, error) {
	// A GET is used only to obtain the nonce; devices answer 401 before the
	// method is considered. This avoids sending a multi-megabyte body twice.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return challenge{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return challenge{}, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReplyBytes))
	_ = resp.Body.Close()
	h := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(strings.ToLower(h), "digest") {
		return challenge{}, fmt.Errorf("device did not offer HTTP Digest authentication (HTTP %d)", resp.StatusCode)
	}
	return parseChallenge(h), nil
}

var attrRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|([^,\s]+))`)

func parseChallenge(header string) challenge {
	c := challenge{algorithm: "MD5"}
	for _, m := range attrRE.FindAllStringSubmatch(header, -1) {
		v := m[2]
		if v == "" {
			v = m[3]
		}
		switch strings.ToLower(m[1]) {
		case "realm":
			c.realm = v
		case "nonce":
			c.nonce = v
		case "qop":
			c.qop = v
		case "opaque":
			c.opaque = v
		case "algorithm":
			c.algorithm = v
		}
	}
	return c
}

func digestAuthorization(c challenge, login, password, method, uri string) string {
	ha1 := md5hex(login + ":" + c.realm + ":" + password)
	ha2 := md5hex(method + ":" + uri)
	nc := "00000001"
	var b [8]byte
	_, _ = rand.Read(b[:])
	cnonce := hex.EncodeToString(b[:])
	response := md5hex(ha1 + ":" + c.nonce + ":" + ha2)
	if c.qop != "" {
		response = md5hex(ha1 + ":" + c.nonce + ":" + nc + ":" + cnonce + ":" + c.qop + ":" + ha2)
	}
	parts := []string{
		`username="` + quote(login) + `"`,
		`realm="` + quote(c.realm) + `"`,
		`nonce="` + quote(c.nonce) + `"`,
		`uri="` + quote(uri) + `"`,
		`response="` + response + `"`,
	}
	if c.qop != "" {
		parts = append(parts, "qop=auth", "nc="+nc, `cnonce="`+cnonce+`"`)
	}
	if c.opaque != "" {
		parts = append(parts, `opaque="`+quote(c.opaque)+`"`)
	}
	if c.algorithm != "" {
		parts = append(parts, "algorithm="+c.algorithm)
	}
	return "Digest " + strings.Join(parts, ", ")
}

func quote(s string) string { return strings.ReplaceAll(s, `"`, `\"`) }

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

var statusCodeRE = regexp.MustCompile(`<statusCode>\s*(\d+)\s*</statusCode>`)
var statusStringRE = regexp.MustCompile(`<statusString>\s*([^<]*)\s*</statusString>`)

func parseStatus(body []byte) (int, string) {
	code := 0
	if m := statusCodeRE.FindSubmatch(body); m != nil {
		code, _ = strconv.Atoi(string(m[1]))
	}
	text := ""
	if m := statusStringRE.FindSubmatch(body); m != nil {
		text = strings.TrimSpace(string(m[1]))
	}
	return code, text
}

// EndpointURL is exposed for tests and for the CLI's display.
func EndpointURL(host, port string) string {
	if port == "" {
		port = "80"
	}
	u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: "/ISAPI/System/updateFirmware"}
	return u.String()
}

// ChangePassword updates one ISAPI user through /ISAPI/Security/users/1.
// The old password is used for the HTTP Digest handshake; the new one is sent
// in the XML body and is never placed in a URL.
func ChangePassword(ctx context.Context, host, httpPort, username, oldPassword, newPassword string) (*Result, error) {
	if host == "" {
		return nil, errors.New("device address is empty")
	}
	if username == "" {
		username = "admin"
	}
	if oldPassword == "" || newPassword == "" {
		return nil, errors.New("old and new passwords are required")
	}
	if len(newPassword) < 8 || len(newPassword) > 16 {
		return nil, errors.New("new password must be 8..16 characters")
	}
	if httpPort == "" {
		httpPort = "80"
	}
	uri := "/ISAPI/Security/users/1"
	target := "http://" + net.JoinHostPort(host, httpPort) + uri
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><User version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"><id>1</id><userName>%s</userName><password>%s</password></User>`,
		xmlEscape(username), xmlEscape(newPassword))

	client := &http.Client{Timeout: 30 * time.Second}
	challenge, err := digestChallenge(ctx, client, target)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Authorization", digestAuthorization(challenge, username, oldPassword, http.MethodPut, uri))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("device rejected the login or old password (HTTP 401)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("password change failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(reply)))
	}
	res := &Result{Raw: string(reply)}
	res.StatusCode, res.Status = parseStatus(reply)
	if res.StatusCode != 0 && res.StatusCode != 1 {
		return res, fmt.Errorf("device status %d: %s", res.StatusCode, res.Status)
	}
	return res, nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
