// Package updatecheck asks the public GitHub releases API whether a newer
// SADP Router build exists.  It never downloads or executes an update: the
// Web UI only shows a link the administrator can open deliberately.
package updatecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const Repository = "kryzhukov/sadp-router"

// Info is the version state shown in the Web UI.
type Info struct {
	Current     string `json:"current"`
	Latest      string `json:"latest,omitempty"`
	URL         string `json:"url,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	Available   bool   `json:"available"`
	Error       string `json:"error,omitempty"`
}

type release struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
}

// Check queries the latest published GitHub release for repository.
func Check(ctx context.Context, repository, current string) Info {
	return CheckURL(ctx, "https://api.github.com/repos/"+repository+"/releases/latest", current)
}

// CheckURL is Check with an explicit API endpoint, used by tests.
func CheckURL(ctx context.Context, endpoint, current string) Info {
	info := Info{Current: current}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "sadp-router/"+current)
	client := &http.Client{Timeout: 7 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		info.Error = "GitHub недоступен: " + err.Error()
		return info
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		info.Error = err.Error()
		return info
	}
	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub вернул HTTP %d", resp.StatusCode)
		return info
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		info.Error = "некорректный ответ GitHub: " + err.Error()
		return info
	}
	if rel.TagName == "" || rel.Draft || rel.Prerelease {
		info.Error = "нет опубликованного релиза"
		return info
	}
	info.Latest = strings.TrimPrefix(rel.TagName, "v")
	if strings.HasPrefix(rel.HTMLURL, "https://github.com/") {
		info.URL = rel.HTMLURL
	}
	info.PublishedAt = rel.PublishedAt
	if CompareVersions(info.Latest, current) > 0 {
		info.Available = true
	}
	return info
}

// CompareVersions compares dotted numeric versions such as 0.6.0 and 0.5.9.
// A leading "v", a missing component and a prerelease/build suffix are
// tolerated; an unparsable component is treated as zero.
func CompareVersions(a, b string) int {
	as := versionParts(a)
	bs := versionParts(b)
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	if v == "" {
		return nil
	}
	fields := strings.Split(v, ".")
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		n := 0
		for _, r := range f {
			if r < '0' || r > '9' {
				break
			}
			n = n*10 + int(r-'0')
		}
		out = append(out, n)
	}
	return out
}
