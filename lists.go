package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Keys: optional keys entered by the user. They leave the Windows profile only for their own service.
// shortcut: plain text file protected by the profile's permissions, encrypt it (DPAPI) if a paid key is added.
type Keys struct {
	URLhaus      string `json:"urlhaus"`
	SafeBrowsing string `json:"safeBrowsing"`
}

var keyFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{0,200}$`)

// refusal returns why a key was rejected (see denied), or an empty text if the error comes from elsewhere.
func refusal(err error) Text {
	t, _ := errors.AsType[Text](err)
	return t
}

// denied reads an error response. Google answers 400 for a wrong key as well as for an invalid address.
func denied(status int, body []byte) error {
	switch {
	case bytes.Contains(body, []byte(`"SERVICE_DISABLED"`)):
		return tr("Clé reconnue, mais l'API Safe Browsing n'est pas activée dans votre projet Google", "Key recognized, but the Safe Browsing API is not enabled in your Google project")
	case bytes.Contains(body, []byte(`"API_KEY_SERVICE_BLOCKED"`)):
		return tr("Clé reconnue, mais ses restrictions n'autorisent pas l'API Safe Browsing", "Key recognized, but its restrictions do not allow the Safe Browsing API")
	case status == http.StatusUnauthorized, status == http.StatusForbidden, bytes.Contains(body, []byte(`"API_KEY_INVALID"`)):
		return tr("Clé refusée par le service", "Key rejected by the service")
	}
	return fmt.Errorf("HTTP %d", status)
}

func keysPath() (string, error) {
	dir, err := os.UserConfigDir()
	// Takes over the folder of the old name. No effect if it does not exist or if the new one is already there.
	_ = os.Rename(filepath.Join(dir, "DomaineChecker"), filepath.Join(dir, "DomainChecker"))
	return filepath.Join(dir, "DomainChecker", "cles.json"), err
}

func loadKeys() (k Keys, err error) {
	p, err := keysPath()
	if err != nil {
		return k, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	return k, json.Unmarshal(b, &k)
}

func saveKeys(k Keys) error {
	k.URLhaus, k.SafeBrowsing = strings.TrimSpace(k.URLhaus), strings.TrimSpace(k.SafeBrowsing)
	if !keyFormat.MatchString(k.URLhaus) || !keyFormat.MatchString(k.SafeBrowsing) {
		return tr("Une clé ne contient que des lettres, des chiffres, « - » et « _ ». Copiez-la à nouveau.", "A key contains only letters, digits, “-” and “_”. Copy it again.")
	}
	p, err := keysPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

// callList queries a list that needs a key. Redirects are refused: they would carry the key along.
func (c *Checker) callList(ctx context.Context, method, endpoint, body, header, key string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(header, key)
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	client := *c.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return denied(resp.StatusCode, body)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(dst)
}

// fileHosts: sites where anyone can drop files, without being page platforms.
var fileHosts = strings.Fields("bitbucket.org gitlab.com mediafire.com mega.nz archive.org sourceforge.net pastebin.com catbox.moe")

// askURLhaus looks for malicious files distributed from this host.
func (c *Checker) askURLhaus(ctx context.Context, t Target, key string) FilterResult {
	r := FilterResult{Name: "URLhaus"}
	var out struct {
		Status string `json:"query_status"`
		URLs   []struct {
			Status string `json:"url_status"`
		} `json:"urls"`
	}
	err := c.callList(ctx, http.MethodPost, c.urlhaus, url.Values{"host": {t.Host}}.Encode(), "Auth-Key", key, &out)
	r.Refused = refusal(err)
	r.Answered = err == nil && (out.Status == "ok" || out.Status == "no_results")
	// On github.com or a platform, a reported file says nothing about the rest of the site.
	if _, known := isOfficial(t); known || t.Shared != "" || slices.Contains(fileHosts, t.Domain) {
		r.Elsewhere = r.Answered && len(out.URLs) > 0
		return r
	}
	r.Past = r.Answered && len(out.URLs) > 0
	for _, u := range out.URLs {
		r.Blocked = r.Blocked || u.Status == "online"
	}
	return r
}

// askSafeBrowsing checks the address, without its parameters, which may be personal.
func (c *Checker) askSafeBrowsing(ctx context.Context, link, key string) FilterResult {
	r := FilterResult{Name: "Google Safe Browsing"}
	var out struct {
		Threats []json.RawMessage `json:"threats"`
	}
	err := c.callList(ctx, http.MethodGet, c.safeBrowsing+"?alt=json&urls="+url.QueryEscape(link), "", "X-Goog-Api-Key", key, &out)
	r.Refused = refusal(err)
	r.Answered = err == nil
	r.Blocked = len(out.Threats) > 0
	return r
}
