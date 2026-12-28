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

// Keys : clés facultatives saisies par l'utilisateur. Elles ne quittent son profil Windows que vers leur service.
// shortcut: fichier en clair protégé par les droits du profil, à chiffrer (DPAPI) si une clé payante est ajoutée.
type Keys struct {
	URLhaus      string `json:"urlhaus"`
	SafeBrowsing string `json:"safeBrowsing"`
}

var keyFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{0,200}$`)

// refusal rend le motif d'un refus de clé (voir denied), ou un texte vide si l'erreur vient d'ailleurs.
func refusal(err error) Text {
	t, _ := errors.AsType[Text](err)
	return t
}

// denied lit une réponse en erreur. Google répond 400 aussi bien pour une clé fausse que pour une adresse invalide.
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
	// Reprend le dossier de l'ancien nom. Sans effet s'il n'existe pas ou si le nouveau est déjà là.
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

// callList interroge une liste à clé. Les redirections sont refusées : elles emporteraient la clé.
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

// fileHosts : sites où chacun dépose des fichiers, sans être des plateformes de pages.
var fileHosts = strings.Fields("bitbucket.org gitlab.com mediafire.com mega.nz archive.org sourceforge.net pastebin.com catbox.moe")

// askURLhaus cherche les fichiers malveillants distribués depuis cet hôte.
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
	// Sur github.com ou une plateforme, un fichier signalé ne dit rien du reste du site.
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

// askSafeBrowsing vérifie l'adresse, sans ses paramètres qui peuvent être personnels.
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
