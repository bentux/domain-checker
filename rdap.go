package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	errNoRDAP   = errors.New("ce registre ne publie pas ses données")
	errNotFound = errors.New("domaine absent du registre")
)

// Registration est la fiche du domaine au registre. Une date absente vaut zéro.
type Registration struct {
	Created, Expires time.Time
	Registrar        string
	Status           []string
}

// getJSON lit un document JSON de 2 Mo au plus ; un 404 devient errNotFound.
func getJSON(ctx context.Context, client *http.Client, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registre : HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(dst)
}

// lookupRDAP trouve le registre officiel de l'extension via l'IANA, puis l'interroge.
func lookupRDAP(ctx context.Context, client *http.Client, bootstrap, domain string) (*Registration, error) {
	var boot struct {
		Services [][][]string `json:"services"`
	}
	if err := getJSON(ctx, client, bootstrap, &boot); err != nil {
		return nil, fmt.Errorf("liste des registres indisponible : %v", err)
	}
	tld := domain[strings.LastIndex(domain, ".")+1:]
	base := ""
	for _, s := range boot.Services {
		if len(s) != 2 {
			continue
		}
		for _, t := range s[0] {
			if strings.EqualFold(t, tld) {
				for _, u := range s[1] {
					if strings.HasPrefix(u, "https://") {
						base = u
					}
				}
			}
		}
	}
	if base == "" {
		return nil, errNoRDAP
	}
	var r struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Status   []string `json:"status"`
		Entities []struct {
			Roles []string `json:"roles"`
			VCard []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := getJSON(ctx, client, strings.TrimSuffix(base, "/")+"/domain/"+domain, &r); err != nil {
		return nil, err
	}
	reg := &Registration{Status: r.Status}
	for _, e := range r.Events {
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			continue
		}
		switch e.Action {
		case "registration":
			reg.Created = t
		case "expiration":
			reg.Expires = t
		}
	}
	for _, e := range r.Entities {
		for _, role := range e.Roles {
			if role == "registrar" {
				reg.Registrar = printable(vcardName(e.VCard))
			}
		}
	}
	return reg, nil
}

// vcardName lit le nom dans ["vcard", [["fn", {}, "text", "Nom"], …]].
func vcardName(v []any) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		if f, ok := p.([]any); ok && len(f) > 3 && f[0] == "fn" {
			s, _ := f[3].(string)
			return s
		}
	}
	return ""
}
