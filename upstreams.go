package main

import (
	"regexp"
	"sort"
	"strings"
)

var upstreamNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)

func (s *RuntimeSettings) reloadUpstreams() error {
	db, err := s.store.listUpstreams()
	if err != nil {
		return err
	}
	s.upmu.Lock()
	s.dbUps = db
	s.upmu.Unlock()
	return nil
}

// Upstreams returns all upstreams in delivery order: environment/file ones first, then the ones from the web UI.
func (s *RuntimeSettings) Upstreams() []Upstream {
	s.upmu.RLock()
	defer s.upmu.RUnlock()
	byName := map[string]Upstream{}
	for _, d := range s.dbUps {
		byName[d.Name] = d
	}
	var out []Upstream
	for _, e := range s.envUps {
		if d, ok := byName[e.Name]; ok { // saved in the web UI: overrides the environment values
			m := d
			m.Source, m.Overridden, m.Position = "env", true, e.Position
			m.PasswordEnv = e.PasswordEnv // used when no password was saved in the UI
			out = append(out, m)
			delete(byName, e.Name)
		} else {
			out = append(out, e)
		}
	}
	for _, d := range s.dbUps {
		if _, ok := byName[d.Name]; ok {
			out = append(out, d)
		}
	}
	return out
}

// ActiveUpstreams are the enabled ones, in delivery order.
func (s *RuntimeSettings) ActiveUpstreams() []Upstream {
	var out []Upstream
	for _, u := range s.Upstreams() {
		if u.Enabled {
			out = append(out, u)
		}
	}
	return out
}

func (s *RuntimeSettings) FindUpstream(name string) (Upstream, bool) {
	for _, u := range s.Upstreams() {
		if u.Name == name {
			return u, true
		}
	}
	return Upstream{}, false
}

// ValidateUpstream normalises and checks an upstream definition.
func ValidateUpstream(u *Upstream) error {
	u.Name, u.Host = strings.TrimSpace(u.Name), strings.TrimSpace(u.Host)
	if !upstreamNameRE.MatchString(u.Name) {
		return verr("name: 1-40 characters, letters, digits and . _ -")
	}
	if u.Host == "" || strings.ContainsAny(u.Host, " /\\") {
		return verr("host is required")
	}
	u.Security = strings.ToLower(u.Security)
	if u.Security == "" {
		u.Security = "starttls"
	}
	if u.Security != "starttls" && u.Security != "ssl" && u.Security != "none" {
		return verr("security must be starttls, ssl or none")
	}
	if u.Port == 0 {
		u.Port = 587
		if u.Security == "ssl" {
			u.Port = 465
		}
	}
	if u.Port < 1 || u.Port > 65535 {
		return verr("port must be 1..65535")
	}
	if u.Timeout == 0 {
		u.Timeout = 30
	}
	if u.Timeout < 1 || u.Timeout > 300 {
		return verr("timeout must be 1..300 seconds")
	}
	u.Username = strings.TrimSpace(u.Username)
	return nil
}

func (s *RuntimeSettings) findDB(name string) (Upstream, bool) {
	s.upmu.RLock()
	defer s.upmu.RUnlock()
	for _, u := range s.dbUps {
		if u.Name == name {
			return u, true
		}
	}
	return Upstream{}, false
}

func (s *RuntimeSettings) isEnvUpstream(name string) bool {
	for _, e := range s.envUps {
		if e.Name == name {
			return true
		}
	}
	return false
}

// SaveUpstream creates or updates an upstream. A nil password keeps the stored one.
func (s *RuntimeSettings) SaveUpstream(u Upstream, password *string, by string) error {
	if err := ValidateUpstream(&u); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, existed := s.findDB(u.Name)
	if u.Position == 0 {
		u.Position = 100
	}
	if err := s.store.upsertUpstream(u, password); err != nil {
		return err
	}
	if err := s.reloadUpstreams(); err != nil {
		return err
	}
	verb := "created"
	if existed {
		verb = "updated"
	}
	logf("[settings] %s %s upstream '%s' (%s:%d/%s)", by, verb, u.Name, u.Host, u.Port, u.Security)
	return nil
}

func (s *RuntimeSettings) DeleteUpstream(name, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, saved := s.findDB(name)
	if s.isEnvUpstream(name) {
		if !saved {
			return verr("'%s' is defined in the environment / config file and can only be removed there", name)
		}
		if err := s.store.deleteUpstream(name); err != nil {
			return err
		}
		logf("[settings] %s reset upstream '%s' to its environment values", by, name)
		return s.reloadUpstreams()
	}
	if !saved {
		return errNotFound
	}
	s.umu.RLock()
	var users []string
	for n, u := range s.dbUsers {
		if contains(splitNames(u["upstreams"]), name) {
			users = append(users, n)
		}
	}
	for n, pr := range s.profiles {
		if contains(splitNames(pr["upstreams"]), name) {
			users = append(users, n)
		}
	}
	s.umu.RUnlock()
	if len(users) > 0 {
		sort.Strings(users)
		return verr("upstream '%s' is used by user(s) %s - change them first", name, strings.Join(users, ", "))
	}
	if err := s.store.deleteUpstream(name); err != nil {
		return err
	}
	if err := s.reloadUpstreams(); err != nil {
		return err
	}
	logf("[settings] %s deleted upstream '%s'", by, name)
	return nil
}

// UpstreamView is the API shape of an upstream; the password is never returned.
func UpstreamView(u Upstream) Row {
	return Row{"name": u.Name, "host": u.Host, "port": u.Port, "security": u.Security, "username": u.Username,
		"has_password": u.HasPassword(), "timeout": u.Timeout, "verify_tls": u.VerifyTLS, "enabled": u.Enabled,
		"position": u.Position, "source": u.Source, "overridden": u.Overridden}
}
