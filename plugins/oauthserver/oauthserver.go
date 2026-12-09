// Package oauthserver makes sesam an OAuth 2.1 authorization server: other
// programs (MCP clients, command-line tools, other apps) get access to the
// app on behalf of a signed-in person, after the person agreed.
//
//	oa := oauthserver.New(oauthserver.Options{
//		LoginURL:   "/sign-in",  // the app's pages; sesam brings no UI
//		ConsentURL: "/consent",
//		Scopes:     map[string]string{"projects:read": "See your projects"},
//		Resources:  []string{"https://app.example.com/mcp"},
//	})
//	auth, _ := sesam.New(sesam.Config{…, Plugins: []sesam.Plugin{pw, oa}})
//	mux.Handle("GET "+oa.MetadataPath(), oa.Metadata())
//	mcp := oauthserver.ProtectOptions{Resource: "https://app.example.com/mcp", Scopes: []string{"projects:read"}}
//	mux.Handle("GET "+oa.ResourceMetadataPath(mcp.Resource), oa.ResourceMetadata(mcp))
//	mux.Handle("/mcp", oa.Protect(mcp)(mcpHandler))
//
// That is all an MCP server needs (MCP authorization, 2026-07-28): a
// request without a token gets 401 naming the resource metadata, which
// names this server, whose metadata names the endpoints.
//
// Resources an app creates while running (one MCP address per workspace)
// are decided by Options.ResourceAllowed instead of Options.Resources;
// ProtectOptions.ResourceFunc then names the resource of each request.
//
// Only the authorization code flow with PKCE (S256) is offered, as OAuth
// 2.1 asks. Access and refresh tokens are random and stored as SHA-256
// hashes, like sessions: they can be revoked at once. Resource servers in
// the app check them with Protect or Verify, others with the introspection
// endpoint. Refresh tokens rotate; using one twice revokes every token of
// that grant.
//
// Clients are registered by the app (RegisterClient), identified by the
// https address of their metadata document (Client ID Metadata Documents,
// the way MCP prefers), or, if allowed, register themselves (RFC 7591).
package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ownlabs-dev/ablage"

	"github.com/ownlabs-dev/sesam/v2"
)

// Tables of the plugin.
const (
	TableClients  = "auth_oauth_clients"
	TableRequests = "auth_oauth_requests"
	TableCodes    = "auth_oauth_codes"
	TableTokens   = "auth_oauth_tokens"
	TableConsents = "auth_oauth_consents"
)

// OfflineAccess is the scope clients may ask for to show they want refresh
// tokens. It is always accepted; refresh tokens are issued either way.
const OfflineAccess = "offline_access"

// Options configure the plugin.
type Options struct {
	// LoginURL is the app's sign-in page. People who are not signed in
	// are sent there with ?return_to=<path>; after signing in, the page
	// sends them on to that path (it is always a path on this site).
	// Required.
	LoginURL string
	// ConsentURL is the app's page where people agree to give a program
	// access. It gets ?request=<id>, reads the request from
	// GET /oauth2/request?id=… and posts the answer to /oauth2/consent.
	// When a request cannot be sent back to the program (unknown program,
	// wrong address), it gets ?error=<code>&error_description=… instead.
	// Required.
	ConsentURL string

	// Scopes the app offers, with a sentence for the consent page, e.g.
	// "projects:read": "See your projects". sesam only stores and checks
	// them; what they allow is up to the app.
	Scopes map[string]string
	// DefaultScopes are granted when a program asks for none.
	DefaultScopes []string
	// Resources are the addresses tokens may be issued for (RFC 8707),
	// e.g. "https://app.example.com/mcp". A token is bound to the one a
	// program names and only accepted there. Programs that name none get
	// a token for the app's own API (resource "").
	Resources []string
	// ResourceAllowed decides about resources not in Resources, for apps
	// that create them while running (one MCP address per workspace, say).
	// It gets the context of the request being checked and the resource
	// in canonical form (lowercase scheme and host, no lone trailing
	// slash) and reports whether it is served. It is asked
	// whenever a resource is checked: authorization, consent, code and
	// refresh exchange, Verify, Protect, introspection and resource
	// metadata. Once it answers false, the resource gets no new tokens and
	// its existing tokens stop working. It must be safe for concurrent use
	// and fast; it runs on every request to a protected resource. Optional.
	ResourceAllowed func(ctx context.Context, resource string) bool

	// Issuer identifies this server in metadata and authorization
	// responses. Default: Config.BaseURL without a trailing slash.
	Issuer string

	// AccessTokenTTL (default 1 hour), RefreshTokenTTL (default 30 days),
	// CodeTTL (default 1 minute), RequestTTL (time to agree on the
	// consent page, default 10 minutes).
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	CodeTTL         time.Duration
	RequestTTL      time.Duration

	// DisableClientMetadataDocuments refuses client ids that are https
	// addresses of a metadata document. They are on by default: it is how
	// MCP clients identify themselves.
	DisableClientMetadataDocuments bool
	// MetadataDocumentTTL is how long a fetched metadata document is used
	// before it is fetched again. Default 1 hour.
	MetadataDocumentTTL time.Duration
	// HTTPClient fetches metadata documents. The default refuses private
	// and local addresses, redirects, answers over 5 KiB, and takes at
	// most 5 seconds.
	HTTPClient *http.Client

	// AllowRegistration lets programs register themselves (POST
	// /oauth2/register, RFC 7591). Off by default: MCP replaced it with
	// metadata documents; turn it on for older clients.
	AllowRegistration bool
}

// Plugin is the OAuth server plugin. Create it with New.
type Plugin struct {
	o         Options
	a         *sesam.Auth
	resources map[string]bool
	fetch     *http.Client

	clients  *ablage.Repository[clientRow]
	requests *ablage.Repository[requestRow]
	codes    *ablage.Repository[codeRow]
	tokens   *ablage.Repository[tokenRow]
	consents *ablage.Repository[consentRow]
}

// New returns the plugin.
func New(o Options) *Plugin {
	if o.AccessTokenTTL <= 0 {
		o.AccessTokenTTL = time.Hour
	}
	if o.RefreshTokenTTL <= 0 {
		o.RefreshTokenTTL = 30 * 24 * time.Hour
	}
	if o.CodeTTL <= 0 {
		o.CodeTTL = time.Minute
	}
	if o.RequestTTL <= 0 {
		o.RequestTTL = 10 * time.Minute
	}
	if o.MetadataDocumentTTL <= 0 {
		o.MetadataDocumentTTL = time.Hour
	}
	return &Plugin{o: o}
}

func (p *Plugin) ID() string { return "oauthserver" }

func (p *Plugin) Init(a *sesam.Auth) (err error) {
	if p.o.LoginURL == "" || p.o.ConsentURL == "" {
		return errors.New("Options.LoginURL and Options.ConsentURL are required")
	}
	p.a = a
	if p.o.Issuer == "" {
		p.o.Issuer = a.Config().BaseURL
	}
	p.o.Issuer = strings.TrimRight(p.o.Issuer, "/")
	for _, s := range p.o.DefaultScopes {
		if !p.knownScope(s) {
			return fmt.Errorf("default scope %q is not in Options.Scopes", s)
		}
	}
	p.resources = map[string]bool{}
	for _, r := range p.o.Resources {
		c, ok := canonicalResource(r)
		if !ok {
			return fmt.Errorf("resource %q must be an absolute http(s) address without fragment", r)
		}
		p.resources[c] = true
	}
	p.fetch = p.o.HTTPClient
	if p.fetch == nil {
		p.fetch = safeHTTPClient()
	}
	s := a.Store()
	if p.clients, err = ablage.NewRepository[clientRow](s, TableClients); err != nil {
		return err
	}
	if p.requests, err = ablage.NewRepository[requestRow](s, TableRequests); err != nil {
		return err
	}
	if p.codes, err = ablage.NewRepository[codeRow](s, TableCodes); err != nil {
		return err
	}
	if p.tokens, err = ablage.NewRepository[tokenRow](s, TableTokens); err != nil {
		return err
	}
	p.consents, err = ablage.NewRepository[consentRow](s, TableConsents, ablage.WithUniqueIndex("user_id", "client_id"))
	return err
}

// Rows. Secrets (client secrets, codes, tokens, request ids) are stored as
// SHA-256 only; the ids of those rows are the hashes.

type clientRow struct {
	ID           string // client_id; for metadata documents their address
	Name         string
	URI          string
	LogoURI      string
	RedirectURIs []string
	SecretHash   *string // nil for public clients
	SkipConsent  bool
	Kind         string // KindRegistered, KindDynamic, KindMetadata
	CreatedAt    time.Time
	UpdatedAt    time.Time // for metadata documents: when it was fetched
}

// requestRow is an authorization request waiting on the consent page.
type requestRow struct {
	ID            string
	UserID        string `db:",ref=auth_users,cascade,index"`
	ClientID      string `db:",ref=auth_oauth_clients,cascade,index"`
	RedirectURI   string
	Scopes        []string
	Resource      string
	State         string
	CodeChallenge string
	ExpiresAt     time.Time `db:",index"`
	CreatedAt     time.Time
}

type codeRow struct {
	ID            string
	UserID        string `db:",ref=auth_users,cascade,index"`
	ClientID      string `db:",ref=auth_oauth_clients,cascade,index"`
	RedirectURI   string
	Scopes        []string
	Resource      string
	CodeChallenge string
	FamilyID      string
	Used          bool
	ExpiresAt     time.Time `db:",index"`
	CreatedAt     time.Time
}

// tokenRow is an access or refresh token. Tokens of one grant (from one
// code, through all refreshes) share FamilyID.
type tokenRow struct {
	ID        string
	Kind      string // "access" or "refresh"
	UserID    string `db:",ref=auth_users,cascade,index"`
	ClientID  string `db:",ref=auth_oauth_clients,cascade,index"`
	FamilyID  string `db:",index"`
	Scopes    []string
	Resource  string
	Used      bool      // refresh tokens: already exchanged
	ExpiresAt time.Time `db:",index"`
	CreatedAt time.Time
}

type consentRow struct {
	ID        string
	UserID    string `db:",ref=auth_users,cascade,index"`
	ClientID  string `db:",ref=auth_oauth_clients,cascade,index"`
	Scopes    []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// DeleteExpired removes expired requests, codes and tokens. sesam's
// Auth.DeleteExpired calls it.
func (p *Plugin) DeleteExpired(ctx context.Context) error {
	now := p.a.Now()
	if _, err := p.requests.DeleteWhere(ctx, ablage.Lte("expires_at", now)); err != nil {
		return err
	}
	if _, err := p.codes.DeleteWhere(ctx, ablage.Lte("expires_at", now)); err != nil {
		return err
	}
	_, err := p.tokens.DeleteWhere(ctx, ablage.Lte("expires_at", now))
	return err
}

func (p *Plugin) knownScope(s string) bool {
	_, ok := p.o.Scopes[s]
	return ok || s == OfflineAccess
}

// parseScopes splits a scope parameter and checks every scope is offered.
// None gives Options.DefaultScopes.
func (p *Plugin) parseScopes(s string) ([]string, bool) {
	var out []string
	seen := map[string]bool{}
	for _, sc := range strings.Fields(s) {
		if !p.knownScope(sc) {
			return nil, false
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		out = append(out, p.o.DefaultScopes...)
	}
	return out, true
}

// parseResource checks the resource parameters of a request: none, or one
// that resourceAllowed accepts.
func (p *Plugin) parseResource(ctx context.Context, vs []string) (string, bool) {
	switch len(vs) {
	case 0:
		return "", true
	case 1:
		c, ok := canonicalResource(vs[0])
		return c, ok && p.resourceAllowed(ctx, c)
	}
	return "", false
}

// resourceAllowed reports whether the canonical resource c is served: it
// is in Options.Resources or Options.ResourceAllowed accepts it. "" (the
// app's own API) always is. Every check of a resource goes through here.
func (p *Plugin) resourceAllowed(ctx context.Context, c string) bool {
	if c == "" || p.resources[c] {
		return true
	}
	return p.o.ResourceAllowed != nil && p.o.ResourceAllowed(ctx, c)
}

// canonicalResource lowercases scheme and host and drops a lone trailing
// slash, so "HTTPS://App.example.com/" and "https://app.example.com" are
// the same resource.
func canonicalResource(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Fragment != "" || u.User != nil {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if u.Path == "/" {
		u.Path = ""
	}
	return u.String(), true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func subset(want, have []string) bool {
	for _, s := range want {
		if !contains(have, s) {
			return false
		}
	}
	return true
}

func union(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, s := range b {
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func now(p *Plugin) time.Time { return ablage.NormalizeTime(p.a.Now()) }
