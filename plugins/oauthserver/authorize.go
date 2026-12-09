package oauthserver

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ownlabs-dev/ablage"

	"github.com/ownlabs-dev/sesam/v2"
)

// oauthError is an error in OAuth's own format: {"error",
// "error_description"} from the token endpoint, or error=… on the
// redirect address.
type oauthError struct {
	status int
	code   string
	desc   string
}

func (e *oauthError) Error() string { return e.code + ": " + e.desc }

func errInvalidClient(desc string) error {
	return &oauthError{http.StatusUnauthorized, "invalid_client", desc}
}
func errInvalidRequest(desc string) error {
	return &oauthError{http.StatusBadRequest, "invalid_request", desc}
}
func errInvalidGrant(desc string) error {
	return &oauthError{http.StatusBadRequest, "invalid_grant", desc}
}

// Errors of the consent endpoints.
var (
	ErrRequestExpired = &sesam.Error{Status: http.StatusNotFound, Code: "request_expired",
		Message: "This request has expired. Please start again from the program."}
)

// authRequest is a checked authorization request.
type authRequest struct {
	client        clientRow
	redirectURI   string
	scopes        []string
	resource      string
	state         string
	codeChallenge string
	prompt        string
}

// GET /oauth2/authorize
func (p *Plugin) handleAuthorize(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	q := r.URL.Query()
	c, err := p.lookupClient(ctx, q.Get("client_id"))
	if err != nil {
		return p.consentError(w, r, err)
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" && len(c.RedirectURIs) == 1 {
		redirectURI = c.RedirectURIs[0]
	}
	if !matchRedirect(c.RedirectURIs, redirectURI) {
		return p.consentError(w, r, errInvalidRequest("The program asked to return to an address it did not register."))
	}
	// From here on, errors go back to the program.
	state := q.Get("state")
	back := func(code, desc string) error {
		http.Redirect(w, r, p.responseURL(redirectURI, url.Values{"error": {code}, "error_description": {desc}, "state": {state}}), http.StatusFound)
		return nil
	}
	if q.Get("response_type") != "code" {
		return back("unsupported_response_type", "Only response_type=code is supported.")
	}
	if q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")) {
		return back("invalid_request", "PKCE with code_challenge_method=S256 is required.")
	}
	if len(state) > 1024 {
		return back("invalid_request", "The state is too long.")
	}
	scopes, ok := p.parseScopes(q.Get("scope"))
	if !ok {
		return back("invalid_scope", "A requested scope is not offered.")
	}
	resource, ok := p.parseResource(ctx, q["resource"])
	if !ok {
		return back("invalid_target", "The requested resource is not served here.")
	}
	ar := authRequest{client: c, redirectURI: redirectURI, scopes: scopes, resource: resource, state: state,
		codeChallenge: q.Get("code_challenge"), prompt: q.Get("prompt")}

	_, u, err := p.a.SessionFromRequest(r)
	if errors.Is(err, sesam.ErrUnauthenticated) {
		if ar.prompt == "none" {
			return back("login_required", "The person is not signed in.")
		}
		http.Redirect(w, r, withQuery(p.o.LoginURL, url.Values{"return_to": {r.URL.RequestURI()}}), http.StatusFound)
		return nil
	}
	if err != nil {
		return err
	}
	consented, err := p.consented(ctx, u.ID, c, scopes)
	if err != nil {
		return err
	}
	if consented && ar.prompt != "consent" {
		code, err := p.issueCode(ctx, u.ID, ar)
		if err != nil {
			return err
		}
		http.Redirect(w, r, p.responseURL(redirectURI, url.Values{"code": {code}, "state": {state}}), http.StatusFound)
		return nil
	}
	if ar.prompt == "none" {
		return back("consent_required", "The person has not agreed yet.")
	}
	id, err := p.createRequest(ctx, u.ID, ar)
	if err != nil {
		return err
	}
	http.Redirect(w, r, withQuery(p.o.ConsentURL, url.Values{"request": {id}}), http.StatusFound)
	return nil
}

// consentError shows an error that cannot go back to the program on the
// consent page.
func (p *Plugin) consentError(w http.ResponseWriter, r *http.Request, err error) error {
	var oe *oauthError
	if !errors.As(err, &oe) {
		return err
	}
	http.Redirect(w, r, withQuery(p.o.ConsentURL, url.Values{"error": {oe.code}, "error_description": {oe.desc}}), http.StatusFound)
	return nil
}

// responseURL adds the answer, and iss (RFC 9207), to the program's
// address. Empty values are left out.
func (p *Plugin) responseURL(redirectURI string, v url.Values) string {
	v.Set("iss", p.o.Issuer)
	for k, vs := range v {
		if len(vs) == 1 && vs[0] == "" {
			v.Del(k)
		}
	}
	return withQuery(redirectURI, v)
}

func withQuery(base string, v url.Values) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	for k, vs := range v {
		q[k] = vs
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// validChallenge: base64url of a SHA-256, 43 characters.
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	return strings.Trim(c, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

func (p *Plugin) consented(ctx context.Context, userID string, c clientRow, scopes []string) (bool, error) {
	if c.SkipConsent {
		return true, nil
	}
	r, err := p.consents.First(ctx, ablage.Query{Where: ablage.And(ablage.Eq("user_id", userID), ablage.Eq("client_id", c.ID))})
	if errors.Is(err, ablage.ErrNotFound) {
		return false, nil
	}
	return err == nil && subset(scopes, r.Scopes), err
}

func (p *Plugin) createRequest(ctx context.Context, userID string, ar authRequest) (string, error) {
	id := sesam.NewToken()
	t := now(p)
	err := p.requests.Create(ctx, &requestRow{
		ID: sesam.HashToken(id), UserID: userID, ClientID: ar.client.ID, RedirectURI: ar.redirectURI,
		Scopes: ar.scopes, Resource: ar.resource, State: ar.state, CodeChallenge: ar.codeChallenge,
		ExpiresAt: t.Add(p.o.RequestTTL), CreatedAt: t,
	})
	return id, err
}

func (p *Plugin) issueCode(ctx context.Context, userID string, ar authRequest) (string, error) {
	code := sesam.NewToken()
	t := now(p)
	err := p.codes.Create(ctx, &codeRow{
		ID: sesam.HashToken(code), UserID: userID, ClientID: ar.client.ID, RedirectURI: ar.redirectURI,
		Scopes: ar.scopes, Resource: ar.resource, CodeChallenge: ar.codeChallenge, FamilyID: sesam.NewID(),
		ExpiresAt: t.Add(p.o.CodeTTL), CreatedAt: t,
	})
	return code, err
}

// ScopeInfo is a scope with its sentence for the consent page.
type ScopeInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Request is an authorization request as the consent page shows it.
type Request struct {
	Client   Client      `json:"client"`
	Scopes   []ScopeInfo `json:"scopes"`
	Resource string      `json:"resource,omitempty"`
	// RedirectURI is where the person returns to; showing its host helps
	// to tell a real program from an impostor.
	RedirectURI string `json:"redirect_uri"`
}

func (p *Plugin) request(ctx context.Context, userID, id string) (requestRow, error) {
	if id == "" || len(id) > 256 {
		return requestRow{}, ErrRequestExpired
	}
	r, err := p.requests.First(ctx, ablage.Query{Where: ablage.And(
		ablage.Eq("id", sesam.HashToken(id)), ablage.Eq("user_id", userID), ablage.Gt("expires_at", p.a.Now()))})
	if errors.Is(err, ablage.ErrNotFound) {
		return requestRow{}, ErrRequestExpired
	}
	return r, err
}

// PendingRequest returns the request with id of the consent page's URL,
// for the signed-in user.
func (p *Plugin) PendingRequest(ctx context.Context, userID, id string) (Request, error) {
	r, err := p.request(ctx, userID, id)
	if err != nil {
		return Request{}, err
	}
	c, err := p.clients.Get(ctx, r.ClientID)
	if errors.Is(err, ablage.ErrNotFound) {
		return Request{}, ErrRequestExpired
	}
	if err != nil {
		return Request{}, err
	}
	out := Request{Client: c.client(), Resource: r.Resource, RedirectURI: r.RedirectURI}
	for _, s := range r.Scopes {
		d := p.o.Scopes[s]
		if s == OfflineAccess && d == "" {
			d = "Stay connected when you are not using it"
		}
		out.Scopes = append(out.Scopes, ScopeInfo{s, d})
	}
	return out, nil
}

// Decide answers a request of the consent page and returns the address to
// send the person to: back to the program with a code, or with
// access_denied. Agreeing is remembered, so the same program asking for
// the same or fewer scopes is not asked again.
func (p *Plugin) Decide(ctx context.Context, userID, id string, accept bool) (string, error) {
	r, err := p.request(ctx, userID, id)
	if err != nil {
		return "", err
	}
	// The request works once.
	n, err := p.requests.DeleteWhere(ctx, ablage.Eq("id", r.ID))
	if err != nil {
		return "", err
	}
	if n != 1 {
		return "", ErrRequestExpired
	}
	if !accept {
		return p.responseURL(r.RedirectURI, url.Values{"error": {"access_denied"}, "error_description": {"The person did not agree."}, "state": {r.State}}), nil
	}
	// The resource may have gone while the person was on the consent page.
	if !p.resourceAllowed(ctx, r.Resource) {
		return p.responseURL(r.RedirectURI, url.Values{"error": {"invalid_target"}, "error_description": {"The requested resource is not served here."}, "state": {r.State}}), nil
	}
	if err := p.remember(ctx, userID, r.ClientID, r.Scopes); err != nil {
		return "", err
	}
	code, err := p.issueCode(ctx, userID, authRequest{
		client: clientRow{ID: r.ClientID}, redirectURI: r.RedirectURI, scopes: r.Scopes, resource: r.Resource, codeChallenge: r.CodeChallenge,
	})
	if err != nil {
		return "", err
	}
	return p.responseURL(r.RedirectURI, url.Values{"code": {code}, "state": {r.State}}), nil
}

func (p *Plugin) remember(ctx context.Context, userID, clientID string, scopes []string) error {
	t := now(p)
	return p.a.Store().Tx(ctx, func(tx ablage.Store) error {
		repo := p.consents.With(tx)
		c, err := repo.First(ctx, ablage.Query{Where: ablage.And(ablage.Eq("user_id", userID), ablage.Eq("client_id", clientID))})
		if errors.Is(err, ablage.ErrNotFound) {
			return repo.Create(ctx, &consentRow{UserID: userID, ClientID: clientID, Scopes: scopes, CreatedAt: t, UpdatedAt: t})
		}
		if err != nil {
			return err
		}
		return repo.Patch(ctx, c.ID, ablage.Row{"scopes": union(c.Scopes, scopes), "updated_at": t})
	})
}

// Consent is a program a person gave access to.
type Consent struct {
	Client    Client    `json:"client"`
	Scopes    []string  `json:"scopes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Consents lists the programs a user gave access to.
func (p *Plugin) Consents(ctx context.Context, userID string) ([]Consent, error) {
	rows, err := p.consents.Find(ctx, ablage.Query{Where: ablage.Eq("user_id", userID), OrderBy: []ablage.Order{ablage.Desc("updated_at")}})
	if err != nil {
		return nil, err
	}
	out := make([]Consent, 0, len(rows))
	for _, r := range rows {
		c, err := p.clients.Get(ctx, r.ClientID)
		if err != nil {
			return nil, err
		}
		out = append(out, Consent{Client: c.client(), Scopes: r.Scopes, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// RevokeConsent takes back the access a user gave a program: the consent
// and every token the program holds for the user.
func (p *Plugin) RevokeConsent(ctx context.Context, userID, clientID string) error {
	return p.a.Store().Tx(ctx, func(tx ablage.Store) error {
		where := ablage.And(ablage.Eq("user_id", userID), ablage.Eq("client_id", clientID))
		n, err := p.consents.With(tx).DeleteWhere(ctx, where)
		if err != nil {
			return err
		}
		m, err := p.tokens.With(tx).DeleteWhere(ctx, where)
		if err != nil {
			return err
		}
		if _, err := p.codes.With(tx).DeleteWhere(ctx, where); err != nil {
			return err
		}
		if n == 0 && m == 0 {
			return sesam.ErrNotFound
		}
		return nil
	})
}
