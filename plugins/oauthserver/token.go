package oauthserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ownlabs-dev/ablage"

	"github.com/ownlabs-dev/sesam/v2"
)

const (
	kindAccess  = "access"
	kindRefresh = "refresh"
)

// readForm parses an application/x-www-form-urlencoded body of at most
// 64 KiB, as OAuth's endpoints take.
func readForm(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return errInvalidRequest("Send the request as application/x-www-form-urlencoded.")
	}
	if err := r.ParseForm(); err != nil {
		return errInvalidRequest("The request could not be read.")
	}
	return nil
}

// writeOAuthError answers in OAuth's format. Other errors go to sesam.
func (p *Plugin) writeOAuthError(w http.ResponseWriter, r *http.Request, err error) error {
	var oe *oauthError
	var rl *sesam.RateLimitError
	switch {
	case errors.As(err, &oe):
		if oe.code == "invalid_client" {
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		}
		sesam.WriteJSON(w, oe.status, map[string]string{"error": oe.code, "error_description": oe.desc})
		return nil
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", strconv.Itoa(max(int(rl.RetryAfter.Seconds()+0.999), 1)))
		sesam.WriteJSON(w, http.StatusTooManyRequests, map[string]string{"error": "invalid_request", "error_description": rl.Error()})
		return nil
	}
	return err
}

// POST /oauth2/token
func (p *Plugin) handleToken(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Pragma", "no-cache")
	resp, err := p.token(w, r)
	if err != nil {
		return p.writeOAuthError(w, r, err)
	}
	sesam.WriteJSON(w, http.StatusOK, resp)
	return nil
}

// TokenResponse is the answer of the token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

func (p *Plugin) token(w http.ResponseWriter, r *http.Request) (TokenResponse, error) {
	if err := readForm(w, r); err != nil {
		return TokenResponse{}, err
	}
	c, err := p.authenticateClient(r)
	if err != nil {
		return TokenResponse{}, err
	}
	f := r.PostForm
	switch f.Get("grant_type") {
	case "authorization_code":
		return p.exchangeCode(r.Context(), c, f.Get("code"), f.Get("code_verifier"), f.Get("redirect_uri"), f["resource"])
	case "refresh_token":
		return p.refresh(r.Context(), c, f.Get("refresh_token"), f.Get("scope"), f["resource"])
	case "":
		return TokenResponse{}, errInvalidRequest("grant_type is missing.")
	}
	return TokenResponse{}, &oauthError{http.StatusBadRequest, "unsupported_grant_type", "Only authorization_code and refresh_token are supported."}
}

func (p *Plugin) exchangeCode(ctx context.Context, c clientRow, code, verifier, redirectURI string, resource []string) (TokenResponse, error) {
	bad := errInvalidGrant("The code is invalid, expired or was already used.")
	if code == "" || len(code) > 256 {
		return TokenResponse{}, bad
	}
	row, err := p.codes.Get(ctx, sesam.HashToken(code))
	if errors.Is(err, ablage.ErrNotFound) {
		return TokenResponse{}, bad
	}
	if err != nil {
		return TokenResponse{}, err
	}
	if row.ClientID != c.ID {
		return TokenResponse{}, bad
	}
	// A code works once. Using it again means it leaked: revoke what was
	// issued with it (OAuth 2.1, 4.1.3).
	n, err := p.a.Store().Update(ctx, TableCodes, ablage.Row{"used": true}, ablage.And(ablage.Eq("id", row.ID), ablage.Eq("used", false)))
	if err != nil {
		return TokenResponse{}, err
	}
	if n != 1 {
		if _, err := p.tokens.DeleteWhere(ctx, ablage.Eq("family_id", row.FamilyID)); err != nil {
			return TokenResponse{}, err
		}
		return TokenResponse{}, bad
	}
	if !p.a.Now().Before(row.ExpiresAt) {
		return TokenResponse{}, bad
	}
	if redirectURI != "" && redirectURI != row.RedirectURI {
		return TokenResponse{}, errInvalidGrant("The return address differs from the one of the authorization request.")
	}
	if !verifyPKCE(verifier, row.CodeChallenge) {
		return TokenResponse{}, errInvalidGrant("The code verifier does not match.")
	}
	if len(resource) > 0 {
		if res, ok := p.parseResource(ctx, resource); !ok || res != row.Resource {
			return TokenResponse{}, &oauthError{http.StatusBadRequest, "invalid_target", "The resource differs from the authorized one."}
		}
	}
	if !p.resourceAllowed(ctx, row.Resource) {
		return TokenResponse{}, errInvalidGrant("The resource of this grant is no longer served here.")
	}
	return p.issueTokens(ctx, row.UserID, c.ID, row.FamilyID, row.Scopes, row.Resource)
}

func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

func (p *Plugin) refresh(ctx context.Context, c clientRow, token, scope string, resource []string) (TokenResponse, error) {
	bad := errInvalidGrant("The refresh token is invalid, expired or was already used.")
	if token == "" || len(token) > 256 {
		return TokenResponse{}, bad
	}
	row, err := p.tokens.Get(ctx, sesam.HashToken(token))
	if errors.Is(err, ablage.ErrNotFound) {
		return TokenResponse{}, bad
	}
	if err != nil {
		return TokenResponse{}, err
	}
	if row.Kind != kindRefresh || row.ClientID != c.ID {
		return TokenResponse{}, bad
	}
	// Refresh tokens rotate. One used twice was stolen, or the program
	// lost track: either way the grant ends.
	n, err := p.a.Store().Update(ctx, TableTokens, ablage.Row{"used": true}, ablage.And(ablage.Eq("id", row.ID), ablage.Eq("used", false)))
	if err != nil {
		return TokenResponse{}, err
	}
	if n != 1 {
		if _, err := p.tokens.DeleteWhere(ctx, ablage.Eq("family_id", row.FamilyID)); err != nil {
			return TokenResponse{}, err
		}
		return TokenResponse{}, bad
	}
	if !p.a.Now().Before(row.ExpiresAt) {
		return TokenResponse{}, bad
	}
	scopes := row.Scopes
	if scope != "" {
		want, ok := p.parseScopes(scope)
		if !ok || !subset(want, row.Scopes) {
			return TokenResponse{}, &oauthError{http.StatusBadRequest, "invalid_scope", "A refresh can only keep or narrow the granted scopes."}
		}
		scopes = want
	}
	if len(resource) > 0 {
		if res, ok := p.parseResource(ctx, resource); !ok || res != row.Resource {
			return TokenResponse{}, &oauthError{http.StatusBadRequest, "invalid_target", "The resource differs from the authorized one."}
		}
	}
	if !p.resourceAllowed(ctx, row.Resource) {
		return TokenResponse{}, errInvalidGrant("The resource of this grant is no longer served here.")
	}
	return p.issueTokens(ctx, row.UserID, c.ID, row.FamilyID, scopes, row.Resource)
}

func (p *Plugin) issueTokens(ctx context.Context, userID, clientID, family string, scopes []string, resource string) (TokenResponse, error) {
	access, refresh := sesam.NewToken(), sesam.NewToken()
	t := now(p)
	err := p.a.Store().Tx(ctx, func(tx ablage.Store) error {
		repo := p.tokens.With(tx)
		if err := repo.Create(ctx, &tokenRow{
			ID: sesam.HashToken(access), Kind: kindAccess, UserID: userID, ClientID: clientID, FamilyID: family,
			Scopes: scopes, Resource: resource, ExpiresAt: t.Add(p.o.AccessTokenTTL), CreatedAt: t,
		}); err != nil {
			return err
		}
		return repo.Create(ctx, &tokenRow{
			ID: sesam.HashToken(refresh), Kind: kindRefresh, UserID: userID, ClientID: clientID, FamilyID: family,
			Scopes: scopes, Resource: resource, ExpiresAt: t.Add(p.o.RefreshTokenTTL), CreatedAt: t,
		})
	})
	if err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int64(p.o.AccessTokenTTL / time.Second),
		RefreshToken: refresh, Scope: strings.Join(scopes, " "),
	}, nil
}

// POST /oauth2/revoke (RFC 7009). Revoking a refresh token ends the whole
// grant. Unknown tokens are not an error.
func (p *Plugin) handleRevoke(w http.ResponseWriter, r *http.Request) error {
	if err := readForm(w, r); err != nil {
		return p.writeOAuthError(w, r, err)
	}
	c, err := p.authenticateClient(r)
	if err != nil {
		return p.writeOAuthError(w, r, err)
	}
	if tok := r.PostForm.Get("token"); tok != "" && len(tok) <= 256 {
		row, err := p.tokens.Get(r.Context(), sesam.HashToken(tok))
		switch {
		case errors.Is(err, ablage.ErrNotFound):
		case err != nil:
			return err
		case row.ClientID != c.ID:
		case row.Kind == kindRefresh:
			if _, err := p.tokens.DeleteWhere(r.Context(), ablage.Eq("family_id", row.FamilyID)); err != nil {
				return err
			}
		default:
			if err := p.tokens.Delete(r.Context(), row.ID); err != nil && !errors.Is(err, ablage.ErrNotFound) {
				return err
			}
		}
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// POST /oauth2/introspect (RFC 7662), for resource servers outside the
// app. Only confidential clients may ask.
func (p *Plugin) handleIntrospect(w http.ResponseWriter, r *http.Request) error {
	if err := readForm(w, r); err != nil {
		return p.writeOAuthError(w, r, err)
	}
	c, err := p.authenticateClient(r)
	if err == nil && c.SecretHash == nil {
		err = errInvalidClient("Only programs with a secret may check tokens.")
	}
	if err != nil {
		return p.writeOAuthError(w, r, err)
	}
	inactive := map[string]any{"active": false}
	tok := r.PostForm.Get("token")
	if tok == "" || len(tok) > 256 {
		sesam.WriteJSON(w, http.StatusOK, inactive)
		return nil
	}
	row, err := p.tokens.Get(r.Context(), sesam.HashToken(tok))
	if errors.Is(err, ablage.ErrNotFound) || (err == nil && (row.Used || !p.a.Now().Before(row.ExpiresAt) || !p.resourceAllowed(r.Context(), row.Resource))) {
		sesam.WriteJSON(w, http.StatusOK, inactive)
		return nil
	}
	if err != nil {
		return err
	}
	out := map[string]any{
		"active": true, "scope": strings.Join(row.Scopes, " "), "client_id": row.ClientID, "sub": row.UserID,
		"exp": row.ExpiresAt.Unix(), "iat": row.CreatedAt.Unix(), "iss": p.o.Issuer,
		"token_type": map[string]string{kindAccess: "Bearer", kindRefresh: "refresh_token"}[row.Kind],
	}
	if row.Resource != "" {
		out["aud"] = row.Resource
	}
	sesam.WriteJSON(w, http.StatusOK, out)
	return nil
}

// Access is what a valid access token grants.
type Access struct {
	User      sesam.User `json:"user"`
	ClientID  string     `json:"client_id"`
	Scopes    []string   `json:"scopes"`
	Resource  string     `json:"resource,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
}

// HasScope reports whether the token grants scope.
func (a Access) HasScope(scope string) bool { return contains(a.Scopes, scope) }

// ErrInvalidToken is returned by Verify for a token that is unknown,
// expired, revoked, issued for another resource, or issued for a resource
// that is no longer served.
var ErrInvalidToken = &sesam.Error{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "The access token is invalid or has expired."}

// Verify checks an access token for resource (one of Options.Resources,
// one Options.ResourceAllowed accepts, or "" for the app's own API). A
// token is only valid for the resource it was issued for, and only while
// that resource is served.
func (p *Plugin) Verify(ctx context.Context, token, resource string) (Access, error) {
	if token == "" || len(token) > 256 {
		return Access{}, ErrInvalidToken
	}
	if resource != "" {
		c, ok := canonicalResource(resource)
		if !ok {
			return Access{}, ErrInvalidToken
		}
		resource = c
	}
	row, err := p.tokens.First(ctx, ablage.Query{Where: ablage.And(
		ablage.Eq("id", sesam.HashToken(token)), ablage.Eq("kind", kindAccess), ablage.Gt("expires_at", p.a.Now()))})
	if errors.Is(err, ablage.ErrNotFound) {
		return Access{}, ErrInvalidToken
	}
	if err != nil {
		return Access{}, err
	}
	if row.Resource != resource || !p.resourceAllowed(ctx, row.Resource) {
		return Access{}, ErrInvalidToken
	}
	u, err := p.a.User(ctx, row.UserID)
	if errors.Is(err, sesam.ErrNotFound) {
		return Access{}, ErrInvalidToken
	}
	if err != nil {
		return Access{}, err
	}
	return Access{User: u, ClientID: row.ClientID, Scopes: row.Scopes, Resource: row.Resource, ExpiresAt: row.ExpiresAt}, nil
}

// ProtectOptions configure Protect.
type ProtectOptions struct {
	// Resource the endpoint serves, as in Options.Resources; "" for the
	// app's own API.
	Resource string
	// ResourceFunc, when set, replaces Resource with the resource of each
	// request, for resources only known while running (see
	// Options.ResourceAllowed), e.g.
	//
	//	func(r *http.Request) string { return "https://app.example.com/mcp/" + r.PathValue("space") }
	//
	// Protect and ResourceMetadata both call it, so mount them with the
	// same path wildcard. A resource that is "", malformed or not served
	// answers 404. The default ResourceMetadata address is derived from
	// the resource of each request.
	ResourceFunc func(r *http.Request) string
	// Scopes every request needs; missing ones answer 403
	// insufficient_scope naming all of them.
	Scopes []string
	// ResourceMetadata is the address of the resource's metadata document
	// (RFC 9728), named in WWW-Authenticate so programs find the
	// authorization server; MCP clients need it. Default for a Resource:
	// where ResourceMetadataPath puts it, so serve ResourceMetadata there.
	ResourceMetadata string

	// Name and DocumentationURL describe the resource in its metadata
	// document (resource_name, resource_documentation). Optional.
	Name             string
	DocumentationURL string
}

type accessKey struct{}

// AccessFromContext returns what Protect stored for a request.
func AccessFromContext(ctx context.Context) (Access, bool) {
	a, ok := ctx.Value(accessKey{}).(Access)
	return a, ok
}

// Protect lets requests with a valid "Authorization: Bearer" access token
// through and stores the Access for AccessFromContext. Others get 401 (or
// 403 for missing scopes) with a WWW-Authenticate challenge (RFC 6750).
// Tokens in the query string are not accepted.
func (p *Plugin) Protect(base ProtectOptions) func(http.Handler) http.Handler {
	if base.ResourceMetadata == "" && base.Resource != "" && base.ResourceFunc == nil {
		base.ResourceMetadata = resourceMetadataURL(base.Resource)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			o := base
			if o.ResourceFunc != nil {
				res, ok := p.requestResource(o, r)
				if !ok {
					p.a.WriteError(w, r, sesam.ErrNotFound)
					return
				}
				o.Resource = res
				if o.ResourceMetadata == "" {
					o.ResourceMetadata = resourceMetadataURL(res)
				}
			}
			token, ok := bearer(r)
			if !ok {
				p.challenge(w, o, http.StatusUnauthorized, "", "")
				return
			}
			acc, err := p.Verify(r.Context(), token, o.Resource)
			if errors.Is(err, ErrInvalidToken) {
				p.challenge(w, o, http.StatusUnauthorized, "invalid_token", "The access token is invalid or has expired.")
				return
			}
			if err != nil {
				p.a.WriteError(w, r, err)
				return
			}
			if !subset(o.Scopes, acc.Scopes) {
				p.challenge(w, o, http.StatusForbidden, "insufficient_scope", "The access token lacks a needed scope.")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessKey{}, acc)))
		})
	}
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return "", false
	}
	t := strings.TrimSpace(h[7:])
	return t, t != ""
}

func (p *Plugin) challenge(w http.ResponseWriter, o ProtectOptions, status int, code, desc string) {
	var params []string
	if o.ResourceMetadata != "" {
		params = append(params, fmt.Sprintf("resource_metadata=%q", o.ResourceMetadata))
	}
	if len(o.Scopes) > 0 {
		params = append(params, fmt.Sprintf("scope=%q", strings.Join(o.Scopes, " ")))
	}
	if code != "" {
		params = append(params, fmt.Sprintf("error=%q", code), fmt.Sprintf("error_description=%q", desc))
	}
	h := "Bearer"
	if len(params) > 0 {
		h += " " + strings.Join(params, ", ")
	}
	w.Header().Set("WWW-Authenticate", h)
	body := map[string]string{"error": "unauthenticated", "error_description": "Sign in with an access token."}
	if code != "" {
		body = map[string]string{"error": code, "error_description": desc}
	}
	sesam.WriteJSON(w, status, body)
}
