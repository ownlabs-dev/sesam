package oauthserver_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ownlabs-dev/ablage"
	"github.com/ownlabs-dev/ablage/memstore"

	"github.com/ownlabs-dev/sesam/v2"
	"github.com/ownlabs-dev/sesam/v2/plugins/oauthserver"
)

// spaces are resources an app creates and removes while running.
type spaces struct {
	mu   sync.Mutex
	base string
	set  map[string]bool
	seen []string // what ResourceAllowed was asked
}

func (s *spaces) allowed(ctx context.Context, resource string) bool {
	if ctx == nil {
		panic("no context")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, resource)
	slug, ok := strings.CutPrefix(resource, s.base+"/mcp/")
	return ok && s.set[slug]
}

func (s *spaces) add(slug string)    { s.mu.Lock(); s.set[slug] = true; s.mu.Unlock() }
func (s *spaces) remove(slug string) { s.mu.Lock(); delete(s.set, slug); s.mu.Unlock() }

// setupSpaces is setup with Options.ResourceAllowed and one MCP endpoint
// per space at /mcp/{space}, its metadata under the well-known prefix.
func setupSpaces(t *testing.T, db ablage.Store) (*env, *spaces) {
	t.Helper()
	sp := &spaces{set: map[string]bool{}}
	e := setup(t, db, func(o *oauthserver.Options) { o.ResourceAllowed = sp.allowed })
	sp.base = e.srv.URL
	opts := oauthserver.ProtectOptions{
		ResourceFunc: func(r *http.Request) string { return e.srv.URL + "/mcp/" + r.PathValue("space") },
		Scopes:       []string{"projects:read"},
		Name:         "Space",
	}
	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/oauth-protected-resource/mcp/{space}", e.oa.ResourceMetadata(opts))
	mux.Handle("/mcp/{space}", e.oa.Protect(opts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc, _ := oauthserver.AccessFromContext(r.Context())
		sesam.WriteJSON(w, 200, map[string]any{"email": acc.User.Email, "resource": acc.Resource})
	})))
	mux.Handle("/", e.srv.Config.Handler)
	e.srv.Config.Handler = mux
	return e, sp
}

func (e *env) space(slug string) string { return e.srv.URL + "/mcp/" + slug }

func (e *env) callSpace(slug, token string) (int, map[string]any, http.Header) {
	e.t.Helper()
	saved := e.mcp
	defer func() { e.mcp = saved }()
	e.mcp = e.space(slug)
	return e.callMCP(token)
}

// authorizeFor runs the browser part for resource and returns where the
// person is sent: the consent page or back to the program.
func authorizeFor(t *testing.T, b *browser, clientID, challenge, resource string) *url.URL {
	t.Helper()
	code, _, h := b.do("GET", authorizeURL(clientID, "https://program.example/cb", challenge, "projects:read", resource, "s"), nil)
	return location(t, code, h)
}

func consent(t *testing.T, b *browser, loc *url.URL) *url.URL {
	t.Helper()
	if loc.Path != "/consent" {
		t.Fatalf("expected the consent page, got %s", loc)
	}
	st, body, _ := b.do("POST", "/api/auth/oauth2/consent", map[string]any{"request": loc.Query().Get("request"), "accept": true})
	if st != 200 {
		t.Fatalf("consent: %d %v", st, body)
	}
	u, _ := url.Parse(body["redirect_to"].(string))
	return u
}

func TestDynamicResources(t *testing.T) {
	for name, open := range stores {
		t.Run(name, func(t *testing.T) { dynamicResources(t, open(t)) })
	}
}

func dynamicResources(t *testing.T, db ablage.Store) {
	e, sp := setupSpaces(t, db)
	sp.add("alpha")
	sp.add("beta")
	client, secret, err := e.oa.RegisterClient(ctx, oauthserver.NewClient{Name: "P", RedirectURIs: []string{"https://program.example/cb"}, Confidential: true})
	if err != nil {
		t.Fatal(err)
	}
	token := func(f url.Values) (int, map[string]any) {
		t.Helper()
		st, body, _ := e.post("/api/auth/oauth2/token", f, client.ID, secret)
		return st, body
	}
	introspect := func(tok string) map[string]any {
		t.Helper()
		_, info, _ := e.post("/api/auth/oauth2/introspect", url.Values{"token": {tok}}, client.ID, secret)
		return info
	}
	b := e.browser()
	signUp(t, b)

	// Discovery for a space: challenge, then its metadata.
	st, _, h := e.callSpace("alpha", "")
	wantMeta := e.srv.URL + "/.well-known/oauth-protected-resource/mcp/alpha"
	if st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), `resource_metadata="`+wantMeta+`"`) {
		t.Fatalf("challenge: %d %q", st, h.Get("WWW-Authenticate"))
	}
	prm, _ := getJSON(t, wantMeta)
	if prm["resource"] != e.space("alpha") || prm["resource_name"] != "Space" || prm["authorization_servers"].([]any)[0] != e.srv.URL {
		t.Fatalf("resource metadata: %v", prm)
	}
	// Unknown spaces have neither metadata nor an endpoint.
	if resp, err := http.Get(e.srv.URL + "/.well-known/oauth-protected-resource/mcp/nope"); err != nil || resp.StatusCode != 404 {
		t.Fatalf("metadata of an unknown space: %v %v", resp.StatusCode, err)
	}
	if st, _, _ := e.callSpace("nope", ""); st != 404 {
		t.Fatalf("unknown space: %d", st)
	}

	// An unknown resource is refused.
	_, challenge := pkce()
	if loc := authorizeFor(t, b, client.ID, challenge, e.space("nope")); loc.Query().Get("error") != "invalid_target" {
		t.Fatalf("unknown resource: %s", loc)
	}

	// An allowed one gets a token, bound to it. ResourceAllowed sees the
	// canonical form.
	verifier, challenge := pkce()
	back := consent(t, b, authorizeFor(t, b, client.ID, challenge, "HTTP://"+strings.TrimPrefix(e.space("alpha"), "http://")))
	if !slices.Contains(sp.seen, e.space("alpha")) {
		t.Fatalf("ResourceAllowed was asked %v", sp.seen)
	}
	st, tok := token(url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier},
		"redirect_uri": {"https://program.example/cb"}, "resource": {e.space("alpha")}})
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
	if st, body, _ := e.callSpace("alpha", access); st != 200 || body["resource"] != e.space("alpha") {
		t.Fatalf("alpha: %d %v", st, body)
	}
	if st, _, _ := e.callSpace("beta", access); st != 401 {
		t.Fatalf("token for alpha accepted at beta: %d", st)
	}
	if st, _, _ := e.callMCP(access); st != 401 {
		t.Fatalf("token for alpha accepted at the static resource: %d", st)
	}
	for _, res := range []string{e.space("beta"), e.mcp, ""} {
		if _, err := e.oa.Verify(ctx, access, res); !errors.Is(err, oauthserver.ErrInvalidToken) {
			t.Fatalf("Verify for %q: %v", res, err)
		}
	}
	if info := introspect(access); info["active"] != true || info["aud"] != e.space("alpha") {
		t.Fatalf("introspect: %v", info)
	}

	// A code for alpha cannot be exchanged for beta.
	verifier, challenge = pkce()
	back = authorizeFor(t, b, client.ID, challenge, e.space("alpha")) // consent remembered
	if st, body := token(url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier},
		"resource": {e.space("beta")}}); st != 400 || body["error"] != "invalid_target" {
		t.Fatalf("code for another resource: %d %v", st, body)
	}

	// Refresh keeps the resource; naming another one is refused.
	st, tok = token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {e.space("alpha")}})
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, tok)
	}
	if st, _, _ := e.callSpace("alpha", tok["access_token"].(string)); st != 200 {
		t.Fatalf("alpha after refresh: %d", st)
	}
	if st, _, _ := e.callSpace("beta", tok["access_token"].(string)); st != 401 {
		t.Fatalf("refreshed token accepted at beta: %d", st)
	}
	access, refresh = tok["access_token"].(string), tok["refresh_token"].(string)
	st, tok = token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if st != 200 {
		t.Fatalf("refresh without resource: %d %v", st, tok)
	}
	if _, err := e.oa.Verify(ctx, tok["access_token"].(string), e.space("alpha")); err != nil {
		t.Fatalf("refresh lost the resource: %v", err)
	}
	access, refresh = tok["access_token"].(string), tok["refresh_token"].(string)
	if st, body := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "resource": {e.space("beta")}}); st != 400 || body["error"] != "invalid_target" {
		t.Fatalf("refresh for another resource: %d %v", st, body)
	}

	// Removing a space: no new authorizations, no codes, no refreshes, and
	// its tokens stop working.
	verifier, challenge = pkce()
	back = authorizeFor(t, b, client.ID, challenge, e.space("beta"))
	codeBeta := back.Query().Get("code")
	verifier2, challenge2 := pkce()
	back = authorizeFor(t, b, client.ID, challenge2, e.space("alpha"))
	st, tok = token(url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier2}})
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	access, refresh = tok["access_token"].(string), tok["refresh_token"].(string)
	sp.remove("alpha")
	sp.remove("beta")
	if loc := authorizeFor(t, b, client.ID, challenge, e.space("alpha")); loc.Query().Get("error") != "invalid_target" {
		t.Fatalf("removed resource: %s", loc)
	}
	if st, body := token(url.Values{"grant_type": {"authorization_code"}, "code": {codeBeta}, "code_verifier": {verifier}}); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("code for a removed resource: %d %v", st, body)
	}
	if st, body := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh for a removed resource: %d %v", st, body)
	}
	if _, err := e.oa.Verify(ctx, access, e.space("alpha")); !errors.Is(err, oauthserver.ErrInvalidToken) {
		t.Fatalf("Verify for a removed resource: %v", err)
	}
	if st, _, _ := e.callSpace("alpha", access); st != 404 {
		t.Fatalf("removed space: %d", st)
	}
	if info := introspect(access); info["active"] != false {
		t.Fatalf("introspect for a removed resource: %v", info)
	}
	if resp, err := http.Get(wantMeta); err != nil || resp.StatusCode != 404 {
		t.Fatalf("metadata of a removed space: %v %v", resp.StatusCode, err)
	}

	// Removed while the person is on the consent page.
	sp.add("gamma")
	_, challenge = pkce()
	b2 := e.browser()
	if code, body, _ := b2.do("POST", "/api/auth/sign-up", map[string]string{"email": "ben@example.com", "password": pass}); code != 201 {
		t.Fatalf("sign-up: %d %v", code, body)
	}
	loc := authorizeFor(t, b2, client.ID, challenge, e.space("gamma"))
	sp.remove("gamma")
	if back := consent(t, b2, loc); back.Query().Get("error") != "invalid_target" || back.Query().Get("code") != "" {
		t.Fatalf("consent for a removed resource: %s", back)
	}

	// Added again: it works again, for new grants.
	sp.add("alpha")
	verifier, challenge = pkce()
	back = authorizeFor(t, b, client.ID, challenge, e.space("alpha"))
	if st, tok := token(url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier}}); st != 200 {
		t.Fatalf("token after adding again: %d %v", st, tok)
	}
}

// Without ResourceAllowed, only Options.Resources are served, as before.
func TestStaticResourcesOnly(t *testing.T) {
	e := setup(t, memstore.New(), nil)
	client, _, _ := e.oa.RegisterClient(ctx, oauthserver.NewClient{Name: "P", RedirectURIs: []string{"https://program.example/cb"}})
	b := e.browser()
	signUp(t, b)
	_, challenge := pkce()
	if loc := authorizeFor(t, b, client.ID, challenge, e.srv.URL+"/mcp/alpha"); loc.Query().Get("error") != "invalid_target" {
		t.Fatalf("resource outside Options.Resources: %s", loc)
	}
	if loc := authorizeFor(t, b, client.ID, challenge, e.mcp); loc.Path != "/consent" {
		t.Fatalf("static resource: %s", loc)
	}
}
