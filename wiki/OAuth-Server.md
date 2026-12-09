# OAuth server

`github.com/ownlabs-dev/sesam/v2/plugins/oauthserver` makes the app an **OAuth 2.1 authorization server**: other programs (MCP clients like Claude or Cursor, command-line tools, other apps) get access on behalf of a signed-in person, after the person agreed. It is also what remote MCP servers need (see [MCP servers](#mcp-servers)); OpenID Connect will build on it.

```go
oa := oauthserver.New(oauthserver.Options{
    LoginURL:   "/sign-in",   // your pages; sesam brings no UI
    ConsentURL: "/consent",
    Scopes:     map[string]string{"projects:read": "See your projects"},
    Resources:  []string{"https://app.example.com/mcp"},
})
auth, err := sesam.New(sesam.Config{…, Plugins: []sesam.Plugin{pw, oa}})

mux.Handle("/api/auth/", auth.Handler())
mux.Handle("GET "+oa.MetadataPath(), oa.Metadata()) // /.well-known/oauth-authorization-server
mcp := oauthserver.ProtectOptions{Resource: "https://app.example.com/mcp", Scopes: []string{"projects:read"}}
mux.Handle("GET "+oa.ResourceMetadataPath(mcp.Resource), oa.ResourceMetadata(mcp)) // /.well-known/oauth-protected-resource/mcp
mux.Handle("/mcp", oa.Protect(mcp)(mcpHandler))
```

In a handler behind `Protect`: `acc, _ := oauthserver.AccessFromContext(r.Context())` gives the user, the program (`ClientID`) and the scopes.

## MCP servers

The setup above is a complete [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) setup for a remote (HTTP) MCP server. An MCP client that only knows the address of your MCP server:

1. calls it without a token and gets `401` with `WWW-Authenticate: Bearer resource_metadata="https://app.example.com/.well-known/oauth-protected-resource/mcp", scope="projects:read"`;
2. reads that **protected resource metadata** (RFC 9728, served by `ResourceMetadata`): the resource, this server as its authorization server, the scopes;
3. reads the **authorization server metadata** (`Metadata`) and signs in as described below, identifying itself by its client metadata document (or, if `AllowRegistration` is on, by registering), with PKCE and `resource` set to your MCP address;
4. sends every MCP request with `Authorization: Bearer …`.

`ProtectOptions.Scopes` are what `Protect` requires and what the metadata lists as `scopes_supported`; `Name` and `DocumentationURL` describe the resource there. `ResourceMetadataPath` follows RFC 9728 (the resource's path after `/.well-known/oauth-protected-resource`); clients that find nothing there try `/.well-known/oauth-protected-resource` itself, so with a single resource mount it there too.

### Resources created while running

Apps that create MCP endpoints while running (one per workspace, say `https://app.example.com/mcp/<space>`) cannot list them in `Resources`. Set `ResourceAllowed` instead: it gets the context of the request and a resource in canonical form (lowercase scheme and host, no lone trailing slash) and says whether it is served. Give `ProtectOptions` a `ResourceFunc` that names the resource of a request, and mount `Protect` and `ResourceMetadata` with the same path wildcard:

```go
oa := oauthserver.New(oauthserver.Options{
    …,
    ResourceAllowed: func(ctx context.Context, resource string) bool {
        slug, ok := strings.CutPrefix(resource, "https://app.example.com/mcp/")
        return ok && spaces.Exists(ctx, slug) // your own lookup; safe for concurrent use, fast
    },
})
spaces := oauthserver.ProtectOptions{
    ResourceFunc: func(r *http.Request) string { return "https://app.example.com/mcp/" + r.PathValue("space") },
    Scopes:       []string{"projects:read"},
}
mux.Handle("GET /.well-known/oauth-protected-resource/mcp/{space}", oa.ResourceMetadata(spaces))
mux.Handle("/mcp/{space}", oa.Protect(spaces)(mcpHandler))
```

A resource is accepted if it is in `Resources` or `ResourceAllowed` says yes; every check uses the same rule: authorization (`invalid_target` otherwise), the consent answer, code and refresh exchange, `Verify`, `Protect`, introspection and the resource metadata. Each token stays bound to the one resource it was issued for, so a token for `/mcp/a` is refused at `/mcp/b`. When `ResourceAllowed` starts saying no (the space was deleted), the resource gets no new authorizations, codes and refreshes fail with `invalid_grant`, its tokens stop working, and `Protect` and `ResourceMetadata` answer `404`; if it comes back, existing tokens work again until they expire. The challenge of `Protect` names the metadata of the requested resource (`/.well-known/oauth-protected-resource/mcp/<space>`). `Verify(ctx, token, resource)` works the same for apps that check tokens themselves.

To accept the app's own tokens as well (e.g. personal access tokens that existed before), check those first and hand the request to `Protect` only if there is none.

Local MCP servers (stdio) do not use OAuth; they take credentials from the environment.

## How it goes

1. The program sends the person's browser to `GET /api/auth/oauth2/authorize?response_type=code&client_id=…&redirect_uri=…&code_challenge=…&code_challenge_method=S256&scope=…&resource=…&state=…`.
2. Not signed in: sesam redirects to `LoginURL?return_to=<path>`. Your sign-in page signs the person in (with every plugin, including two-factor) and then navigates to `return_to` (always a path on your site; check that it starts with `/`).
3. sesam redirects to `ConsentURL?request=<id>`. Your page reads `GET /api/auth/oauth2/request?id=<id>` and shows who asks for what, then posts `POST /api/auth/oauth2/consent {"request": id, "accept": true|false}` and navigates to the returned `redirect_to`.
4. The program gets `?code=…&state=…&iss=…` and exchanges the code at `POST /api/auth/oauth2/token` with its `code_verifier`.
5. It calls your API with `Authorization: Bearer <access_token>` and refreshes with the refresh token.

A program that asks again for the same or fewer scopes is not asked again (unless it sends `prompt=consent`). Clients the app registers with `SkipConsent` (its own programs) never ask.

### The consent page

```json
GET /api/auth/oauth2/request?id=…
{"client": {"client_id": "https://claude.ai/oauth/mcp-client", "client_name": "Claude", "client_uri": "…", "logo_uri": "…",
            "kind": "metadata", "confidential": false, …},
 "scopes": [{"name": "projects:read", "description": "See your projects"}],
 "resource": "https://app.example.com/mcp",
 "redirect_uri": "http://localhost:53682/callback"}
```

Names and logos of `metadata` and `dynamic` clients are chosen by whoever runs the program. Show the host of `client_id` (for `metadata`) and of `redirect_uri`, so people can tell a real program from an impostor.

If a request cannot go back to the program (unknown program, unregistered return address), the consent page gets `?error=…&error_description=…` instead of `request`; show the description.

## Options

| Option | Default | Meaning |
|---|---|---|
| `LoginURL`, `ConsentURL` | required | Your pages, see above. |
| `Scopes` | none | Scopes you offer, with a sentence for the consent page. sesam stores and checks them; what they allow is up to you. `offline_access` is always accepted. |
| `DefaultScopes` | none | Granted when a program asks for none. |
| `Resources` | none | Addresses tokens may be issued for (RFC 8707), e.g. your MCP endpoint. A token is valid only at the resource it names; a program that names none gets a token for `Protect` with `Resource: ""`. |
| `ResourceAllowed` | none | Decides about resources not in `Resources`, for resources created while running; see [Resources created while running](#resources-created-while-running). |
| `Issuer` | `BaseURL` | Identifies the server; `MetadataPath` follows from it. |
| `AccessTokenTTL`, `RefreshTokenTTL` | 1 hour, 30 days | |
| `CodeTTL`, `RequestTTL` | 1 minute, 10 minutes | Code lifetime; time to answer on the consent page. |
| `DisableClientMetadataDocuments` | false | Refuse client ids that are https addresses. |
| `MetadataDocumentTTL` | 1 hour | How long a fetched client document is used. |
| `HTTPClient` | safe default | Fetches client documents. The default refuses private and local addresses and redirects, reads at most 5 KiB, and gives up after 5 seconds. |
| `AllowRegistration` | false | Programs register themselves (`POST /oauth2/register`, RFC 7591). For older MCP clients. |

## Programs (clients)

- **Registered by the app**: `oa.RegisterClient(ctx, oauthserver.NewClient{Name, RedirectURIs, Confidential, SkipConsent})` returns the client and, for confidential ones, the secret (shown only there). `Clients`, `Client`, `DeleteClient` manage them; deleting one removes its tokens and consents.
- **Client ID Metadata Documents** (on by default): the client id is an https address whose JSON document has `client_id` (the same address), `client_name`, `redirect_uris`. This is how MCP clients identify themselves. They are public: a document with a secret or a secret-based authentication method is refused.
- **Dynamic registration** (off by default): `POST /oauth2/register` with `redirect_uris`, `client_name`, `token_endpoint_auth_method` (`none`, `client_secret_basic`, `client_secret_post`).

Return addresses: https, `http` on the own computer (`127.0.0.1`, `[::1]`, `localhost`; any port matches, as programs pick a free one), or private schemes like `com.example.app:/callback`. Otherwise they must match exactly.

## Tokens

- Random, 256 bits; only SHA-256 hashes are stored. They can be revoked at once.
- **Refresh tokens rotate.** Using one twice (stolen, or the program lost track) ends the whole grant: every token from that code. Using a code twice does the same.
- Resource servers in the app: `Protect` or `oa.Verify(ctx, token, resource)`. Servers elsewhere: `POST /oauth2/introspect` (RFC 7662) as a confidential client.
- People see their grants (`GET /oauth2/consents`) and withdraw one (`POST /oauth2/consents/revoke {"client_id"}`), which also revokes its tokens.
- `auth.DeleteExpired` removes expired codes, requests and tokens.

`Protect` answers `401` with `WWW-Authenticate: Bearer …` without or with an invalid token, and `403 insufficient_scope` naming all needed scopes. For a `Resource` the challenge names its metadata document (see [MCP servers](#mcp-servers)); `ProtectOptions.ResourceMetadata` overrides the address.

## Endpoints

Under `BasePath` (default `/api/auth`). *Public* endpoints take no cookie, answer CORS from any origin, and authenticate the program from the request.

| Method | Path | | Answer |
|---|---|---|---|
| `GET` | `/oauth2/authorize` | browser | redirects (see above) |
| `POST` | `/oauth2/token` | public, form | `200 {access_token, token_type, expires_in, refresh_token, scope}`; `400 invalid_grant` / `invalid_request` / `invalid_scope` / `invalid_target` / `unsupported_grant_type`, `401 invalid_client` |
| `POST` | `/oauth2/revoke` | public, form | `200` |
| `POST` | `/oauth2/introspect` | public, form, confidential clients | `200 {active, scope, client_id, sub, aud, exp, iat, iss, token_type}` |
| `POST` | `/oauth2/register` | public, JSON | `201` client; `400 invalid_redirect_uri` / `invalid_client_metadata`; `404` when off |
| `GET` | `/oauth2/request?id=` | signed in | `200` request; `404 request_expired` |
| `POST` | `/oauth2/consent` | signed in | `200 {"redirect_to"}` |
| `GET` | `/oauth2/consents` | signed in | `200 {"consents": [{client, scopes, created_at, updated_at}]}` |
| `POST` | `/oauth2/consents/revoke` | signed in | `204`; `404` |

Errors of `/oauth2/token`, `/revoke`, `/introspect` and `/register` use OAuth's format `{"error", "error_description"}`; the others use sesam's `{"error", "code"}`.

## Not (yet) here

ID tokens and userinfo (OpenID Connect), signed (JWT) access tokens, device flow, client credentials.
