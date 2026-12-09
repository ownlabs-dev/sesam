---
type: Go Package
title: "OAuth server plugin"
description: "sesam as an OAuth 2.1 authorization server: other programs, including MCP clients, get access on behalf of a person after consent."
resource: https://github.com/ownlabs-dev/sesam/blob/main/plugins/oauthserver
tags: [component, plugin, oauth, mcp]
generated: { by: claude-code/claude-opus-5-5, at: 2026-12-09T12:00:00Z }
stale_after: 2027-02-28
sources:
  - id: plugins-oauthserver
    resource: https://github.com/ownlabs-dev/sesam/tree/main/plugins/oauthserver
    title: "plugins/oauthserver"
  - id: wiki-oauth-server-md
    resource: https://github.com/ownlabs-dev/sesam/blob/main/wiki/OAuth-Server.md
    title: "wiki: OAuth Server"
  - id: c-4a514e5
    resource: https://github.com/ownlabs-dev/sesam/commit/4a514e5
    title: "feat(oauthserver): sesam as an OAuth 2.1 server"
  - id: c-db6959d
    resource: https://github.com/ownlabs-dev/sesam/commit/db6959d
    title: "feat(oauthserver): sign-in for MCP servers"
---

# Responsibility

`oauthserver.New(Options{LoginURL, ConsentURL, Scopes, Resources, …})` lets
other programs get access to the app on behalf of a signed-in person.
Merged in PR #34 (closes #30, release v2.2.0) and PR #35 (MCP part, closes
#31, release v2.3.0).[^c-4a514e5][^c-db6959d]

# How it works

- **Flow:** authorization code with PKCE S256 only. Not signed in →
  redirect to the app's `LoginURL?return_to=`; then the app's
  `ConsentURL?request=`, which reads `GET /oauth2/request` and answers
  `POST /oauth2/consent`. sesam brings no UI. Consent is remembered per user
  and client and can be withdrawn.[^wiki-oauth-server-md]
- **Tokens:** random and stored as SHA-256
  ([decision](/decisions/oauth-tokens-hashed.md)); refresh tokens rotate, and
  reusing a refresh token or a code revokes the whole grant (family).
  Tokens are bound to one resource (RFC 8707); `iss` is in every
  authorization response (RFC 9207).
- **Resources:** `Options.Resources` (fixed) and, optionally,
  `Options.ResourceAllowed` (asked at request time, for resources an app
  creates while running). One check (`resourceAllowed`) serves
  authorization, consent, code and refresh exchange, `Verify`, `Protect`,
  introspection and resource metadata, so a resource that is no longer
  allowed gets no new tokens and its tokens stop working.
  `ProtectOptions.ResourceFunc` names the resource per request for
  `Protect` and `ResourceMetadata`.[^wiki-oauth-server-md]
- **Clients:** registered by the app, Client ID Metadata Documents (on by
  default, fetched only from public addresses, no redirects, ≤ 5 KiB, 5 s),
  dynamic registration (RFC 7591, off by default).
- **Discovery:** authorization server metadata (RFC 8414) via `Metadata()`
  at `MetadataPath()`; protected resource metadata (RFC 9728) via
  `ResourceMetadata()` at `ResourceMetadataPath()`, named by default in
  `Protect`'s `WWW-Authenticate` challenge. That is the whole MCP
  authorization setup ([decision](/decisions/mcp-in-oauthserver.md)).
- **Resource servers:** `Protect(ProtectOptions)` middleware or `Verify` in
  the app; `POST /oauth2/introspect` (RFC 7662) for others.
- **Endpoints** `/oauth2/token`, `/revoke`, `/introspect`, `/register` are
  registered with `Router.HandlePublic`
  ([decision](/decisions/public-endpoints.md)).
- Tables `auth_oauth_clients`, `_requests`, `_codes`, `_tokens`,
  `_consents`; users and clients cascade. Implements
  `sesam.ExpiringPlugin`, so `Auth.DeleteExpired` cleans them up.[^plugins-oauthserver]

# Tests

`TestFlow` (memory, SQLite, Postgres) drives a browser and a program over
HTTP; `TestMCPDiscovery` follows the MCP spec's discovery chain from a bare
401. `TestDynamicResources` (memory, SQLite, Postgres) covers resources
decided by `ResourceAllowed`, including their removal. A real MCP client has not been run against it yet; gpanel
(ownpanel#37) is the first.[^c-db6959d]

[^plugins-oauthserver]: plugins/oauthserver
[^wiki-oauth-server-md]: wiki: OAuth Server
[^c-4a514e5]: feat(oauthserver): sesam as an OAuth 2.1 server
[^c-db6959d]: feat(oauthserver): sign-in for MCP servers
