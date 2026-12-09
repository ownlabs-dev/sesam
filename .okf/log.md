# Update Log

## 2026-12-09
* **Update**: [OAuth server plugin](/components/oauthserver-plugin.md) accepts resources decided at request time (`Options.ResourceAllowed`, `ProtectOptions.ResourceFunc`), for apps that create MCP endpoints while running.

## 2026-12-04
* **Update**: [internal/argon](/components/argon.md) hashes with the cheapest parameters in test binaries (`testing.Testing()`), so tests under `-race` stay fast in sesam and in apps that use it.

## 2026-12-03
* **Update**: The repository moved to the ownlabs-dev organisation; the module path is now `github.com/ownlabs-dev/sesam/v2` and it requires ablage v0.5.0 and panzerschrank v0.2.0 under their new paths — [overview](/overview.md). `internal/v1compat` keeps building old databases with sesam v1.0.0 from `github.com/danielgtmn/sesam`.

## 2026-12-01
* **Addition**: [Organization plugin](/components/organization-plugin.md) (#17) and the decision [the organization plugin checks permissions](/decisions/organization-permissions.md).
* **Update**: [Roadmap](/initiatives/roadmap.md) and [overview](/overview.md) mention organizations.

## 2026-11-28
* **Addition**: [OAuth server plugin](/components/oauthserver-plugin.md) (PR #34, v2.2.0; MCP part PR #35, v2.3.0) and the decisions [OAuth tokens hashed](/decisions/oauth-tokens-hashed.md), [public endpoints](/decisions/public-endpoints.md), [MCP in the OAuth server](/decisions/mcp-in-oauthserver.md).
* **Update**: [Plugin](/concepts/plugin.md) names `ExpiringPlugin` and `Router.HandlePublic`; [roadmap](/initiatives/roadmap.md) and [two-factor](/initiatives/twofactor.md) carry the releases v2.1.0 to v2.3.0; [examples/basic](/components/example-basic.md) mentions its OAuth steps.
* **Update**: [Documentation](/processes/documentation.md) names the skills in `.claude/skills/` and `make okf`.
* **Initialization**: Created the bundle from the code on main (`3533fb0`), AGENTS.md, README, the wiki and the commit history: [overview](/overview.md), [components](/components/), [concepts](/concepts/), [decisions](/decisions/), [processes](/processes/) and [initiatives](/initiatives/).
