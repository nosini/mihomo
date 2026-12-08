# The `/schema` endpoint

The external controller publishes a description of itself at `GET /schema`,
so a dashboard can render settings, proxy editors and status pages from what
the running build actually supports instead of a bundled snapshot. The
contract of that document is described here; `development.md` lists where its
code lives.

## Serving and caching

`GET /schema` and `GET /schema/` answer with `302 Found` and
`Cache-Control: no-store`. The `Location` is relative (`schema/<hash>` from
`/schema`, `<hash>` from `/schema/`), so the redirect also works when a
reverse proxy serves the controller under a path prefix. The target hash
changes whenever the document content changes, which is why the redirect
itself is never stored.

`GET /schema/<hash>` serves the document for as long as the hash matches; a
mismatched hash redirects to the current one with `Cache-Control: no-store`.
Responses carry `Cache-Control: private, max-age=31536000, immutable`: the
hash pins one exact document, so a copy can be reused for a year or until the
binary is upgraded. Every response varies on `Accept-Encoding` (added beside
the CORS middleware's `Vary: Origin`).

The hash is the first 16 hex digits of the document JSON's SHA-256. A client
that offers `gzip` or `x-gzip` with a non-zero quality gets the gzipped body
and the strong validator `"<hash>-gzip"`; everyone else gets the plain body
and `"<hash>"`. An `If-None-Match` that selects the variant being served
answers `304 Not Modified`.

## Top-level keys

```text
version      1; bumps on incompatible changes
mihomo       running version string
config       JSON Schema (draft 2020-12) describing config.yaml
connections  {"columns": [...]} describing /connections rows
endpoints    controller endpoints a dashboard can act on
navigation   the dashboard's page order and settings sections
```

## config

The `config` schema is reflected from `config.DefaultRawConfig()` with the
`yaml` tag, captured once at package init before `main` applies `-m` or a
configuration file, so it always describes the built-in defaults. Properties
follow Go field order. The reflector is generic (`src/component/configschema`)
and branches per decoder: the `yaml` tag follows yaml.v3, the `json` tag
follows encoding/json, and every other tag follows `common/structure`.

Proxy, proxy-group and listener definitions live under `$defs` as
discriminated unions: `$defs.proxy`, `$defs.proxy-group` and `$defs.listener`
set `x-discriminator: "type"` and list their variants in `oneOf`, each
variant named `$defs.<union>.<type>` with `properties.type` as a `const`.
Every proxy variant also carries `smux`, a `$ref` to `$defs.smux`, because
`ParseProxy` decodes a sing-mux option after its type switch for every proxy
type. `$defs.proxy-provider` and `$defs.rule-provider` describe provider
entries; `$defs.rule` carries the rule table instead of a schema.

Extensions the reflector and endpoint add:

- `x-runtime: true` marks settings `PATCH /configs` accepts and `GET
  /configs` reports. Anything not marked is file-configuration only.
  `tuic-server`, `ss-config`, `vmess-config`, `sniffing`, `tcptun-config` and
  `udptun-config` are deliberately not marked: `GET /configs` reports their
  state in a shape that does not round trip, so editing it from a dashboard
  would wipe saved settings.
- `x-section` groups top-level properties into the settings page's sections
  (general, inbound, dns, tun, sniffer, geodata, process, controller,
  advanced).
- `x-rule-types` (on `$defs.rule`) lists every rule type with its `name`,
  `payload` hint and accepted `params`. This table is hand-written in
  `src/rules/schema_types.go`, not reflected; the drift test in
  `src/rules/schema_types_test.go` compares it against `ParseRule` and fails
  when the two disagree.

## connections.columns

Each entry describes one column of a connection row: `key` (the dotted JSON
path into a `/connections` entry), `title`, `description`, `type` and
optional `format`. The list derives from `constant.Metadata` and
`tunnel/statistic.TrackerInfo` with their `json` tags, so fork additions
appear automatically; annotations in `src/hub/route/schema_annotations.go`
supply the titles and descriptions, and a test keeps that map free of stale
keys. Ports are `type: string` because the metadata marshals them with
`json:",string"`.

## endpoints

Each entry names a `method` and controller-relative `path`, a `title` and
`description` for display, a `kind` of `status` (safe to poll) or `action`,
and `confirm: true` for actions that need a confirmation step. When the
controller runs in embed mode, `POST /restart` and `POST /configs/geo` are
not mounted and not listed.

## navigation

The `navigation` list fixes the dashboard's page order: one entry per page
with an `id` dashboards map to their own routes, plus generic status pages
that name their `endpoint`. Dashboards skip ids they do not know, so a newer
controller can add entries without breaking an older dashboard. The
`settings` entry carries `sections`, the order the settings page shows its
sections in; the tests require every section holding a runtime setting to be
listed and every endpoint named there to be mounted in the router.

## Source layout

- `patches/0010-controller-schema.patch` mounts the router.
- `src/hub/route/schema.go` builds the document; `schema_endpoints.go`,
  `schema_navigation.go`, `schema_connections.go` and `schema_annotations.go`
  hold the hand-written parts.
- `src/component/configschema` is the generic reflector.
- Option tables: `src/adapter/schema_types.go`,
  `src/adapter/outboundgroup/schema_types.go`,
  `src/listener/schema_types.go` and the rule table
  `src/rules/schema_types.go`.
- Provider schemas: `src/adapter/provider/schema.go` and
  `src/rules/provider/schema.go`.
- The drift tests in those packages parse `ParseProxy`, `ParseProxyGroup`,
  `ParseListener`, `ParseRule` and the provider parsers with `go/parser` and
  fail when the tables drift from the parsers.
