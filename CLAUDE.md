# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & run

- `make debug` — build a development binary into `build/open-go-dig` (no ldflags).
- `make release` — cross-compile release binaries for linux and darwin (amd64/arm64) and windows (amd64). Version is taken from `git describe --tags --abbrev=0`, fallback `develop`, injected via `-X main.version=...`. Pushing a `v*` tag runs `.github/workflows/release.yml`: tests, then `make release version=<tag>`, then a GitHub release carrying the binaries.
- `make clean-build` — wipe `build/`.
- `go run . -c config.yaml` — run from source. With no `-c` flag the binary tries `./config.yaml`, then falls back to environment variables (prefix `OGD_`). The default port is 8080.
- `go build .` — quick local build. The binary embeds `static/`, `templates/` and `locales/` via `//go:embed` directives in `main.go`, so the built binary is fully self-contained and does not need those directories at runtime.

- `make test` — `go test -race ./...`: unit and integration tests, hermetic (no network).
- `make test-dns` — builds, starts the server and runs `scripts/test-dns.sh`, which compares the app to `dig` against the **live** resolvers of the local configuration.

There is no linter configuration; `go vet ./...` and `go build ./...` complete the correctness checks.

### Tests

`internal/dnstest` is a scriptable DNS server on the loopback (UDP and TCP on one port), imported by tests only: it produces what a live resolver will not do on demand — truncation, SERVFAIL, silence, slow answers. `main_test.go` drives the real pipeline through `newHandler`, the function `main()` builds its handler with, so the middleware order is under test too. `consistency_test.go` enforces the hand-kept invariants: same keys in every locale, translations for the whole catalogue, every key used by the templates and the Go code exists. A new translation key or record type that breaks those rules fails `make test`.

## Architecture

OpenGoDig is a single-binary web frontend for DNS lookups (think `dig` in a browser) plus a JSON API. **Hard architectural rules** (enforced by `docs/prompt-open-go-dig.md`, the original spec):

- Go 1.27+, **standard library only** for HTTP — no gin/echo/chi. Routing uses `http.NewServeMux` with the `"GET /path"` pattern syntax from Go 1.22+.
- Cross-cutting concerns are delegated to the shared **`leblanc.io/open-go-base`** module: `appconf` (config), `corsx` (CORS), `ratelimit` (per-IP limiter), `logx` (slog logger), `i18n` (translations). `miekg/dns` remains the DNS client. Do not re-implement these locally and do not introduce a web framework or a CSS/JS framework — the frontend is hand-rolled.
- i18n uses `base/i18n` via `i18n.NewFS` fed by an **embedded** `locales/` directory (`//go:embed locales` in `main.go`), so the binary stays self-contained — `base/i18n.New` (disk-based) is deliberately **not** used.
- Templates, static assets and locales are embedded via `embed.FS` in `main.go`; never read them from disk at runtime.

### Request pipeline

`main.go` wires the dependency graph and the middleware stack. The order matters — outermost first:

```
SecurityHeaders()          → X-Content-Type-Options / X-Frame-Options / Referrer-Policy / CSP, always
  → corsx.Middleware(CORS) → CORS negotiation from cfg.CORS; short-circuits OPTIONS preflight
    → Link()               → HTTP Link header preload hints for above-the-fold CSS/fonts
      → mux                → /static/* served directly; everything else wrapped by limiter.Middleware
```

Static assets bypass the rate limiter by being registered on the outer `mux` directly, while all other routes go through `limiter.Middleware(appMux)`. The limiter comes from `ratelimit.New(cfg.Web.RateLimit, cfg.Web.TrustedProxies, ...)`; its `ClientIP` only honours `X-Forwarded-For` / `X-Real-IP` when `r.RemoteAddr` falls inside a trusted CIDR. Deploying behind a reverse proxy without populating `OGD_TRUSTED_PROXIES` will rate-limit the proxy IP instead of real clients. The 429 body is a localized JSON payload set via `ratelimit.WithLimitHandler` (see `rateLimitHandler` in `main.go`). Default limit is 100 req/min (the `appconf.Web` default).

### DNS resolution flow

`internal/handler/handler.go` → `App.lookup` is the single entry point used by both the HTML (`lookup.go`) and JSON (`api.go`) handlers. Sequence:

1. `sanitize` (length cap 253, trim) → `parseTypePrefix` extracts `TYPE:domain` syntax (e.g. `MX:google.com`; an IPv6 address like `a::1` or a URL like `https://…` is **not** a prefix, `ALL:` means the defaults) → `sanitizeDomain` reduces a pasted URL to its host (scheme, path, query, fragment, port), converts an IDN to punycode (`golang.org/x/net/idna`) and **refuses** anything else outside `[a-z0-9._-]` or malformed in DNS terms, rather than dropping characters. A refused input never reaches a resolver.
2. `query.Detect` distinguishes domain / IPv4 / IPv6 (the latter two trigger a reverse PTR query).
3. Type resolution priority: prefix > `?type=` query param > defaults (`A,AAAA,MX,NS,TXT,CNAME,SOA,CAA,HTTPS`, exposed as `dns.DefaultTypeNames()`). Reverse queries always force `PTR` and ignore type hints. **Several types can be asked for at once**, in either spelling: repeated (`?type=MX&type=NS`, what the checkbox picker submits) or comma-separated (`?type=MX,NS`, and `MX,NS:example.com` as a prefix). `handler.requestedTypes` joins the repeated values into one list before `dns.ParseRecordTypes`, which deduplicates and drops empty entries — the picker's default chip submits `value=""`, so an explicit type always wins over it when JS is unavailable.
4. `dns.Client.Lookup` sends **one query per record type, in parallel**, each iterating the configured resolvers (default `8.8.8.8:53, 1.1.1.1:53, 9.9.9.9:53`) using UDP and falling back to TCP per-query when the response is truncated. Per-query failures become `Warnings` rather than fatal errors so a partial result still renders; when **every** query fails, `Lookup` returns `ErrAllQueriesFailed` and the request ends in a 502. Failover only happens on network errors: SERVFAIL or REFUSED is an answer, and is shown as such.
5. Records are grouped by type in `model.RecordGroup`; group order in the response follows the order of types in the request, then the types nobody asked for (CNAME, RRSIG…) sorted by name. A record is listed once even when several queries bring it back — `recordKey` compares the full RDATA without the TTL, since `Value` elides key material. `RawResponse` stays faithful and keeps every copy.

### Record types

`internal/dns/types.go` is the single source of truth: `TypeCatalog` lists the 44 queryable types in five display groups (`core`, `service`, `security`, `dnssec`, `infra`). `allSupportedTypes` — which gates both `?type=` and the `TYPE:domain` prefix — is *derived* from it via `mdns.StringToType`, and the picker on the search form walks the same slice (`indexView.TypeGroups`). Obsolete types (SPF, WKS, MB/MG/MR/MINFO/NULL, SIG, KEY, TA/DLV…) and meta types (OPT, TSIG, TKEY, AXFR, IXFR, ANY) are deliberately excluded.

Adding a record type means: one entry in `TypeCatalog`, a `result.record_type_<lowercase name>` key in **every** `locales/*.yaml`, a branch in `recordTypeClass` (`internal/handler/handler.go`) plus its CSS class, and optionally a `case` in `parseRR` — without one, the record still renders through the generic `rr.String()` fallback.

The picker is a set of **checkboxes**, not radios: the first chip (`index.type_default`, "Panorama"/"Overview") stands for `defaultTypes` and is mutually exclusive with the rest — `static/js/index.js` enforces that in both directions and re-checks it when the selection empties. Its tooltip is built from `dns.DefaultTypeNames()` (`indexView.DefaultTypeList`), so the chip can never over-promise: it is a 9-type sweep, **not** the 44-type catalogue. `?type=ALL` is still accepted and still means "the defaults". A type outside the catalogue (`?type=FOO`, `?type=A,FOO`, `?type=ANY`) is refused with a `400` (`error.invalid_type`): `dns.ValidRecordTypes` checks it first, since `ParseRecordTypes` alone drops what it does not know.

Queries for the DNSSEC family (`dnssecTypes` in `types.go`) are sent with the **EDNS0 DO bit** set and a 4096-byte buffer; without it resolvers strip signatures and denial-of-existence records. A side effect worth knowing: a `DNSKEY`/`DS`/`CDS` lookup also brings back the covering `RRSIG`, so the result page shows an extra card. Queries for every other type stay DO-less, and default lookups are unchanged.

`?type=RRSIG` is honoured but resolvers often answer `SERVFAIL` — RFC 4034 §3.1.6 discourages RRSIG as a QTYPE. Also note `sanitizeDomain` strips the trailing dot, so the root zone (`.`) cannot be queried; `ZONEMD`/`CSYNC`, which are most interesting at the root, need a named zone.

A 30s lookup timeout is applied via `context.WithTimeout` in `App.lookup`, layered on top of the per-resolver `cfg.DNS.Timeout`.

### Parallelism

The per-type queries are fanned out with a `sync.WaitGroup` and bounded by a semaphore sized from `cfg.DNS.MaxParallel` (`OGD_DNS_MAX_PARALLEL`, default 8; `1` restores the old sequential behaviour). The bound is not a nicety: `?type=` accepts all 44 catalogue types, and an unbounded fan-out would make one HTTP request into 44 simultaneous packets aimed at a single resolver. Each goroutine builds its own `*mdns.Msg` and `exchange` creates its own `mdns.Client`, so nothing is shared; answers land in a **pre-sized slice indexed by position**, never appended. Everything else — `rawBuf`, `groupMap`, `Warnings`, and the "first successful response" that fixes `Server`/`Rcode`/`Flags` — is assembled afterwards by walking `recordTypes` in order, so the output is byte-for-byte what the sequential version produced. Keep it that way: appending from the goroutines would make group order, warning order and the reported resolver depend on network timing.

`QueryTime` is wall-clock, so it now reports roughly one round-trip instead of the sum of them. `StatusHandler` probes its resolvers the same way (unbounded — there are three of them), so one dead resolver no longer makes the page wait out every timeout in turn.

### Templates and i18n

Translations live in `locales/<lang>.yaml` (go-i18n flat format: `message.id: "text"`), embedded and loaded once at startup by `i18n.NewFS(localeFiles, "locales", "en")` in `main.go` into an `*i18n.Bundle` stored on `App.I18n`. The available languages are derived dynamically from the YAML files present, so **adding a language is just dropping a `locales/xx.yaml`** — no code change.

`App.InitTemplates` parses each HTML template **once** with a default-language `FuncMap`. Per request, `App.localizer(r)` builds an `*i18n.Localizer` (language from `?lang=` then `Accept-Language`, falling back to the default), and `renderLocalized` calls `template.Clone()` and re-binds a fresh `FuncMap` for that localizer. `buildFuncMap` merges the localizer's `T`/`Tn` helpers with the app-specific ones (`rawHTML`, `lang`, `lower`, `recordTypeClass`, `rcodeClass`, `formatTTL`, `totalRecords`, `isReverseDNS`). Every localized response, JSON and the 429 included, adds `Vary: Accept-Language` — with `Add`, never `Set`, which would erase the `Vary: Origin` set by CORS. In templates, use `{{T "key"}}` (and `{{rawHTML (T "key")}}` for HTML values).

Template helpers (`buildFuncMap`) include `recordTypeClass`, `rcodeClass`, `formatTTL`, `totalRecords`, `isReverseDNS`, `lower` — these are referenced by `templates/result.html` and the CSS in `static/css/main.css`. If you add new record types or rcodes, both the helper and the CSS need a class. `formatTTL` goes through the `duration.*` keys and leaves out the zero units (`1d 1h`, `1 j 1 h`). `lower` exists so templates can build i18n keys from a type name: `{{T (printf "result.record_type_%s" (lower .Type))}}`.

### Configuration surface

`internal/config/config.go` is the single source of truth for runtime configuration. It composes the shared `appconf` fragments (`Web`, `CORS`, `Logging`) plus an app-specific `DNS` fragment, each embedded under an `env-prefix:"OGD_"`. Fragment fields declare their env tags **without** the prefix; the prefix is applied at the composition point (cleanenv only supports a static prefix). Config is loaded by `appconf.MustLoad` in `main.go`, which also wires the `-c`, `--help` (with env-var docs) and `--version` flags — **do not** read env vars or flags ad-hoc elsewhere. Adding app-specific configuration means adding a field to the `DNS` fragment (or a new fragment) with both `yaml` and `env` tags.

Resolvers accept an optional display name: each `dns.resolvers` entry is `host:port` or `Name=host:port` (`dns.ParseResolver`, which also appends `:53` and brackets a bare IPv6 literal). The name is a picker affordance only — `Resolver.Label()` renders `Name - host:port` in the two `<select>` elements — and is **never** accepted as input: `AllowedResolver` matches on `Addr`, so the SSRF allowlist is unaffected. `Client.Resolvers` is `[]Resolver`; the query path, `StatusHandler` and the startup log all go through `Client.Addrs()`.

Env vars follow the fragment tags: `OGD_HOST`, `OGD_PORT`, `OGD_RATE_LIMIT`, `OGD_TRUSTED_PROXIES` (from `appconf.Web`); `OGD_CORS_ALLOWED_ORIGINS`, `OGD_CORS_ALLOW_CREDENTIALS`, … (from `appconf.CORS`); `OGD_LOG_LEVEL`, `OGD_LOG_FORMAT`, `OGD_LOG_SOURCE` (from `appconf.Logging`); `OGD_DNS_RESOLVERS`, `OGD_DNS_TIMEOUT`, `OGD_DNS_MAX_PARALLEL` (from the local `DNS` fragment). Run `./build/open-go-dig --help` for the full list.

## Routes

| Method | Path | Handler | Notes |
|---|---|---|---|
| GET | `/` | `IndexHandler` | search form |
| GET | `/about` | `AboutHandler` | |
| GET | `/lookup?query=...&type=...&resolver=...` | `LookupHandler` | HTML; reverse DNS auto-detected from IP input; supports `TYPE:domain` shortcut; `type` repeatable; same status codes as the API |
| GET | `/api/lookup?query=...&type=...&resolver=...` | `ApiHandler` | JSON; same lookup logic; `400` on invalid input, unknown type or unknown resolver, `502` when no resolver answers |
| GET | `/api/status` | `StatusHandler` | per-resolver latency probe, run in parallel; a resolver answering anything but NOERROR counts as `error` |
| GET | `/static/*` | embedded FS | bypasses rate limit |

## Conventions

- Package layout follows the spec in `docs/prompt-open-go-dig.md` — keep `internal/{config,dns,handler,middleware,model,query}` boundaries intact. The `handler` package owns HTTP-shaped logic and template state; `dns` is transport-agnostic. (i18n now lives in `base/i18n` + `locales/`, no longer under `internal/`.)
- Error messages exposed to users go through the request's localizer (`loc.T(key)`) — do not hard-code English strings in handlers. Internal logs (structured via `slog`) stay in English.
- License is WTFPL (`COPYING`).
