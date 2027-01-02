# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.9.4

- **A `qscdOnly` value that is not a boolean is refused** with `422`. Until now it was read as `false`, so a mistyped
  value was answered with the wider bundle. Accepted: `true`, `on`, `1`, `false`, `off`, `0`, in any letter case;
  empty still means `false`.
  **What to do:** a caller that sends another value for `false` has to send one of these.
- **An approval that cannot be saved answers `500`, not `404`,** and no longer returns the store's error text; the
  cause is in the service log. `404` now means only that no pending anchor has that fingerprint. Before the first
  snapshot the approval answers `503`, as the reads do.

## v0.9.3

- **One request that goes away no longer costs the others their sign-in.** When the request that
  was fetching the authorization server's signing keys was cut off, the others could be answered `503` for up to 30
  seconds. The fetch now goes on without it, for 10 seconds at most.
- **The first answer to a token without a one-time value is no longer logged as a warning.** Those lines said
  `request error` for the normal start of a call; they are now at debug. An alert that counts them has to go.
- go-authbyte v0.58.0 (was v0.56.0), go-sec-events v1.6.0.

## v0.9.2

- **A refused request is no longer written into the log.** A request the server refuses before it is routed (a space in
  its target, a header without a colon, a bad `Content-Length` and the like) was logged with its raw bytes: query,
  referrer, `Cookie` and `Authorization` included. That text now reads `[REDACTED]`.
  **What to do:** logs already written still hold it. Look for `error when reading request headers` and `contents:`,
  remove those lines or restrict who reads them, and treat tokens, cookies and keys found there as exposed.
- **The query of a request is no longer in the request log:** the access line and `url.full` carry the path alone, there
  is no `url.query`, and the referrer keeps its origin and path only. A dashboard or a search that reads a query from the
  request log finds nothing. Requests are handled as before, and traces are unchanged.
- **The start waits for secret files that are not there yet.** Every file named by a `<NAME>_FILE` variable has to exist
  and hold something before the configuration is read, for 30 seconds at most; `SECRET_FILE_WAIT` changes it and `0`
  turns it off. The variables waited for are named on standard error. A file that never comes is read as not set, as
  before, only half a minute later, so a deployment that only looks whether the container runs learns of a missing
  secret later. The `health` command never waits.
- go-platform-kit v1.20.0 (was v1.18.0).

## v0.9.1

- **A request's trace no longer carries the caller's address** (`client.address`, `network.peer.address`,
  `network.peer.port`). The request log keeps it (`source.ip`). A dashboard or a query that reads it from a trace finds
  nothing.
- **In a logged address the values of sign-in parameters read `[REDACTED]`**: `state`, `code`, `nonce`, `ticket`, tokens
  and the like; their names stay.
- **Only a token typed as an access token (`at+jwt`) is accepted**; any other is refused with `401`. An authorization
  server that types its access tokens so needs no change.
- **While the authorization server's keys cannot be fetched, a request is answered `503`**, no longer `401`.
- A client error with no title of its own carries its status's name in place of "Internal server error".
- **The database driver is pgx v5.14.1** (was v5.13.0), with its security fixes. A database address with
  `sslmode=verify-ca` and no root certificate now also has the host's name checked, and PostgreSQL 14 is no longer
  supported.
- go-platform-kit v1.18.0 (was v1.16.0), go-authbyte v0.56.0 (was v0.54.0).

## v0.9.0

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

### Fixed

- A refresh started over the API could read values of a later request after its own had been answered.

## v0.8.0

A late list no longer makes the service run a cycle every minute, and the store no longer grows a full copy of the
snapshot on every health change. **The PostgreSQL store needs the database release that carries the new
`trust_anchor` procedures** (`save_snapshot` replacing in place, and the new `sweep_snapshots`); apply it before
this version starts. The file, S3 and memory stores need nothing applied.

### Changed

- **A list that is already past its next-update date is asked for once an hour, not every minute.** Before, a date
  already in the past counted as due at every wake, so one late publisher made the service run a full cycle every
  minute for as long as it stayed late. Now a past date is asked for again after the new
  `TRUST_OVERDUE_RETRY_INTERVAL` (default `1h`, never longer than `TRUST_REFRESH_INTERVAL`). A date still ahead
  behaves as before: the service wakes at the nearest one when it is sooner than the regular interval, never sooner
  than a minute. When one list is late and another is due in ten minutes, the service wakes in ten minutes. An
  admin refresh (`POST /v1/refresh`) still runs its cycle at once, in the request, and the service then counts its
  wait again from the snapshot that cycle left (before, it kept sleeping out a wait counted from the earlier
  snapshot), without running another cycle.
- **The store keeps one stored version per content id.** A refresh that produces the same id as the latest stored
  version now replaces that version in place instead of adding another one; a different id is a new version. Before,
  every change of a territory's health (a national server failing or recovering) stored the whole snapshot again as
  a new version under the same id, and nothing ever removed one. What a cycle reports (`changed`, the log line, the
  security events) is unchanged. The file and S3 stores keep one object per version, named by the time the version
  was first seen, and overwrite it on a same-id refresh; objects an earlier release wrote stay and age out by the
  rule below.
- **A cycle now stores whatever a restart would restore differently.** In addition to what it stored before, it stores
  a territory's next-update, issue time or source digest moving on its own, and the list of the lists' next-update or
  issue time moving on its own (reported as no change to what is served, as for the list's digest). A save that
  failed is now owed: the next cycle saves again even when nothing moved, until a save succeeds. A cycle that moved
  nothing still does not call the store.

### Added

- **A sweep of stored versions.** At the end of every completed refresh cycle the service removes the versions that
  a newer version replaced more than `TRUST_SNAPSHOT_RETENTION` ago (default `2160h`, 90 days; at least `24h`, there
  is no off value). The latest version is never removed. A failed sweep does not fail the cycle or change what is
  served: it is logged at error level and raised as a `trust.refresh_failure` event with the stage `sweep`. When a
  sweep removes versions it raises a new informational event, `trust.snapshots_swept`, carrying the number removed
  and the cutoff; it raises nothing when it removed none.
- **Saving and sweeping are bounded to one minute per store call.** A store that stops answering fails that step
  like any other failure (the `persist` or `sweep` refresh-failure event, an error log line, and the save owed to
  the next cycle) instead of hanging the refresh loop.
- **Stored versions are told apart by the full content id.** New file and S3 version objects carry the full id in
  their key, so two ids that share their first 16 characters can no longer be taken for one version. Objects written
  by earlier releases (16 characters) are still read and still replaced by a refresh of the same id. The sweep never
  removes the object of the current version.
- **`TRUST_OVERDUE_RETRY_INTERVAL` and `TRUST_SNAPSHOT_RETENTION`.** Either, set to `0`, a negative value, or below
  its minimum (`1m` and `24h`), stops the start and names the setting.

## v0.7.1

### Changed

- **The published schema gains `util/V5`**: the shared helper `util.labels_refusal` is declared STABLE (it was
  IMMUTABLE), as the sentence it builds is. This service calls none of the shared helpers; applying the schema
  changes the declaration only, and nothing it stores.
- **Go 1.27.4 and azugo v0.50.2** (go-authbyte v0.46.0, go-platform-kit v1.13.0, go-sec-events v1.3.0), in `go.mod`
  and as the image's default build toolchain (`ARG GO_VERSION` in the `Dockerfile`). **Rebuild the image to pick
  them up.** Request bodies the framework reads are held to its limit (413 over 4 MiB); this service's routes take
  no request body, so nothing changes for callers.

## v0.7.0

### Added

- **`TRUST_SNAPSHOT_ACCESS_KEY_FILE` and `TRUST_SNAPSHOT_SECRET_KEY_FILE`.** The s3 snapshot store's credential pair
  can now be read from files (for example ones a secrets agent writes), as `TRUST_STORE_DSN` already can. The plain
  settings, when set, still win, so an existing deployment changes nothing.
- **The published schema gains `util/V4`**: four shared helper functions (`util.app_languages`, `util.labels_merge`,
  `util.labels_refusal`, `util.list_number`) that other services' configured lists use. This service calls none of
  them; applying the schema adds them and changes nothing it stores.
- **`TRUST_STORE_DSN_FILE` named but missing or empty now stops the start.** Before, the service treated it as "not
  set" and fell back to a weaker snapshot store; it now refuses to start until the file has a value.

### Changed

- **Libraries updated, and the service now builds with Go 1.27.3:** azugo v0.40.2, go-authbyte v0.32.0,
  go-platform-kit v1.11.5 and go-sec-events v1.2.3, with the other dependencies at their current releases. Nothing
  about the API, the configuration or the database changes.

## v0.6.1

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, azugo → v0.40.0, `fasthttp` → v1.75.0, `etree` → v1.8.1,
  `VictoriaMetrics/metrics` → v1.44.1, plus 40 indirect modules with them. The go-authbyte releases
  in between add features this service does not use, with one visible change: when the authorization
  server refuses a token request, the error no longer repeats the server's answer, so a log line
  built from that error stops carrying it (the message is now `the token call responded <status>`).
  None of azugo v0.40.0's behaviour changes reaches this service: it sets no cookies, issues no
  redirects after a non-GET request, makes no outbound calls through azugo's HTTP client and
  implements no azugo cache.

### Notes

- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**, and the three fuzz targets for 30 seconds
  each with no failing input; `govulncheck` reports **no vulnerabilities found**.

## v0.6.0

### Added — one declared certificate can hold several roles

A CA that signs more than one kind of credential, for example both PIDs and employee attestations, can now be
declared once with a list of types instead of a single type:

```yaml
anchors:
  - name: Example Issuing CA
    types: [pid_provider, eaa_provider]
    territory: LV
    certificateFile: issuing-ca.pem
```

It is served under each listed type, so both `GET /v1/anchors.json?type=pid_provider` and
`?type=eaa_provider` return it. Before this, the only way to get the second role was to declare the certificate
twice, and that rejected the whole file.

- An entry sets `type` or `types`, never both. A `types` list that is empty, repeats a type, names an unknown type
  or includes `tsl_ca` rejects the file.
- A certificate still appears in one entry only. A second entry for the same certificate is rejected, even under a
  different type. To add a role, add it to the existing entry's list.
- Each role is its own anchor. Adding a role to an existing entry produces one `added` change, and removing it
  produces one `removed`.
- Files that declare one type per entry load exactly as before and keep their snapshot id, so consumers do not
  refetch.

**Roll out in this order:** deploy this version first, then change the file. An older version does not reject
`types`. It ignores the key and serves the certificate as an untyped CA: it leaves its EUDI roles, and it appears
in the untyped card and qualified-CA bundle. After the edit, check that each `type=` query returns the certificate.
Checking that the snapshot id changed is not enough, because the id changes in the wrong case too.

### Changed — the snapshot diff and the change event name the anchor type

Each entry in the snapshot's `diff` now carries `type` when the anchor has one, and the `trust.anchor_change`
event carries `anchor_type`. Untyped anchors are unchanged. Without it, the two roles of one certificate would be
two indistinguishable entries for the same fingerprint.

```json
{"kind": "added", "territory": "internal", "fingerprint": "…", "type": "eaa_provider", "tspName": "Example Issuing CA", …}
```

### Fixed — an unknown key in the declaration file is now an error

The declaration file used to ignore any key it did not know. A misspelled `type` therefore loaded without error and
declared the certificate as an untyped CA: out of the role it was meant for, and into the bundle that ID card and
qualified-certificate consumers trust. A misspelled `anchors` loaded as an empty declaration, which removed every
declared certificate. An unknown key now rejects the whole file like any other invalid entry, and the previous set
stays in service with `trust.internal_source_error`. The error names the entry and the line, not the key.

**Before upgrading,** check your declaration file for keys other than `anchors` at the top and `name`, `type`,
`types`, `territory`, `status`, `certificate`, `certificateFile`, `validUntil` and `useCases` in an entry. A file
that carries any other key will be rejected after the upgrade, like any other invalid file.

### Added — one more shared helper in the shipped migrations

`migrations/util/V3__config_token.sql` adds a pure function, `util.config_token`, that this service does not call.
Applying the migrations records one more versioned migration in `flyway_schema_history_util`; nothing else changes.

### Added — the database schema ships in this repository

Running the Postgres backend meant fetching the schema from the `signbyte-database` repository, which
this README used to point at. It is here now, under `migrations/`, MIT like the rest of this
repository, and the README points at it.

**No deployment has to do anything.** The SQL is the same SQL, a database created from the old copy is
already correct, and the published image is unchanged — it carries the binary and its configuration and
has never carried migrations.

What is there is what this service needs and nothing more: the `trust_anchor` location (the two
versioned tables, the four `SECURITY DEFINER` procedures, the privilege grants), the `util` primitives
those procedures call (`generate_ulid`, `result_success`, `result_error`), the database-wide hardening
applied last, the Flyway runner, and the one-shot that creates the `trust_anchor_public` login role the
service connects as. `migrations/README.md` gives the order — roles first, then migrate — and both
scripts take everything from the environment, so the same files apply under any database or owner name.

The directory is generated from the repository that authors the schema and is regenerated and diffed
against it, so a hand edit here is reported as drift rather than quietly kept. Fix the schema at its
source.

## v0.5.0

### Changed — the list of the lists is downloaded only when it changed

Every refresh cycle used to download the EU list of trusted lists in full to read the territory
pointers from it, even though the national lists were already skipped by their published `.sha2`
digest. The snapshot now carries the list's digest and its territory pointer set (each list's
location and the certificates it must be signed with), so a cycle first fetches the list's sibling
`.sha2` (64 bytes) and downloads the list itself only when the digest changed, none is published, or
the held list has passed its `NextUpdate` — the rules the national lists already follow. A warm cycle
against an unchanged publisher costs one small request instead of a download of about half a
megabyte. The digest decides only whether to download; trust still comes from the XML signature of
anything downloaded, and an expired list is still refused on the full path. Snapshot ids and `ETag`s
are unaffected. A snapshot persisted by an earlier release carries no digest, so the first cycle
after upgrading downloads once and learns it; the pointer set adds about 200 KB to a persisted
snapshot (31 territories, measured).

### Changed — the image ships a writable data directory for the filesystem store

`/var/lib/trust-anchor` now exists in the image, owned by the unprivileged user the service runs
as (uid 1000). A fresh named volume mounted there inherits that ownership, so the filesystem
snapshot store (`TRUST_SNAPSHOT_DIR=/var/lib/trust-anchor`) starts on its first run without a
`--user` flag or a one-time `chown` — previously the volume was created root-owned and the service
stopped at start with `mkdir …/bootstrap: permission denied`. Nothing changes for deployments on S3
or Postgres, or when `TRUST_SNAPSHOT_DIR` is unset: the directory is inert, and the image declares
no `VOLUME`, so no anonymous volume appears. A bind-mounted host directory still has to be writable
by uid 1000.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1 and `go-sec-events` v1.2.1. No endpoint, field,
error or setting changes with them, nothing in your configuration needs touching, and this service's
own behaviour is unchanged — trust-list fetching, parsing and the snapshot it serves are exactly as
before. `go-authbyte` crosses v0.23.0 on the way, which adds a way to tell a natural person's
identity code from an organisation's. The Postgres driver `pgx/v5` moves to v5.11.0 in the same
pass.

## v0.4.0

### Changed — anchors whose key the parser cannot interpret are held, and served on request

v0.3.0 named the twelve German CA/QC services whose certificates this service could not turn
into anchors because their public keys are on a Brainpool curve. This release **holds them**:
when the certificate parser refuses a certificate for that one reason, the certificate body is
read structurally — subject, validity, key algorithm and curve, the raw bytes and their
fingerprint — and the anchor is stored like any other. Nothing this service does with an anchor
needs the key; the key belongs to the consumer that builds a chain. Every other parse failure (a
legacy encoding defect, a broken value) is still a skip.

**What you receive does not change unless you ask.** Both anchor routes gain a `keys` filter:

- `keys=common` — **the default** — serves only anchors whose key every mainstream X.509 stack
  parses: RSA (including keys identified as RSASSA-PSS), ECDSA on the NIST P-curves, Ed25519. This
  is byte-for-byte the bundle v0.3.0 served. A consumer that rejects a bundle on the first
  certificate it cannot parse is safe on the default.
- `keys=all` — adds the held anchors. Ask for it only from a consumer that can verify
  Brainpool-curve chains or skips certificates it cannot parse.
- Any other value answers `422`, like an unknown `use` or `type`.

Every anchor on `/v1/anchors.json` now names its key — `keyAlgorithm` (`rsa`, `rsassa-pss`, `ecdsa`,
`ed25519`, or the dotted OID of anything else) and, for ECDSA, `curve` (`P-256` … `brainpoolP256r1` …).
The six German anchors whose keys are RSASSA-PSS-identified, served all along with a key no Go
consumer can use, are named for what they are. Anchors persisted by an earlier release carry the
fields from their next refresh cycle.

```json
{ "territory": "DE", "tspName": "D-Trust GmbH", "serviceName": "D-Trust remote signature service (sign-me)",
  "fingerprintSha256": "23395de6…", "subject": "CN=D-TRUST …,O=D-Trust GmbH,C=DE",
  "keyAlgorithm": "ecdsa", "curve": "brainpoolP256r1", … }
```

`GET /v1/snapshot` gains `heldCount` per territory (Germany: 12), and its `skipped` list no longer
carries those services — the `reason` set shrinks to `invalid-certificate`, `no-certificate`,
`status-conflict`; `trust_services_skipped` for Germany drops to 0. The trusted-list metadata,
statuses, qualifiers and uses of a held anchor come from the list exactly as for a parsed one.

**Two effects to expect once.** Held anchors are trust content, so the snapshot id — and every
consumer's `ETag` — moves once at the first cycle after this release, and the refresh emits one
`trust.anchor_change` (added) event per held anchor. Both are the change being reported, not a
fault.

The structural reader is exercised on real German certificates (a brainpoolP256r1 CA, an
RSASSA-PSS-keyed CA, and a legacy certificate with a negatively encoded modulus that must stay
refused), checked field for field against the standard library on every recorded anchor, and
fuzzed.

## v0.3.0

### Added — a service the bundle is missing is now reported, not silent

An accepted trust service whose certificate cannot become an anchor used to leave one warning
line in the ingest log and nothing else: the territory reported healthy, its anchor count looked
right, and a certificate authority the member state trusts was simply absent from the bundle.
The known case is Germany, where twelve granted CA/QC services (D-Trust, Deutsche Telekom, DGN,
medisign, Atos) carry Brainpool-curve keys the certificate parser refuses — Germany served 81
anchors and no signal said the list declares 93.

Skipped services are now **data**, in three places:

- **`GET /v1/snapshot`** — every territory carries `skippedCount` and, when non-zero, a `skipped`
  list naming each service: `tspName`, `serviceName`, `reason`, `detail` (the parser's message),
  `fingerprintSha256` (over the certificate bytes as listed), and `keyAlgorithm` / `curve` when the
  certificate's structure could still be read. `reason` is a closed set — `unsupported-key`,
  `invalid-certificate`, `no-certificate`, `status-conflict`. The snapshot id and consumer ETags do
  **not** move for a change in the skipped set (it is health, not trust content — the same rule as
  `failed`), but the served snapshot is updated and persisted when it changes.

  ```json
  { "code": "DE", "tlSequence": 159, "anchorCount": 81, "skippedCount": 12,
    "skipped": [ { "tspName": "D-Trust GmbH",
                   "serviceName": "D-Trust remote signature service (sign-me)",
                   "reason": "unsupported-key",
                   "detail": "invalid X509 digital identity: x509: unsupported elliptic curve",
                   "fingerprintSha256": "23395de6…", "keyAlgorithm": "ecdsa", "curve": "brainpoolP256r1" }, … ] }
  ```

- **`trust_services_skipped{territory,reason}`** — a gauge beside `trust_territory_failed`, counting
  the skipped services per territory and reason; it drops to 0 when they vanish. Alert on a
  *change*: a new value means a curve or encoding has started eating anchors, or the known gap has
  closed.
- **The trust-inventory log line** names each skipped service (`skipped_count`, `skipped_services`).

The per-service ingest log line keeps its text and gains `skip_reason`, `fingerprint`,
`key_algorithm` and `curve` fields. One behaviour change rides along: a service listing several
certificates now loses only the unparseable one, not all of them (no list this service ingests has
such a service today, so nothing served changes). The README's *Known limitations* now states the
unsupported-key limitation; holding those anchors is the next release's work.

### Changed — the default territory set is the whole EU

`TRUST_TERRITORIES` now defaults to `EU`: with the variable unset, the service ingests every
national trusted list the verified List of Trusted Lists points to (the member states, the EEA
countries and the UK today, on the LOTL's own clock). It used to default to `LV,EE`, a choice that
suited one deployment and silently narrowed everyone else's. A deployment that sets the variable
explicitly is unaffected; one that relied on the old default now serves a much larger bundle and
should set `TRUST_TERRITORIES=LV,EE` if it wants the previous behaviour. The first cycle over the
whole group takes about a minute.

### Changed — the upstream User-Agent names the project

List hosts now see `trust-anchor/1.0 (EU trusted-list ingester; +https://github.com/go-make-bytes/trust-anchor)`
on every fetch, so an operator reading their access log can tell what the client is and where it
comes from. The previous string carried the name of the deployment the service was first written
for. Nothing else about fetching changed.

## v0.2.0

### Fixed — the German trusted list verifies

Germany signs its trusted list with an RSASSA-PSS signature method whose parameters are implied
by the algorithm identifier (`…xmldsig-more#sha256-rsa-MGF1`) rather than spelled out in the
signature, and its scheme-operator certificates state their public key as id-RSASSA-PSS. The XML
signature library this service verifies with recognised neither, so `DE` was served as a named
failed territory with zero anchors while the rest of the group ingested normally. It verifies now:
a live EU-group cycle reads Germany's list at sequence 159 and contributes **81 trust anchors**.

Nothing changed in the API or the configuration. Running with `TRUST_TERRITORIES=EU` you get one
more healthy territory and a larger anchor bundle than before. Nothing previously trusted is
withdrawn — a list that cannot be verified never contributed anchors in the first place.

### Changed — stricter RSASSA-PSS conformance

From the same library update: the salt length a signature declares is now enforced, an unknown
parameter digest is refused instead of being treated as SHA-256, and unsupported mask-generation
functions and trailer fields are rejected outright. Every list this service ingests today passes.
A publisher whose signature is non-conformant in one of those ways becomes a named failed
territory rather than being accepted — the same handling any unverifiable list gets.

## v0.1.0

Initial code.

The trust-anchor service as first released: ingests the EU List of Trusted Lists and the
national trusted lists it points to — every list XMLDSig-verified against LOTL-pinned signer
certificates before anything trusts it — and serves the resulting trust anchors over an HTTP
API that consumers cache locally. Per-territory selection including the `EU` group, snapshot
history with per-change writes, and trust-inventory events. MIT.
