# gateway

Anywaye is a paid cloud coding harness built on an OpenCode-derived runtime. It owns durable session state and account boundaries in its control plane; sandboxes are compute only. This repository is one service in that product.

`gateway` is the public request boundary for Anywaye deployments. It authenticates callers, enforces scoped access and rate limits, and forwards requests to the service that owns the work.


The anywaye public gateway. It is the only door into a anywaye deployment:
`gateway` authenticates callers, limits what they can ask for, and forwards
requests to the service that owns the work.

**Status: v0 has working auth, a browser login surface, API keys, and
routing.** Tokens are verified for real against identity's published keys; a
browser signs in through gateway and comes away with a session cookie instead of a
token; a script can hold a scoped, revocable API key; a configured path prefix
is forwarded to the service that owns it, carrying a credential gateway chose
rather than one the caller sent — and, on a route that declared what it needs, a
short-lived signed assertion of *which caller* it was. Rate-limit counters are per
process unless
`REDIS_URL` names a shared store, and sessions are always per process. Routing is
a **static configured table**, not a service registry — see [Routing](#routing)
and [Not built yet](#not-built-yet) before relying on anything here.

**`gateway` is being rewritten in Go, and it is mid-rewrite.** Everything above
describes the TypeScript implementation, which is the **reference** and is still
the thing that serves traffic. A Go service now stands beside it and serves the
same contract — see [The Go rewrite](#the-go-rewrite) for exactly which parts of
the surface are Go today, which are still TypeScript, and what has not been ported
yet. `src/` is not deleted in this state and must not be treated as legacy: it is
what the Go service is compared against.

## Endpoints

| Method | Path             | Auth           | Rate limited | v0 behaviour                                               |
| ------ | ---------------- | -------------- | ------------ | ---------------------------------------------------------- |
| GET    | `/healthz`       | no             | **never**    | always `200 {"status":"ok"}` — liveness, touches nothing     |
| GET    | `/readyz`        | no             | **never**    | `200 {"deps":{…}}`, or `503` if a registered probe is down   |
| GET    | `/.well-known/assertion-jwks.json` | no | yes (default) | `200 {"keys":[…]}` — gateway's assertion public key, not identity's |
| GET    | `/v1/me`         | bearer or key  | yes (`gateway-api`) | `200` echoing the verified `{sub, scope, claims}`      |
| `*`    | `/v1/<prefix>/…` | bearer or key, **or nothing** on an entry the table marks `public` | yes (`gateway-api`) | forwarded to the service the table names, prefix removed — see [Routing](#routing) |
| POST   | `/auth/register` | same-origin    | yes (`gateway-auth-register`) | `201 {id, email}`. No session: a registration is not a login |
| POST   | `/auth/login`    | same-origin    | yes (`gateway-auth-login`) | `200 {expires_at}` + the `__Host-bff-session` cookie |
| POST   | `/auth/logout`   | same-origin    | yes (`gateway-auth-logout`) | `204`, cookie cleared, identity asked to revoke    |
| GET    | `/auth/me`       | cookie         | yes (`gateway-auth`) | `200 {id, email}`, proxied to identity with the stored token |

`/v1/*` is the API surface: bearer tokens and API keys, never a cookie.
`/auth/*` is the browser surface, and a browser never touches the other one — see
[BFF auth flow](#bff-auth-flow).

The two probe endpoints are exempt from the limiter, and the reason is not
tidiness: a throttled probe is an orchestrator that cannot see a healthy process,
and the restart that follows is worse than the traffic it was guarding against.

`/v1/me` forwards nothing and is not a placeholder for anything. It exists to
prove the auth chain end to end, and it stays because a deployment needs a route
it can call to check that chain without asking a service for anything. It is
registered *before* the pass-through, so Hono answers it first and no service
sees it — and the route table refuses `/v1/me` as a prefix, because an entry
that can never fire is a claim rather than a configuration.

The routed row is a **mount**, not a route: which prefixes exist is decided by
configuration, so there is no operation to name and no method to state.
[Routing](#routing) is its documentation, and
[The HTTP contract](#the-http-contract) is where the document says so.

The two shapes an error can take, and why, is a **DECISION NEEDED** — see
[Errors](#errors).

## The HTTP contract

[`openapi/v1.yaml`](openapi/v1.yaml) is gateway's OpenAPI 3.1 document, and it
describes the seven operations in the table above and nothing else — which is
**not** the same as "everything the gateway answers": a configured
[route table](#routing) forwards a whole subtree of paths whose names belong to
the services behind gateway, and OpenAPI describes paths rather than subtrees. The
document's header says so, and so does this section.

It is what a generated client is built from, so it is held to the router by
[`test/openapiDocument.test.ts`](test/openapiDocument.test.ts), which reads the
document and Hono's own `app.routes` and fails if either describes an operation
the other does not.

Since packet `gateway-w87`, `anywaye.yml` declares it (`exposes.api:
openapi/v1.yaml`), so core's contract harness reads it too — and reports the
departures its header already records: 17 findings in three rule classes
(`openapi.paths-are-versioned` on the six unversioned paths, `openapi.errors-
are-problems` on the `500`/`503` responses, `openapi.idempotency-key` on the
three mutating POSTs). Every class is a requested core/manager ruling, not a
gateway defect, and none is resolved here. The two probes are core's numbered
open decision (raised by core-07; `core/DECISIONS.md`), which measured the
identical failure in `identity`, `darkroom` and `pantry` and recommends the
rule be relaxed because a probe is infrastructure, not contract — the paths
stay exactly as they are.

Three things about that check are worth knowing before trusting it:

- It compares **method+path pairs**, never counts. A count comparison passes on a
  rename and fails on a pure addition, which is backwards.
- Both readers **raise** rather than under-read, and the check asserts each side
  produced operations at all — two readers that both find nothing agree with each
  other, and a green check over nothing is worse than no check.
- The route set comes from the **program's own definitions**, not from a list
  written out in a test, which is the shape that can only fail for a name
  somebody remembered. That includes the mount: the app in that test is built
  with a route table, so the pass-through is registered and the check sees it.

`/v1/*` and `/*` are in neither side's operation set: they are `app.use(…)`
mounts, and Hono records every mount with the method `ALL`. `/v1/*` now carries
two of them — the bearer-token gate, and the pass-through when a route table is
configured — and they collapse onto one key for exactly that reason. Both are
excluded as exact method+path pairs, **not** as a `/v1/` prefix — a route added
under `/v1/` next year is a `GET` and is not covered by that carve-out.
`GET /v1/me` is under that prefix and is in the document, which is the standing
proof.

The document's header records **seven departures from
[`core/docs/openapi-conventions.md`](../core/docs/openapi-conventions.md)** as
open decisions rather than resolving them locally. The most consequential was that
`anywaye.yml` had no `exposes` block: the document the omission was waiting for
existed the whole time, and pointing the platform's `any gen` at it is the
manager's call. Packet `gateway-w87` closed that — `exposes.api` now names this
document — and the consequence is that core's harness reads it for the first time
and reports those departures as findings. They were always there; the harness
checks what the manifest names and nothing it can guess at. See
[The HTTP contract](#the-http-contract).

## Routing

A configured path prefix goes to the service that owns it. That is the whole of
v0 routing: a static table read from `ROUTE_TABLE`, validated at startup, and a
`fetch` — no registry, no discovery, no proxy library.

```sh
ROUTE_TABLE='{"/v1/catalog":{"baseUrl":"http://catalog:8080","token":"…"}}'
```

With that table, `GET /v1/catalog/items?limit=2` is sent to
`http://catalog:8080/items?limit=2` and the answer is relayed. A path no prefix
claims is gateway's own `404`.

**Static is the right design here, not just the right scope.** The set of
services in a deployment is small, known, and changes with a deploy rather than
at runtime, so a table is the honest shape now. It is also the shape a registry
would *populate*: `RouteTable` is a plain object, so filling it from discovery
means writing a different `runtimeOptions` and changing nothing in `createApp`,
the middleware or the matching rule.

### A route can declare itself public

`ROUTE_TABLE` entries may carry `"public": true`, and that prefix is mounted with
**no caller credential required**:

```sh
ROUTE_TABLE='{"/v1/catalog":{"baseUrl":"http://catalog:8080","public":true},
              "/v1/catalog/imports":{"baseUrl":"http://catalog:8080"}}'
```

`GET /v1/catalog/items` is forwarded to `http://catalog:8080/items` with no
`Authorization` header of any kind. `GET /v1/catalog/imports/run` is a `401`,
because openness is decided by the **longest matching prefix** — the same rule the
destination and the limiter use — so a public read surface cannot hand its write
surface to the internet by sharing a name with it.

**This is per entry, default `false`, and there is no wildcard.** Every route in a
table without the field behaves exactly as it did before, which is the property
that makes the field safe to add to a deployed gateway.

Four things it does **not** do, because each one is a different packet:

- It does not make `/v1/*` anonymous, and it is not how `/v1/me` gets answered
  anonymously. One entry, by name.
- It does not remove the rate limit. A public route spends the `gateway-api` budget
  like every other `/v1/` path — see below.
- It does not give the upstream anything. A `public` entry **cannot** carry a
  `token`: the two are different credentials and an entry with both refuses to
  boot. And it cannot carry `principal` claims either — a public route has no
  verified caller, so it gets **no assertion at all**. See [A private upstream
  learns who is calling](#a-private-upstream-learns-who-is-calling).
- It does not forward the caller's credential. A caller who sends one to a public
  prefix has it dropped, exactly as on a private one — and what a private route
  gets instead is a *new* header carrying gateway's own signature, never their token.

**What it costs, stated plainly.** The rate-limit bucket is keyed on the account,
the key, or the client address — in that order. An anonymous request has none of
the first two, so **every anonymous visitor to a public prefix shares one
budget**, which with `TRUSTED_PROXIES=0` is the socket peer and behind no proxy
is one bucket for everyone. That is the cost of a public catalog read and it is
why a per-prefix allowance is [Not built yet](#not-built-yet) rather than
shipped: a public route wants a *generous* allowance and nobody has measured what
that number is. One related limit, also pre-existing: a proxied `2xx` carries no
`RateLimit-*` headers at all, because the relay builds a fresh `Response` — so an
anonymous client that is being throttled learns its budget only from the `429`.

**A public route is not an edge-cacheable route.** The relay sets
`cache-control: no-store` on every proxied response, because the reasoning it was
written for is "proxied traffic is authenticated" — which is no longer true of a
`public` entry. Relaxing that per entry is a real decision with a real
consequence and it is [Not built yet](#not-built-yet).

### Identity's public operations cross without a table entry

The fifteen operations identity marks `security: []` in its `openapi/v1.yaml` —
`POST /v1/users` and `POST /v1/signup-timestamp` (the signup path), `POST
/v1/session` (the login), the password-reset, email-verification,
email-change, session-link, agent-claim and OAuth-start operations — are
forwarded to identity with **no caller credential and no table entry**. The
declaration is identity's, not the table's: the gate consults identity's list
for `/v1` paths the table does not own, and the pass-through forwards them to
`IDENTITY_URL` with the caller's path intact.

This is not a fifteenth table entry for a structural reason: a table entry
strips its prefix before forwarding, so `/v1/users` aimed at identity would
arrive as `/`, which identity does not serve. The fallback preserves the path
— gateway and identity share the `/v1` namespace — and rebuilds it segment by
segment with the same traversal defense a table entry gets. A table entry wins
wherever both claim a path, in the gate and in the relay alike, so an
operator's explicit routing is never second-guessed.

Nothing is configured for this beyond what both stacks already set:
`IDENTITY_URL` is the fallback's destination (with or without `REDIS_URL` — a
relayed public operation holds no session state, so the browser surface's
shared-store rule does not apply), and neither shipped `ROUTE_TABLE` needed an
edit. The matching is per operation, not per path: `POST /v1/session` is
public and `DELETE /v1/session` is still `401`, and `/v1/agents/claim/{token}`
opens one segment and never zero or two. What identity answers crosses
unchanged — a `200` and a `422` alike — except the statuses the relay never
carries: a `302` (the OAuth start) becomes the same `503` any upstream redirect
does, which is a known follow-up rather than part of this change.

The compiled list lives in `internal/httpapi/identitypublic.go`, the
extraction in `internal/httpapi/testdata/identity-public.txt` (source commit
and command in its header), and the drift check fails the gate when identity
opens a public route gateway does not know — or when gateway opens one
identity never declared.

### What is validated, and why each refusal is at startup

`ROUTE_TABLE` is read by `runtimeOptions` and checked by
[`src/routes/table.ts`](src/routes/table.ts) before the app is built. A malformed
value is a refusal to boot, for the reason `REDIS_URL=redis//redis` is:

| Value                                                       | Why it is refused                                                   |
| ----------------------------------------------------------- | ------------------------------------------------------------------ |
| not JSON, or not an object                                  | `JSON.parse`'s own message names a character position in a string the operator never wrote; gateway's names the variable |
| a prefix outside `/v1/`                                     | the pass-through is mounted on `/v1/*`, so it could never match — a route that silently forwards nothing |
| a glob (`*`, `?`)                                            | a prefix is a path, not a second matching language                 |
| a `.` or `..` segment, encoded or not                        | a traversal configured on purpose, in the notation a caller's path arrives in |
| `/v1/me`                                                     | it is gateway's own route, registered before the pass-through; an entry that can never fire is a claim, not a configuration |
| a base URL with a path, a query, a fragment or credentials   | the caller's path is appended to it, so a base with a path puts the request somewhere nobody serves it — and a base with a password is a password in a log line |
| a token containing whitespace or a control character         | it is written into an `Authorization` header verbatim, so a newline in it is header injection configured on purpose |
| a `public` that is not `true` or `false`                     | `{"public":"true"}` is what an operator writes when they mean public and have not checked that JSON has no booleans-as-strings. Coerced, it is a route serving anyone |
| an entry that is `public` **and** carries a `token`           | two credentials answering two different questions, and nobody reading the table can say which was meant — so the message names both ways out |
| an entry that is `public` **and** declares `principal` claims | a public route has no verified caller, so there is nothing to assert one about — and honouring it would mint a signed statement about a request nobody was required to make |
| `principal` that is not an array, or is empty                 | `{"principal":"sub"}` does not mean what it says, and `[]` is **not** "no assertion": it is an assertion carrying no claims, at the cost of a signature per request |
| `principal` naming `iss`, `aud`, `exp`, `nbf`, `iat` or `jti` | those are gateway's envelope. An entry that chose its own audience or lifetime would mint an assertion that verifies for a route it was never minted for |
| `principal` naming `"*"`, or a name with whitespace in it      | `"*"` is "minimal claims" quietly turned into the caller's whole JWT, and a name with a space in it is a name no upstream can look up |
| `{}`                                                         | `ROUTE_TABLE={}` forwards nothing, and an operator would find out from 404s |

### A private upstream learns who is calling

A route entry may declare **which claims its upstream needs**, and gateway then
sends that upstream a short-lived signed assertion of the caller in a header of
its own, `X-Anywaye-Principal`:

```sh
ROUTE_TABLE='{"/v1/catalog/services":{"baseUrl":"http://catalog:8080",
                                     "principal":["sub","github_id"]},
              "/v1/catalog":{"baseUrl":"http://catalog:8080","public":true}}'
```

The upstream answers `POST /v1/catalog/services/…` having been handed a compact
JWS it can verify against gateway's published key. It did not get: the caller's
`Authorization` (never — that would make gateway a confused deputy and a relay for
a token minted for a different audience), the caller's `Cookie`, or any claim the
entry did not declare.

Five rules, each of which is a refusal or a startup error rather than a default:

- **Never on a `public` entry.** That is what makes a route public. The
  combination refuses to boot *and* is refused again at the send site, because a
  security property that rests only on a validation in another file is one
  refactor from being decorative.
- **Not the caller's token.** gateway signs **its own** statement, over **its own**
  key. The caller's token was minted for a different audience and carries whatever
  the caller was given.
- **Bound to the upstream.** `aud` is that upstream's base URL origin, so a leaked
  assertion is worth nothing on any other upstream. `kid` is the RFC 7638
  thumbprint of the key unless an operator sets one, because two deployments both
  calling their key `gateway-1` is a key set in which an upstream verifies against
  the wrong deployment.
- **Short-lived.** Two minutes by default, and `ASSERTION_TTL_MS` is **refused
  above ten minutes** — a lifetime nobody may exceed is the property; a default is
  only a default.
- **Minimal, and declared.** Exactly the names in `principal`, no wildcard, and a
  name the caller's token does not carry is **omitted** rather than invented — so
  a publisher with no `github_id` reaches the upstream as *no publisher record*, which
  is the refusal, rather than as a token saying something untrue.

**It is off unless a deployment turns it on**, and that is what makes it safe to
add to a running gateway. Configure nothing and gateway forwards exactly the
headers it forwarded before:

| Variable                        | Default                  | Meaning                                                     |
| ------------------------------ | ------------------------ | ----------------------------------------------------------- |
| `ASSERTION_SIGNING_KEY_FILE`   | *unset — no assertions*  | Path to a **PKCS#8 PEM**. A missing or malformed file is a refusal to boot |
| `ASSERTION_SIGNING_KEY_ID`     | the key's thumbprint     | The `kid` an upstream selects the key by                    |
| `ASSERTION_ISSUER`             | `https://gateway.localhost` | Who minted it, which is the `iss` an upstream checks        |
| `ASSERTION_TTL_MS`             | `120000`, max `600000`   | How long an assertion is good for                           |

A **file path, not the PEM in a variable**, and the distinction is not tidiness: an
environment value appears in `docker inspect`, in `/proc/<pid>/environ` and in any
crash dump, and this README already refuses a base URL carrying a password for the
same reason. The public half is **not** published at `/.well-known/jwks.json` —
hand it to an upstream out of band, the way it already receives the `token`. See
[Not built yet](#not-built-yet) for why.

**What it still cannot do, which is the more useful half.** An upstream learns the
caller's `sub` and whatever else it declared — and nothing about *what that caller
is allowed to do*. The assertion says "this request came from `sub=…` on this
route, signed by this gateway, minutes ago"; authorising them is still the
upstream's own database. The verifying half of MD19's "both halves written" is
the upstream's, and until it reads the header the assertion is minted, verified
against a key set nobody has, and refused.

### The credential rule, which is the part that matters

**gateway attaches the credential. The caller's `Authorization` is never forwarded
to a service, and neither is their `Cookie`.**

If a caller could set an arbitrary `Authorization` and have it reach an upstream,
gateway would be a confused deputy: the caller authenticates *to gateway* and then
chooses who they are *downstream*. Every property "gateway is the only door" rests
on — that the credential a service sees is one gateway issued or verified — would
be gone, and an attacker would need no credential for the service at all, only a
valid one for the edge. `GET /auth/me` already holds this line for identity by
taking the **stored** token from the session; routed traffic is the same shape
pointed at a service.

It is enforced by an **allowlist** of what crosses: `content-type` and `accept`,
plus the table entry's own `token` when one is configured. A header this gateway
does not name cannot be a smuggling channel, which is a property a deny list
never has — a deny list has to have thought of `Authorization`, `Cookie`,
`X-Forwarded-For` and every header a future proxy invents.

A table entry with no `token` is sent **no** `Authorization` header at all,
which is a different thing from one this process invented.

**What this used to cost, and what it costs now.** Until the principal assertion
landed, an upstream could not tell which caller sent a request at all: the
per-service `token` is a service credential, not a delegation. It can now — on a
route that **declared** what it needs, and only there. See
[A private upstream learns who is calling](#a-private-upstream-learns-who-is-calling).

### Failures behind the edge are gateway's to translate

| From the service                       | To the caller                                             |
| -------------------------------------- | --------------------------------------------------------- |
| `2xx`                                  | relayed, status and body                                  |
| `4xx`                                  | relayed, status and body — a 401 that became a 200 would report a refusal as a success, and a 422 that became a 400 would drop the field errors a form turns into sentences |
| `5xx`, `3xx`, or a dead socket         | `503` and one fixed sentence                              |

The underlying reason — a host, a port, a stack trace, a `Location` — goes to the
log, which records the target, the status and the *shape* of the body and never
the body itself, because a dependency's error page is exactly where a credential
turns up. A 3xx is translated rather than followed or relayed: `fetch` follows
redirects by default, and the `Location` an internal service answers with is an
address that is not on the internet.

Coming back, only `content-type` is relayed. `set-cookie` is dropped and that is
not tidiness — a service answering `Set-Cookie: __Host-bff-session=…` would be
writing the browser's BFF session from behind the edge on an origin where the
`__Host-` prefix is honoured. The one header added rather than forwarded is
`cache-control: no-store`: proxied traffic is authenticated, and a response held
in a cache between here and the caller is an account's data at rest.

There are **no retries**. A retry multiplies load on a service that is already
failing, and the limiter counts one attempt, so a retry would make the
accounting describe traffic gateway never refused.

### What a routed path goes through

Everything a route does, in the order the app registers it: the API-key gate, the
`/v1/*` bearer gate, the limiter, then `/v1/me` for the one path gateway owns, then
the pass-through. So a routed request is **authenticated and rate limited**
without either of those knowing that routing exists — and an anonymous request to
a configured prefix that is not marked `public` is a `401` with no service
contacted.

**A prefix marked `public` skips the bearer gate and nothing else.** The API-key
gate is still above it, so a caller who presents a key is judged on the key
whether or not the route is open; and the limiter is still below it, so anonymous
traffic is still counted. See [A route can declare itself
public](#a-route-can-declare-itself-public).

Routed paths spend the `gateway-api` allowance, the same budget as the rest of
`/v1/`; a per-prefix allowance is not configurable yet because the limit table is
code and the prefixes are configuration, and that pairing is [Not built
yet](#not-built-yet).

The upstream path is **rebuilt**, never forwarded as received: each segment is
decoded, refused if it is `.`, `..`, empty or holds a separator, and re-encoded.
A traversal is therefore not filtered, it is not expressible — with the caveat
that the URL parser resolves `..` and `%2e%2e` *before* gateway sees the path, so a
`..` can only climb to another configured prefix or out of `/v1` and into a `404`.

## Auth

Two surfaces, two credentials, and they do not cross.

**API traffic** (`/v1/*`) is bearer JWTs only, verified locally against
identity's JWKS. `Authorization: Bearer <jwt>`; a cookie is not a credential
there.

**Browser traffic** (`/auth/*`) is the BFF: a `__Host-bff-session` cookie and
nothing else. identity's token never reaches the page. See
[BFF auth flow](#bff-auth-flow).

- **Algorithm: RS256, and nothing else.** The algorithm is gateway's decision, not
  the token's, and it is checked before any key is fetched — so an `alg: none` or
  HS256 token cannot make gateway call identity. core's conventions also allow
  ES256; see the DECISION NEEDED in [anywaye.yml](anywaye.yml).
- **Keys:** `{IDENTITY_ISSUER}/.well-known/jwks.json`. `IDENTITY_ISSUER` is the
  **issuer-only base URL** (e.g. `https://identity.localhost`); gateway appends the
  fixed well-known path itself. The path is not part of the variable, and a
  trailing slash is fine.
- **Caching:** the key set is held in memory for `IDENTITY_JWKS_TTL_MS`
  (default `300000`). A token naming a `kid` that is not in the cached set
  triggers **one** forced refresh per cache window and is then refused — enough
  to pick up a rotation, not enough to let a caller aim every request at
  identity. The budget is claimed **before** the fetch rather than when it
  completes, so a burst of simultaneous forged tokens naming an unknown `kid`
  buys one fetch and not one each; it is a per-window number rather than a flag,
  and a refresh that *fails* spends it too, so an unreachable identity is not an
  unlimited fetch allowance for anyone naming a `kid`. The TTL is also the
  revocation window: a key identity withdraws keeps verifying until the cache
  expires.
- **Claims checked:** `iss` (the issuer), `aud` (gateway's client id), `exp`,
  `nbf`, and a non-empty `sub`. `scope` is read when present as a
  space-separated string and split into a set; absent means no scopes, never all
  of them.
- **Rejections** — a bad signature, an expired token, a wrong `iss` or `aud`, an
  `nbf` in the future, a malformed token, or a `kid` identity does not publish
  is `401`. A token without the scope a route needs is `403`. Identity's key set
  being unreachable, unparseable, or slow is `503`, because that is the
  platform's outage and not the caller's credential.
- The reason a request was refused is fixed text chosen per case. The underlying
  error — a host, a port, a status code — goes to the log and never to an
  unauthenticated caller.

Handlers read the verified principal off the context, and a scope gate mounts
after the auth gate:

```ts
const jwt = createJwtVerifier({ issuer: "https://identity.localhost", audience: "gateway" });

app.use("/v1/*", jwt.requireJwt);
app.get("/v1/invoices", jwt.requireScope("billing.read"), (c) => c.json(c.get("principal")));
```

## BFF auth flow

A browser talks to gateway and to nothing else. It never sees identity's endpoints,
never holds identity's token, and never names its own session: it holds a session
id out of a cookie gateway minted, and gateway swaps that id for the token when a
request needs one. A token in a page is a token a cross-site script can read; a
session id in an `HttpOnly` cookie is not.

### Sign in

```
browser                    gateway                          identity
  |                          |                                |
  |-- POST /auth/login ----->|                                |
  |   Origin: console…       |                                |
  |   {email, password}      |                                |
  |                          |-- POST /v1/session ----------->|
  |                          |<-- 200 {token, expires_at} ----|
  |                          |                                |
  |                          | store: sessionId -> token      |
  |<-- 200 {expires_at} -----|                                |
  |    Set-Cookie: __Host-bff-session=<uuid>; Secure; HttpOnly;|
  |                 SameSite=Lax; Path=/                       |
```

The body carries no token. Echoing it would hand the page the long-lived
credential the `HttpOnly` cookie exists to keep away from it.

### Use the session

```
  |-- GET /auth/me ---------->|   cookie: __Host-bff-session=<uuid>
  |                          |   store: sessionId -> token
  |                          |-- GET /v1/me  (Bearer <token>) ->|
  |                          |<-- 200 {id, email} -------------|
  |<-- 200 {id, email} -------|   only {id, email} is returned
```

### Sign out

```
  |-- POST /auth/logout ----->|   cookie, same-origin headers
  |                          |   drop the store record, clear the cookie
  |                          |-- DELETE /v1/session (Bearer) -->|
  |                          |<-- 204 -------------------------|
  |<-- 204, Set-Cookie: __Host-bff-session=; Max-Age=0 ---------|
```

### The rules, and why each one is here

- **The cookie is `__Host-bff-session`, `Secure`, `HttpOnly`, `SameSite=Lax`,
  `Path=/`.** The `__Host-` prefix is a contract the browser enforces — Secure,
  `Path=/`, no `Domain` — which makes the cookie impossible for a subdomain or a
  plain-HTTP sibling origin to set or overwrite. That is the cookie-fixation
  vector a plain `session` cookie leaves open. `Lax` and not `Strict`, because a
  `Strict` cookie is not sent on the top-level navigation a user follows
  straight after signing in. The deletion repeats every attribute: a browser
  matches a cookie to delete on name, domain and path, and one mismatch leaves
  the original in place — the bug that makes "sign out" appear to do nothing.
- **The session id is `crypto.randomUUID()`, minted by gateway, never accepted from
  the caller.** Fixation needs an id the attacker knows in advance.
- **The store is a `SessionStore` — three methods — and the v0 implementation
  is a `Map`.** Expiry is the store's business, because a record the store knows
  is dead is not a record. Redis-backed sessions are the deploy packet; see
  [Not built yet](#not-built-yet).
- **Mutating `/auth/*` routes require a provably same-origin request.** Either
  `Sec-Fetch-Site: same-origin` — set by the user agent, not by the page — or an
  `Origin` whose host is the one the request was addressed to. `same-site` is
  refused because a `Lax` cookie *is* sent to a sibling subdomain, so a subdomain
  that can post to its parent has something to spend. A request with neither
  header is refused: every browser sends one, and a client that sends neither has
  no ambient credential to abuse but is also not *provably* same-origin. `curl`
  and the test suite state their origin. `GET /auth/me` is not gated — reading
  needs no CSRF defence, and putting the gate on the `/auth/*` prefix would
  demand an `Origin` header from it.
- **The origin is compared by host, not by scheme.** A TLS-terminating proxy
  rewrites the scheme gateway sees while the browser's header still says `https`,
  and comparing it would 403 every real browser. The host is the one the browser
  addressed the request to, and a cross-site requester cannot choose it.
- **Only the statuses identity documents for a route are mapped.** A `200` to
  `POST /v1/users`, or a `423` on a login identity did not lock, is a `503` rather
  than a guess: a guess here is how a lockout turns into a `401` and a retry loop
  the caller owns. A `422` keeps core's `errors[]`, because a sign-up form
  renders it. A `423` keeps its `Retry-After`.
- **A request body is capped at 4 KiB, at the reader.** `request.text()` is the
  whole body in memory, so an unauthenticated caller would otherwise choose how
  much of the edge one request holds. A `Content-Length` over the cap is refused
  from the header alone; a body that only *becomes* too large is refused at the
  chunk that crosses it, and the stream is cancelled rather than drained. 4 KiB is
  identity's own cap, so nothing is lost by refusing it here.
- **A login or a register that is refused sets no cookie.** And a login whose
  token, expiry or `expires_at` is missing, unparseable, or already in the past
  is a `503` with nothing stored: the alternative is a cookie the store will
  refuse on the very next request, which is a login that reports success and then
  signs the user straight out.
- **An identity `401` on `GET /auth/me` drops the store record.** Sign-out
  everywhere has to take effect at once, not at the token's `exp`. An identity
  *outage* does not drop it: that is not a revocation, and treating it as one
  would sign every user out whenever identity hiccups.
- **Logout clears locally first and then asks identity to revoke.** Failing to
  sign a browser out is worse than a token that outlives its revocation until
  `exp`, so the local session always goes; a `503` is the caller's evidence that
  the remote one may not have. A `401` or `404` from identity is a `204` — a
  token it has already forgotten is the end state that was asked for — as is a
  cookie the store has lost, which is what a restart leaves behind.
- **One call to identity is bounded.** The signal cancels a real fetch and a race
  bounds the handler if the fetch ignores it: the difference between a request
  that fails and a process that stops answering.
- **`/auth/*` is rate limited like any other traffic**, including the requests the
  origin gate refuses, because a cross-site POST that costs a request to reject
  is a cross-site POST worth rejecting.
- **identity is a readiness dependency.** `runtimeOptions` registers the probe,
  so a configured `/readyz` reports `{"deps":{"identity":"unavailable"}}` when the
  auth surface cannot work.

**No new dependency:** the cookie attributes come from `hono/cookie`, which is
part of `hono`.

```sh
# The flow, by hand. Every mutating call needs to state its origin.
curl -i -X POST localhost:8080/auth/login -H 'origin: https://api.anywaye.com' \
  -H 'content-type: application/json' -d '{"email":"ada@anywaye.com","password":"…"}'

curl -i localhost:8080/auth/me --cookie '__Host-bff-session=<the uuid from Set-Cookie>'
```

## Rate limiting

The limiter is a **sliding window** (GCRA) counting in **one atomic step** behind
a `RateLimitStore` trait with two implementations. Three properties matter and
each has a test that would fail without it.

### Which bucket a request belongs to

The key is derived in one order, and nothing a caller chose is ever in it.

| Order | Bucket key      | Comes from                                                       | Why it is safe                                                                  |
| ----- | --------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| 1     | `account:<id>`  | the account claim of a **verified** JWT, or the account a key names | Only set by the JWT verifier or the API-key gate, after verification.             |
| 2     | `apikey:<id>`   | the id of a key the store looked up                              | An id, never the secret. Two keys are two buckets even from one address.          |
| 3     | `ip:<address>`  | the client address                                                | Only when the deployment says how much of `X-Forwarded-For` to believe.           |
| 4     | `ip:unknown`    | nothing could be established                                      | A named unknown, not a blank key. Groups more callers than necessary, trusts none. |

- **Never a header value.** `X-Account-Id` is chosen by the caller, and a limiter
  keyed on it is not a limiter — it is a way to mint a fresh allowance per
  request. There is no configuration that makes this true instead.
- **Never an unverified token.** The limiter is mounted *after* the auth gates, so
  a request it refuses has no identity to key on. A token that fails verification
  is answered `401` and counted against nothing; the cost of that ordering is that
  a credential-garbage flood is not counted either, which is affordable because a
  rejected token costs no key fetch (the algorithm is read off the header first).
- **The account beats the key.** A caller holding both a token and a key for the
  same account spends one allowance, so a second credential is not a way to double
  your rate. A browser session is not an API caller: `/auth/*` authenticates with
  a cookie and sets no principal, so its traffic is keyed by address and a script
  holding a key can never spend a person's browser budget.
- **`X-Forwarded-For` is read from the right, and an entry that is not an address
  is refused.** `TRUSTED_PROXIES=n` means *n* proxies append to the chain, and the
  address is read at that hop counting from the end; everything to the left of it
  is something the caller wrote. With `TRUSTED_PROXIES=0` the header is not read
  at all. A chain shorter than the trusted run falls back to the socket peer,
  because a bucket that groups too many callers is the direction to be wrong in.
  Each entry is then **parsed** with `isIP` (IPv4 or IPv6, `node:net`, no
  dependency) rather than pattern-matched for characters that are safe in a Redis
  key. That distinction is the whole defence: `[0-9a-f:.%]+` also accepts
  `deadbeef`, `cafe` and `999.1.1.1`, and each of those became a bucket of its
  own, so a caller who could place an entry at the trusted hop minted an
  allowance per request with a string that was never an address. The same is true
  of refusing everything — that merges every client behind one proxy into one
  bucket — so both directions are pinned by tests in `limitKey.test.ts` and
  `rateLimit.test.ts`.
- **The counter key is a digest.** `rateLimitKey` produces whatever the verified
  identity contains — an `account_id` claim is whatever identity chose, an IPv6
  address can carry a `%zone` — and a bucket name becomes a Redis key. The
  identity is therefore hashed into the key, which makes an unsafe key impossible
  by construction rather than by a charset somebody remembers, and means a
  `KEYS gateway:rl:*` scan does not yield a list of the accounts hitting the edge.

### Why sliding, and why one step

A fixed window hands out `limit` per aligned bucket of time, so `limit` requests
one millisecond before the edge plus `limit` one millisecond after it is 2× the
allowance inside two milliseconds. GCRA spends the allowance continuously instead:
a caller is thought of as owing `tat - now` of time, each request adds
`windowMs / limit` of debt, and time passing repays it a piece at a time. The
boundary case is written out in `rateLimitStore.test.ts` — five requests 1 ms
before the edge and five 1 ms after it, and the second five are all refused.

Counting and reading are **one call** because a read-then-write limiter admits N×
the limit under a burst: every replica reads "4 used, limit 5" and all five write
"5 used". The burst tests fire 200 concurrent requests at a limit of 50 and assert
exactly 50 admitted and 150 refused, through the in-memory store and through the
Redis path, and `rateLimitParity.test.ts` runs one behaviour table through both
implementations and requires byte-identical transcripts.

### What a client is told

There is **no RFC for these fields yet**. The citation is the IETF HTTPAPI working
group's Standards Track draft,
[`draft-ietf-httpapi-ratelimit-headers-11`](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/)
(Polli, Martinez Ruiz, Miller; 23 May 2026), which builds on **RFC 9651**
(Structured Field Values for HTTP). The brief cited RFC 9331; that is L4S/ECN and
has nothing to do with rate limiting.

```
RateLimit-Policy: "gateway-api";q=600;w=60     # §3: the policy. q = quota, w = window seconds
RateLimit: "gateway-api";r=598;t=44            # §4: r = available, t = effective window
RateLimit-Limit: 600                          # the trio the draft dropped in -08,
RateLimit-Remaining: 598                      # which deployed clients and proxies
RateLimit-Reset: 44                           # still parse. Seconds, counting down.
X-RateLimit-Limit: 600                        # this repository's own fields, which
X-RateLimit-Remaining: 598                    # predates the draft. X-RateLimit-Reset
X-RateLimit-Reset: 1784557432104              # is an absolute epoch instant.
Retry-After: 44                               # on a 429 only, in whole seconds
```

`t` is the **effective window** — the seconds within which the advertised quota
may be used (§4.1.2) — so it counts down; the draft's own examples move it (`r=60;
t=58` two seconds into a hundred-a-minute policy). `Retry-After` on a 429 is the
instant *that* request would next be admitted, never zero, because `Retry-After:
0` is an instruction to come straight back into a bucket that cannot open for
another few hundred milliseconds. §7 makes `Retry-After` take precedence when both
are present, which is the order they are meant to be read in.

A 429 is core's error envelope like every other rejection:

```json
{ "type": "https://docs.anywaye.com/errors/rate_limited", "title": "Too many requests",
  "status": 429, "detail": "too many requests for this window",
  "instance": "/v1/me", "code": "rate_limited", "trace_id": "…" }
```

### Per-route allowances

A gateway that gives one number to every route cannot be strict where strictness
is what stops an attack and generous where generosity is what a client needs.

| Policy                | Limit   | Window | Claimed by                        |
| --------------------- | ------- | ------ | --------------------------------- |
| `gateway-api`           | 600     | 1 min  | `/v1/*` and anything unclaimed     |
| `gateway-auth`          | 60      | 1 min  | any other `/auth/` route           |
| `gateway-auth-login`    | 10      | 1 min  | `POST /auth/login`                 |
| `gateway-auth-register` | 5       | 1 min  | `POST /auth/register`              |
| `gateway-auth-logout`   | 30      | 1 min  | `POST /auth/logout`                |
| `gateway-api-keys`      | 60      | 1 min  | `/v1/api-keys`                     |

Longest matching prefix wins, on a path-segment boundary, so `/v1/` never claims
`/v1alpha/`. The **policy name is the unit of accounting**, not the route: it is
half the counter key, so `/auth/login` and `/auth/register` are separate budgets
and a caller brute-forcing logins cannot lock out every legitimate sign-up from
that address. The numbers are a starting point, not a measurement — nothing in
this repository has watched a real caller. `RATE_LIMIT_REQUESTS` and
`RATE_LIMIT_WINDOW_MS` override the general allowance only; the auth-adjacent
entries are code in v0, because a table that is half environment and half code is
a table where lowering `default` is mistaken for having lowered the login limit.

### Where the counters live

| `REDIS_URL` | Store             | Shared across replicas | Survives restart |
| ----------- | ----------------- | ---------------------- | ---------------- |
| unset       | in-memory, per process | **no**           | no               |
| set         | Redis, one GCRA Lua script | yes              | yes              |

**The in-memory store is single-instance only, and that is not a caveat — it is a
different limit.** A caller gets `limit` per window from *each* replica, so N
replicas is an N× allowance, and every bucket is lost on restart. Set `REDIS_URL`
for anything with more than one replica; the URL is parsed at startup so a typo is
a startup error, and the connection is opened on first use so a Redis that is
*down* is not a refusal to boot.

**A store that cannot answer fails OPEN**, and the cost is named rather than
hidden: for as long as the counter store is unreachable, gateway applies no limit at
all. Failing closed would hand a Redis outage to every caller as a `429`, which is
the same class of mistake as restarting the process on a dependency blip and much
harder to notice. The `RateLimit-*` headers are left off rather than guessed at —
a client told `RateLimit-Limit: 600` and then never refused is worse off than one
told nothing — and Redis is a registered readiness dependency, so `/readyz` says
`{"deps":{"identity":"ok","redis":"unavailable"}}`.

**The Lua script is executed, in CI.** The default suite drives the Redis path
through a line-for-line transcription of the script (`rateLimitRedis.test.ts`), and
the RESP2 encoder and parser are covered as pure functions — so `bin/prime` needs
no server and no network. A second tier,
`src/middleware/rateLimitRedisLive.test.ts`, runs the same script against a real
`redis-server`; it is gated on `GATEWAY_REDIS_URL`, and the `redis` job in
`.github/workflows/ci.yml` sets it with `GATEWAY_REDIS_REQUIRED=true` so a run
cannot pass by quietly skipping it. `TODO(guard-06)` in
`src/middleware/rateLimitRedis.ts` — run it in the *deploy* pipeline — is still
open; CI proves the script, not that a given deployment sets `REDIS_URL`.

## Errors

Auth failures use **core's error envelope** — RFC 9457 `problem+json` with
anywaye's extensions, as fixed in `core/docs/openapi-conventions.md`:
`type`, `title`, `status`, `detail`, `instance`, `code` and a `trace_id` that
matches the `X-Trace-Id` response header. `code` is one of core's reserved codes
where one exists — `unauthorized`, `forbidden`, `unavailable`, `conflict`,
`validation_failed` — plus `invalid_json` (400), `account_locked` (423) and
`payload_too_large` (413), which are the slugs identity already answers with and
which core does not name. One vocabulary across the platform beats a
gateway-private synonym for the same failure; recorded as a DECISION NEEDED in
[anywaye.yml](anywaye.yml). `errors[]` appears on a `422` and nowhere else, as core
scopes it.

The `/auth` routes map each identity refusal onto that envelope: a `401` login is
`401`, a `422` registration keeps its `errors[]`, a `423` keeps its
`Retry-After`, and a `409` is `409`. The `detail` is always a fixed string per
case, and never identity's own body — it can carry a field name, a host or a
reason that means nothing outside identity.

> **DECISION NEEDED (gateway).** The rest of the surface still answers
> `{ "error": …, "message": … }` with `application/json` — the `404` and the
> `500`. Two error shapes in one gateway is a wart, and core says no service
> invents its own error body. The `429` moved onto the envelope with the rate
> limiter that produces it; what is left is the `404` and the `500`, and moving
> them means touching every response, and the envelope's `trace_id` has to match an
> `X-Trace-Id` that exists on *every* response, which is a trace-propagation
> middleware that does not exist yet. Requested: a `gateway-0N` that adds trace-id
> propagation and moves `404`/`500` onto the same envelope in one go. Until then,
> read the `Content-Type` to tell the two apart.

The shape is declared once, as `components.schemas.Problem` in
[`openapi/v1.yaml`](openapi/v1.yaml), and every error response in that document
references it — so a client generated from the document gets the envelope rather
than a copy of it, and this section and the document cannot describe two
different things without the reader noticing one of them is out of date. That
document's `Problem.code` enum is the list above and the two extra slugs
`anywaye.yml` records; it deliberately does **not** list `not_found` or
`internal`, because gateway produces neither.

## Configuration

`createApp` takes its configuration as an argument and reads nothing from the
environment, so a test can build two differently configured apps in one process.
`runtimeOptions` is the only place the environment is read, and it is what the
`Bun.serve` bootstrap passes in.

| Variable                 | Default                     | Meaning                                                            |
| ------------------------ | --------------------------- | ------------------------------------------------------------------ |
| `PORT`                   | `8080`                      | Listen port.                                                        |
| `IDENTITY_ISSUER`        | `https://identity.localhost` | Issuer-only base URL. The `/.well-known/jwks.json` path is appended by gateway, not written here. Also the expected `iss`. |
| `IDENTITY_JWKS_URL`      | derived from the issuer     | Full key-set URL, for a key set served somewhere other than the issuer's own well-known path. |
| `IDENTITY_JWKS_TTL_MS`   | `300000`                    | How long a fetched key set is reused, in milliseconds.              |
| `GATEWAY_CLIENT_ID`        | `gateway`                     | The `aud` gateway accepts — gateway's own client id.                   |
| `IDENTITY_URL`           | `http://localhost:8080`     | identity's base URL for the `/auth` calls: where a session is *requested*, as against `IDENTITY_ISSUER`, which is where tokens are *verified*. http(s), no path. **The browser surface needs this AND `REDIS_URL`** — one without the other serves no `/auth/*` route, because a per-process session store is the shape that would sign a browser out on the next restart. |
| `CORS_ALLOW_ORIGINS`     | unset (no CORS)             | Comma-separated **exact** browser origins allowed to call `/v1/*`, e.g. `https://app.example.com,https://console.example.com`. Operator-owned per deployment: list the registered client origins this gateway serves. `https://host[:port]` only, plus plain `http` on loopback for local development; no wildcards, paths, queries or fragments, and a malformed value refuses boot. Empty emits **no** CORS headers at all. Bearer-token traffic only — no `Access-Control-Allow-Credentials`; `/auth/*`, `/healthz` and `/readyz` are untouched. |
| `RATE_LIMIT_REQUESTS`    | `600`                       | Requests per window on the general allowance. Integer ≥ 1; `0` is a startup error, not "unlimited". |
| `RATE_LIMIT_WINDOW_MS`   | `60000`                     | Length of that window in milliseconds. Integer ≥ 1. |
| `TRUSTED_PROXIES`        | `0`                         | How many proxies append to `X-Forwarded-For`, and therefore how much of it is believed. `0` believes none of it and keys on the socket peer. |
| `REDIS_URL`              | unset                       | `redis://` or `rediss://` — host and port, no path. A userinfo authenticates on connect: `redis://:password@host` sends `AUTH <password>`, `redis://user:password@host` sends `AUTH <user> <password>`; no userinfo sends no AUTH. Set it and the counters are shared by every replica and survive a restart, **and browser sessions live here too**. Unset and they are this process's memory, and no browser surface is served. |
| `REDIS_PREFIX`           | `gateway:rl`                  | Sub-namespace inside gateway's own, so two gateways or two environments sharing one Redis do not read each other's buckets. |
| `ROUTE_TABLE`            | unset                       | One JSON object of path prefix → `{baseUrl, token?, public?, principal?}`: where each prefix goes, whether it is caller-anonymous, and which of the caller's claims the upstream is declared to need. Unset and gateway forwards nothing. Every prefix must be under `/v1/`, and every value in it is validated at startup — see [Routing](#routing). |
| `ASSERTION_SIGNING_KEY_FILE` | unset                    | Path to a PKCS#8 RSA PEM. Unset means **no assertion is minted on any route**, which is the default and the reason the feature cannot change a deployment that has not asked for it. A **path**, never the PEM itself: a private key in an environment value turns up in `docker inspect`, in `/proc/<pid>/environ` and in any crash dump. |
| `ASSERTION_SIGNING_KEY_ID` | the key's RFC 7638 thumbprint | The `kid` upstreams select the key by. A thumbprint cannot collide between two deployments the way an invented `gateway-1` can; an explicit id is accepted for a key set published by hand, and the trade is that a hand-published id is one gateway cannot check. |
| `ASSERTION_ISSUER`       | `https://gateway.localhost` | Who minted the assertion. An origin with no path — an upstream verifies it to learn which gateway signed, so it names the gateway rather than a route on it. |
| `ASSERTION_TTL_MS`       | `120000`                    | How long an assertion is good for, in milliseconds. Refused **above `600000`**, and the ceiling is the property: a lifetime nobody may exceed cannot be configured into something that is no longer short-lived. |

`IDENTITY_URL` is a second variable for one service on purpose. The issuer is an
https origin in every environment, including the compose stack; the address gateway
*dials* is a service name, and inside a container `localhost` is gateway itself. So
`docker-compose.yml` sets it explicitly rather than relying on the default.

An empty or whitespace-only variable counts as unset, which is what
`IDENTITY_ISSUER=` in a compose file should mean. A malformed value is a startup
error, never a silent default: `IDENTITY_JWKS_TTL_MS=0` or `=soon` refuses to
boot rather than quietly fetching identity on every request.

`REDIS_URL` is validated at startup and connected lazily. The split is
deliberate: `REDIS_URL=redis//redis` is a mistake worth refusing to boot over,
while a Redis that is *down* is somebody else's outage, and a gateway that will
not start without its counter store has turned it into its own.

`ROUTE_TABLE` is validated at startup and never connected: there is nothing to
connect to, because a table is a value. It is refused on every malformed shape
listed in [Routing](#routing), which is the same rule for the same reason —
`ROUTE_TABLE={"/v1/p*":"http://catalog"}` is a routing decision that would never
fire, and a gateway that started anyway would answer 404 for it forever.

`CORS_ALLOW_ORIGINS` is likewise validated at startup and matched exactly on
request. An allowed origin gets `Access-Control-Allow-Origin` and `Vary: Origin`
on *every* `/v1/*` answer — including the 401, 404, 429 and 503 problem
documents — and a browser's preflight (`OPTIONS` with `Origin` and
`Access-Control-Request-Method`) is answered at the edge with 204, the allowed
methods, `authorization, content-type, accept` and a 600-second max-age, with
no token, counter or upstream call in the way. A disallowed origin gets no CORS
headers on an actual answer, and its preflight is refused with the problem
envelope's 403. No `Origin` at all means gateway behaves exactly as before:
native and desktop clients never see a CORS header. The gate wraps `/v1/*`
only; `/auth/*` stays same-origin and the two probes stay untouched. The
TypeScript reference has no CORS surface, so the default of an empty allowlist
also keeps the equivalence scenarios byte-identical.

**Which of these the Go service reads.** All but one, plus one. `RuntimeOptions`
reads sixteen variables. Of the reference's sixteen, the one it does not read is
`REDIS_PREFIX` — a key prefix the reference takes from the environment and Go
hard-codes empty, because the reference's own value is a compile-time constant
that `runtimeOptions` merely forwards (`runtime.go:480-482` says so, and says why
an empty prefix is the deliberate choice rather than a missing one). Go's
sixteenth is `CORS_ALLOW_ORIGINS`, which the TypeScript reference never reads:
browser CORS on `/v1/*` is operator-owned configuration of the shipped Go
gateway, not part of the reference's contract. The Go service therefore *does*
read `IDENTITY_ISSUER`, and setting it in a compose file now configures a
verifier rather than a `404`.
`TestTheRuntimeReaderReadsExactlyTheseVariables` reads `runtime.go`'s own source and
holds the list as an **exhaustive set**, so an unexpected variable and a variable
that stopped being read are both failures. (It was `…ReadsNoOtherVariable`, which
asserted the opposite for the first two packets that grew the reader.)

## Why Hono and Bun

**Hono** because it is Web-standard `Request`/`Response` with no Node callback
API to unwrap, so the same handlers, the same tests, and the same middleware run
unchanged on Bun, on workers, and on whatever runtime a service outgrows; and it
is small enough to read in one sitting, which matters for the component every
request passes through.

**Bun** because it runs TypeScript directly — the gateway ships no build step,
so there is no compile artifact that can disagree with the source that was
reviewed — and because `bun test` gives the table-driven, fake-timer tests this
service needs with no test-runner dependency to adopt or to keep patched.

**jose** because verifying a signature against a published key set is the one
place in this repository where hand-rolling would be unforgivable: RSA
verification, the algorithm-confusion attacks, and the key-set parsing are
security-critical code that has to be right the first time and audited by people
who are not us. `jose` is the JOSE implementation the JavaScript ecosystem
audits, it is Web-standard `crypto` rather than a native module, and it is a
dependency with no transitive tree. Everything else in this service is a
framework choice; this one is a correctness choice.

## Running it

```sh
bin/prime                        # the gate: frozen install, typecheck, bun test, then bin/prime-go
bin/prime-go                     # the Go tier alone
bin/prime --no-go                # everything but the Go tier, and it says so
bun run src/index.ts             # http://localhost:8080 — the TypeScript reference
go run ./cmd/gateway             # http://localhost:8080 — the Go rewrite, 15 variables
curl localhost:8080/healthz
curl localhost:8080/v1/me        # 401 on both: no bearer token. The Go gate is ported,
                                 # so this is a refusal and not a missing route.
curl localhost:8080/readyz       # {"deps":{"identity":"unavailable"}} from both; plus
                                 # "redis" from Go when REDIS_URL is set
```

Point it at a real identity to get past either refusal:

```sh
IDENTITY_ISSUER=https://identity.localhost \
IDENTITY_URL=http://identity.localhost:8080 \
  bun run src/index.ts
```

With Docker, gateway's compose file is an OVERRIDE and not a stack of its own — the
Postgres cluster, NATS, Redis, the OTel collector and the four observability
backends all come from kit, at the commit named in `kit.ref`:

```sh
git clone https://github.com/anywaye/kit.git /tmp/kit    # at the ref in kit.ref
KIT_COMPOSE_DIR=/tmp/kit/templates/compose \
docker compose --project-directory . \
  -f /tmp/kit/templates/compose/docker-compose.yml \
  -f ./docker-compose.yml up -d --wait
curl localhost:8080/healthz
```

`KIT_COMPOSE_DIR` is not optional and omitting it is silent: compose resolves a
relative path against the project directory, so without it the Postgres init
script resolves to a directory in this repository that does not exist, Docker
creates it empty, and the cluster comes up healthy having provisioned nothing.
`docker-compose.yml` carries the whole argument. `bin/dev` is the one-word form
of it — kit's `templates/bin/dev.sh` at the ref `kit.ref` names, which fetches
the stack, writes `.env` from the fetched template, and then runs the command
above — and `kit.ref` is what this repository declares about kit.

`mise.toml` pins the toolchain. If you use mise, run this once per clone
**before** the gates:

```sh
mise trust && mise install
```

`mise trust` is not optional housekeeping: mise refuses to read a config file it
has not been told to trust, and `bun run typecheck` reaches `node` (to launch
`tsc`), so an untrusted `mise.toml` fails the typecheck gate even though nothing
in this repository is wrong. Without mise, install Bun 1.3.x, Node 22 and Go
1.26.1 yourself and everything below works unchanged. Go is pinned to the same
1.26.1 `pantry` and `identity` name, and `bin/prime-go` asserts `mise.toml`
against `go.mod`'s own `go` directive before it runs anything — three files state
that number and nothing makes the go command enforce any of them.

## Deploying it

gateway's deploy artifact is a **Helm chart**, `charts/gateway/`, pulled by an
Argo `Application` — and there is exactly one: kit's,
`templates/substrate/manifests/applications/gateway.yaml` (source
`oci://ghcr.io/anywaye/charts`, chart `gateway`, targetRevision `0.1.0`,
destination namespace `gateway`, `CreateNamespace=true`). On the launch
substrate (k3s + Traefik + cert-manager + ArgoCD, per `anywaye/notes/deployment.md`) that is
the only deploy path: the chart is pulled by Argo, or it does not run. It is
not a second deploy path and not a Kamal config — a split brain beside Argo
is the one thing `anywaye/notes/deployment.md` forbids.

**A push to master publishes both artifacts.** `.github/workflows/publish.yml`
— kit's caller template, copied with one change (`chart-dir: charts/gateway/`;
gateway's chart is not at the template's default `chart/`) — calls kit's
composed `publish.reusable.yml`: the image lands at
`ghcr.io/anywaye/gateway:sha-<full 40 chars>` (plus `<branch>`, plus `latest` on
the default branch) and the chart at
`oci://ghcr.io/anywaye/charts/gateway:<chart version>`. The chart's
`image.repository` is that same path (`ghcr.io/anywaye/gateway`) — a repository
with no registry host is resolved by containerd against Docker Hub, which is
where a pod once sat in a permanent image-pull failure — and `bin/prime` derives
the published path from `go.mod` and fails if the two stop agreeing. The chart's
`version`
**is** that tag — `chart.reusable.yml` reads it from `Chart.yaml` and never
takes it as an input — so it is the tag the substrate's `Application` must
match: a service that bumps the version without the substrate bumping its
`targetRevision` (or the reverse) is a service that never deploys, and Argo
reports no error. The loop is proved in `bin/prime`, which fails without the
caller and fails again if the caller stops calling the composition, drops
`packages: write`, drops `push: true`, or points at the wrong directory.

This repository committed a second `Application` at
`deploy/argocd/gateway-application.yaml` until packet `gateway-w87` deleted it.
It had the same `metadata.name` and `namespace` as kit's, a **git** source
(`https://github.com/anywaye/gateway.git`, `path: charts/gateway`,
`targetRevision: master`) where the OCI design requires a chart repository
with a read-only pull secret, and a destination namespace (`anywaye`) no
service uses. Two `Application`s of one name in one namespace fight, and the
later `kubectl apply` wins — a deploy whose target depends on apply order is
not a deploy. `anywaye/notes/deployment.md`, "Who owns the `Application`": the substrate
owns it, one per service, and **a service repository commits none**.

The chart is hand-written as the reference `any gen chart` (packet L10) must
reproduce: every value that belongs in a manifest is in `values.yaml`, and
nothing in the templates is a hand-typed constant a generator could not emit.
The readiness probe is `/readyz` — the real, dependency-aware probe — and
`REDIS_URL` is a required `secretKeyRef`, so a deployment cannot forget Redis:
no secret, no pod. The full argument, and the table of manifest fields the
generator must read, is in [CHANGELOG.md](CHANGELOG.md).

The chart serves one or many public hostnames without naming any of them:
`ingress.host`/`hostname` stay as the single-host setting, and a non-empty
`ingress.hosts` list renders one Ingress per host — each with its own
cert-manager TLS secret. Which hostnames gateway owns is an operator's values
decision, not a chart edit; see [chart/README.md](chart/README.md) for the
values shapes and the secret-naming rule. `./bin/chart-test` renders both the
legacy and the multi-host forms and runs `helm lint`.

## CI

`.github/workflows/ci.yml` calls kit's reusable workflow and adds four jobs of
its own:

```yaml
uses: anywaye/kit/.github/workflows/ci.reusable.yml@master
with:
  language: bun
  working-dir: .
  versions: '{"bun":"1.3.12"}'
```

| Job          | What it is                                                        | Why kit cannot own it |
| ------------ | ----------------------------------------------------------------- | --------------------- |
| `ci`         | kit's `bun` job: frozen install, typecheck, test                   | — it *is* the shared half |
| `prime`      | runs `bin/prime` itself — which ends in `bin/prime-go`, so the Go tier runs here — then `git diff --exit-code` on `bun.lock`, `go.mod` and `go.sum`, then reads the equivalence comparison count and fails under 72 | the gate is gateway's command, and the lockfile checks need an install to have run |
| `redis`      | the live Redis tier, against a real `redis:7.4.1-alpine`            | gateway's counter store is gateway's dependency |
| `manifest`   | `anywaye.yml` against core's fetched manifest schema                 | it reaches into `anywaye/core` |
| `image`      | hadolint, `docker build --target test`, the test files it ran, `docker compose build` | kit's lint tier does not cover Dockerfiles |

### The image runs the same tests you do

`docker build --target test` is a gate, and a gate that runs a subset is a claim
rather than a check. It used to: the test stage copied `src`, `test` and
`openapi`, and `pins.test.ts` sits at the repository root, so the image ran **392
tests across 15 files** where a host run ran **399 across 16**. The seven missing
were the test asserting that the Bun pin in `package.json`, `mise.toml`, the
Dockerfile and compose all say the same number — the check that would have noticed
the image disagreeing with the repository was the one test the image did not run.
The build was green.

A test file the image does not have does not fail, it is simply not executed, so
nothing in the build output says so. Two checks close that, and they close
different halves of it:

| Where | What it reads | What it catches |
| ----- | ------------- | --------------- |
| `test/dockerStage.test.ts`, in the suite | the Dockerfile's `COPY` list | a test file the image never asked for |
| the `image` job in CI | the built image | a `.dockerignore` rule dropping a directory out of a `COPY src ./src` |

The first runs everywhere the suite runs — `bin/prime`, kit's workflow, the image
— so a new test file fails the local gate until the list names it. `COPY . .`
would make it vacuous (a whole-context copy is always a superset) and would put the
doubles in `test/` one careless edit from the runtime stage, so the list stays
explicit. The second exists because the first reads the Dockerfile and so is blind
to `.dockerignore`: buildkit copies the rest of an excluded directory and the
build stays green. The suite emits every test file it discovered, and CI diffs
that set against `find`.

It compares **file counts, not test counts**, on purpose. The live Redis tier
skips in-image by design, so the pass count legitimately differs from a host run
with Redis; the file count cannot.

**The live tier, and why it is a separate job.** `bin/prime` needs no server: it
drives the Redis path through a JavaScript transcription of GCRA_LUA.
`src/middleware/rateLimitRedisLive.test.ts` runs the actual script against a real
`redis-server`, and it is environment-gated, so without the `redis` job it skips
and the run is green without having run it. The job sets `GATEWAY_REDIS_REQUIRED`,
which turns "no Redis" from a skip into a failure, and a second step parses the
summary and fails on `0 pass` or any skip — `bun test` exits 0 on a fully skipped
file, so a green step is not by itself evidence that the tier ran.

To run it locally:

```sh
docker run -d --rm -p 6379:6379 redis:7.4.1-alpine
GATEWAY_REDIS_URL=redis://127.0.0.1:6379 GATEWAY_REDIS_REQUIRED=true \
  bun test src/middleware/rateLimitRedisLive.test.ts
```

**The equivalence tier cannot skip in CI.** `internal/equivalence` needs `bun` to
stand the TypeScript reference up, so it skips on a machine without one — and a
skip nobody can see is a green run that verified nothing, which this repository
has been bitten by twice. The workflow sets `GATEWAY_EQUIVALENCE_REQUIRED=1`, the
same mechanism the `redis` job uses with `GATEWAY_REDIS_REQUIRED`, and a step
after it reads the comparison count out of `bin/prime-go`'s own output and fails
under 72. `gate.yml` deliberately carries **no** floor on that number: it is only
printed on a run that found `bun`, so a `minimum` on it would turn every
developer's machine without bun into a red gate. A floor on something a legitimate
environment cannot print is not a floor.

**That floor is also very low, and the workflow is not mine to edit.** A run on
this tree prints `51 cases across 13 scenarios = 912 comparisons`, so 72 is under
8% of the work it is a floor on: a hand-written case list that lost nine tenths of
itself would pass it. It was correct when the tier ran three scenarios and was
raised as packets landed, and it stopped being raised. The derived half of the
list is protected independently — the cases are read out of the generated
registrations — so the exposure is the hand-written remainder. Recorded as a
finding in `HANDOFF-docs-corrections-01` §1.3; it is a one-line change in
`.github/workflows/ci.yml`, which a live worker owns.

**There is no `prime-go` CI job, and that is deliberate.** Two jobs running two
tiers would be the gate existing twice, and the two could disagree about what
"the Go tier is green" means. `setup-go` uses `go-version-file: go.mod` rather
than a literal version, so the Go pin has two copies and one of them is checked
by `bin/prime-go` at startup.

**The pin.** Bun 1.3.12 is stated in `package.json` (`packageManager`),
`mise.toml`, the Dockerfile's `ARG BUN_VERSION`, compose's build arg and this
workflow's `versions` input. `pins.test.ts` asserts all of them agree, so a bump
in one fails the gate instead of quietly testing one runtime and shipping another.
`engines.bun` is deliberately a floor (`>=1.3.0`), not a pin. Go 1.26.1 is stated
in `mise.toml`, `go.mod` and the `Dockerfile`'s `ARG GO_VERSION`, and
`bin/prime-go` asserts the first two against each other before it runs anything.

## The Go rewrite

`gateway` is being rewritten in Go: `net/http` + `chi`, with `oapi-codegen`
generating the server from `openapi/v1.yaml` — the contract is the framework. The
framework choice and the reasoning are in `MVP-SCOPE.md`; this section is the
state of the work, kept here because a reader who finds a Go binary and a
TypeScript one in one repository deserves to be told which is which before they
read either.

### Why side by side, and for how long

The TypeScript implementation is the **reference**, not the thing being
discarded: it has the documented HTTP contract, a 580-test suite, and a security
core whose behaviour is reasoned about line by line in its own comments. So the
Go service lands **next to** `src/`, and `src/` is deleted in a later packet —
once equivalence has been proven rather than asserted.

That is not tidiness. A port and a deletion in one commit produce a diff where
nobody can tell a porting bug from a mechanical edit, which is precisely the
review this rewrite most needs. So the two coexist, the gate runs both, and the
equivalence check stands them up side by side on every run.

### What is Go today

**A Go gateway started by `cmd/gateway` is not a partial gateway**, and the table
below used to say it was. `RuntimeOptions` builds a verifier, a counter store, a
limiter with the per-route table and an `identity` readiness probe *unconditionally*,
exactly as `runtimeOptions` in `src/index.ts` passes `jwt:` with no "unset issuer"
state (`internal/httpapi/runtime.go:97-104`). The shape with none of that is
`New(Options{})`, which is a library constructor — the one `internal/equivalence`'s
`bare` scenario builds — and not what ships. Three of the rows below therefore
understated the Go side, and one of them was the reason a cutover plan read off
this table would mis-size the work.

| | TypeScript (`src/`) | Go (`cmd/`, `internal/`) |
| --- | --- | --- |
| `GET /healthz` | ✅ | ✅ |
| `GET /readyz` | ✅, with `identity` and `redis` probes | ✅, with an `identity` probe always and a `redis` probe when `REDIS_URL` is set (`runtime.go:441-447`) |
| `HEAD` on the two probes | ✅ (Hono routes it to the `GET` handler) | ✅ (registered explicitly — chi does not) |
| the v0 `404` / `500` envelope | ✅ | ✅ |
| core's `problem+json` envelope | ✅ | ✅ reachable: the pass-through's 401, two 503s, and the limiter's 429 |
| an anonymous caller refused on a private route (`401`) | ✅ | ✅ **ported** — RS256 verification, the JWKS cache and the gate are all real (`internal/auth`, mounted at `httpapi.go:263-265`) |
| `GET /v1/me` | ✅ | ✅ **ported and served** — with a verifier it renders the principal in the reference's key order (`principal.go:60-81`); only `New(Options{})`, which has no verifier, declines with the reference's `404` |
| the four `/auth` routes | ✅ | ✅ **ported** — behind `Options.BFF`, which is nil by default, and built from the environment when `IDENTITY_URL` **and** `REDIS_URL` are both set |
| bearer-token verification, JWKS cache | ✅ | ✅ **ported** — `internal/auth` (`verifier.go`, `jwks.go`, `claims.go`, `middleware.go`); the algorithm is pinned before any key fetch, the cache is bounded by its TTL and by one forced refresh per window, and a key set that cannot be fetched is a `503` |
| scopes (`requireScope` / `RequireScope`) | ✅ | ✅ **ported and mounted** — `auth.RequireScope` is implemented and tested, and `scopeGate` mounts it on any route table entry that declares `scopes`. A caller without the declared scope is a `403`, counted against nothing |
| API keys | ✅ | ✅ **ported** — `internal/auth/apikey.go`: SHA-256 hashing, `caf_` prefix, the store seam, the key gate in front of the bearer gate, and the three `/v1/api-keys` routes. The store is one process (`TODO(guard-07)`) |
| rate limiting, `RateLimit-*` headers, the `429` | ✅ | ✅ **ported** — GCRA, `internal/ratelimit`; the refusal and the fail-open path are compared against the reference |
| the per-route allowance table | ✅ | ✅ **ported and live in the shipped binary** — `internal/ratelimit/limits.go`, wired at `runtime.go:196-213`. `/auth/login` draws 10/min under policy `gateway-auth-login`, not the 600/min default |
| the BFF's session store | ✅ | **ported, and in Redis** — see below |

(The pass-through, the route table and the principal assertion are ported, and so
are the probes, the problem envelope and `GET /v1/me`. An earlier revision of this
table carried a second, contradictory row saying "not ported" for the first three,
which had been true before the proxy packet and stopped being true without the row
being removed.)

**"Not ported" for API keys is a document blocker before it is a code one.** There
is no `ApiKeyStore` in Go at any depth, no hashing, no prefix check and no gate;
the only Go trace is the *seam* the limiter reads — `auth.WithAPIKeyID` /
`APIKeyIDOf` (`internal/auth/middleware.go:81-88`) consumed by
`internal/ratelimit/key.go` — and nothing sets it, so `KeySource.APIKeyID` is
always empty and a caller cannot authenticate with a key. It cannot be closed by
porting the store alone: Go's router is generated from `openapi/v1.yaml`, and that
document declares seven paths and **zero** `api-keys` operations
(`grep -c api-keys openapi/v1.yaml` → `0`). The key store has no HTTP surface in
*either* language today — `src/index.ts` mounts only the `app.use("*")` gate and
never a route, and `/v1/api-keys` appears in `src/` solely as a limit-table entry.
**The document comes first, and the document is manager-owned.**

### How each row above was checked

Three of the rows were wrong in the direction that matters, and reading was not
enough to settle them, so they were measured on the binary this repository ships.
`go build -o /tmp/gw ./cmd/gateway && PORT=8099 /tmp/gw`:

```
$ curl -s localhost:8099/readyz
{"deps":{"identity":"unavailable"}}            # the identity probe IS registered
$ curl -s -o /dev/null -w '%{http_code}\n' localhost:8099/v1/me
401                                             # not 404: the gate runs
$ curl -s -H 'Authorization: Bearer not.a.token' localhost:8099/v1/me
{"type":"https://docs.anywaye.com/errors/unauthorized",…,"detail":"token is malformed",…}
```

and the allowance table, which is the row a grep cannot settle because the wiring
is two files and a resolver:

```
$ for i in $(seq 1 11); do curl -s -D- -o /dev/null -X POST -d '{}' localhost:8099/auth/login; done
1..10  404  RateLimit-Limit: 10  RateLimit-Policy: "gateway-auth-login";q=10;w=60
11     429  {"type":"https://docs.anywaye.com/errors/rate_limited",…,"detail":"too many requests for this window",…}
```

The `404`s are correct and are not the row above: `IDENTITY_URL` is unset, so
`Options.BFF` is nil and the route declines — and the limiter still counts it,
because `/auth/*` is gateway-owned and lives inside the router where the limiter is
mounted. **That distinction is the one the next section is about**, and the
refusal above is drawn from a path the limiter does reach. Forwarded traffic is a
different answer, below.

"Declines with the reference's `404`" is still a decision and not a gap, but it is
narrower than it was stated to be: it describes `New(Options{})`, and the shipped
binary has a verifier. `createApp({})` does not register `/v1/me` without one, so
the reference answers `404` there with nothing configured — and so does the Go
constructor. A `501` would have been more truthful about the code and less true
about the contract, and where the two disagree the TypeScript answer is the
correct one.

### The limiter counts forwarded traffic

The limiter is ported, and with the allowance exhausted `GET /v1/catalog/items` is a
`429` with the whole `RateLimit-*` family — including on the Go side. That was not
always true, and the reason is worth stating because chi's middleware model invites
the opposite: **`Mux.Use` wraps the routes registered on the router it is called
on.** The pass-through is mounted *on top of* that router and, for a path a table
claims, never calls it — so a limiter mounted with `Use` counted gateway's own
routes and forwarded nothing at all. An edge whose limiter does not run on forwarded
traffic is not limiting the traffic that costs it money, because that traffic is the
kind that reaches an upstream and does work.

The fix was to build the request chain once, in `everyRequest`, and mount it in
exactly one of two places: with `Use` on the router when there is no pass-through,
and wrapped around the pass-through when there is — never both, because the
pass-through calls the router for a path no table claims and a limiter in both
places counts those requests twice.

`httpapi.New` therefore builds the chain once, in `everyRequest`: the repeated-header
reduction, then the credential gate, then the limiter. It is registered with `Use`
when there is no pass-through and wrapped around the pass-through when there is.

Two things about that are load-bearing rather than incidental:

- **The limiter is in one of the two placements, never both.** The pass-through calls
  the router for a path no table claims, so a limiter in each place counts those
  requests twice. That was measured while fixing this: the Go side reported
  `RateLimit-Remaining: 1` where the reference reported `2` on the first request of
  a run. A bucket spent twice per request is a limiter with half the allowance it
  announces — and a comparison that reads statuses only calls that agreement.
- **Authentication still resolves before the limiter**, because the gate is above it
  in the same list. A request refused by the gate is still refused *and* counted
  against nothing, which is the amplifier `AGENTS.md` is about: a flood of forged
  tokens must not exhaust the shared anonymous bucket.

`TestTheGoSideCountsRoutedTraffic` asserts the property the comparison cannot see on
its own — that the Go gateway *counts* a routed request, once, rather than merely
answering the same status — and the routed burst is one of `limiterCases` besides.

**Read this next to the table's allowance row, not against it.** The two are about
different traffic. `/auth/*` and `/v1/me` are gateway-owned, live *inside* the
router, and are counted — which is why the `/auth/login` burst above refuses on the
eleventh request and carries `RateLimit-Policy: "gateway-auth-login";q=10;w=60`.
Traffic a route table *claims* is relayed by the pass-through, which wraps the
router from the outside, and never reaches a `Use` mounted within it. So the
allowance table is live and the limiter is mounted and the forwarded traffic is
still uncounted; all three are true at once, and only the third is the finding.

### The browser surface is served, and the session store is Redis

`Options.BFF` is nil by default, so a Go gateway started without `IDENTITY_URL` and
`REDIS_URL` declines the four `/auth` routes with the reference's `404` — the same
answer `createApp({})` gives, and *only* those four: the probes, `/v1/me`, the
limiter and the pass-through are all still served, because none of them needs a
browser surface. Configure it, and the four routes are served: the origin gate, the
`__Host-bff-session` cookie, the fixed `401` sentence, the `423` with its
`Retry-After`, and the rule that the browser never receives identity's token.

**`internal/sessionredis` is the store, and gateway owns it.** It was a decision,
and the recorded reason for it was *checked rather than inherited* before anything
was built on it — a claim in a document is a reader's premise, and both halves of
the old justification turned out to be facts about *another repository's schema*:

- identity's `sessions` table **has no column for the presented value**. It is keyed
  on `token_digest` with a unique index, `migrations/00003_sessions.sql` says the
  token is stored as "only its SHA-256", and `ByToken` is the table's only read and
  takes a *token*, which it hashes. So the inverse lookup the gateway needs
  (browser id → identity token) is not merely absent, it is unimplementable from
  that table: **the value is not stored.** `/v1/session` carries `post` and `delete`
  only, so there is no HTTP route either.
- Go's `internal/` rule forbids the import, **answered by the compiler rather than
  by reading**: a scratch module with a `replace` onto the identity checkout fails
  with `use of internal package github.com/anywaye/identity/internal/sessions not
  allowed` — on its own line, *after* unrelated missing-`go.sum` errors rather than
  instead of them, which is what makes it easy to skim past as something else.

So the justification in `internal/session` and the port reports stands as written,
and only its conclusion moved. What it wrongly implied is that nothing could be
built: it closed the route to *identity's* store, which was never going to be the
right one — that would hand the service that mints credentials the job of
remembering them in the clear, which is the exact property identity's schema is
built to prevent.

**The store is Redis, over the transport the limiter already speaks.** It is built
on `internal/ratelimit`'s client and `RuntimeOptions` hands the limiter and the
session store the *same* `*LazyRedis`, so a deployment has one socket to Redis
rather than two, one command-in-flight lock rather than two, and one implementation
of RESP2 rather than two implementations that will disagree. Forking `resp.go` is
how two implementations of one protocol start disagreeing — the defect this
repository just fixed in the limiter. The rejected alternative is the reference's own
`Map`: a per-process store signs a browser out on the next restart and on whichever
replica it did not sign in to, which would make the Go gateway *less* capable than
the TypeScript one while looking identical in a diff.

Two properties the reference's `Map` does not need and a shared store does:

- **A session id is caller input on `Get` and `Delete`**, because it arrives in the
  cookie. An id that is not the canonical lowercase UUID `login` mints is *absent*
  and issues no Redis command at all, so caller bytes cannot reach a key — the same
  hazard `AssertBucket` exists for, in a place the old record did not mention. On
  `Put` the asymmetry runs the other way: that id is gateway's, so a bad one is a
  defect in this repository and is refused.
- **The store holds the token in the clear**, because `Get` must return it to put in
  a `Bearer` header for `/v1/me`. That is the reference's posture (`Map<id, token>`)
  and a different one from identity's, so it is named rather than glossed: a Redis
  readable by the wrong principal is a credential store that has leaked. Error
  messages report a reply by *shape*, never by contents, so an error path cannot log
  a credential.

**Configuration is `IDENTITY_URL` and `REDIS_URL` together, or not at all.** The
session store is built only when both are set, and this is the one place the two
variables are read together:

| `IDENTITY_URL` | `REDIS_URL` | the four `/auth` routes |
| --- | --- | --- |
| — | — | `404` — `createApp({})`, and not a gap |
| set | — | `404` — **a per-process store is the shape this exists to stop** |
| — | set | `404` — a shared counter and no browser surface is a valid configuration |
| set | set | served |

The middle row is the honest refusal. `NewBff` still **refuses to construct** a
browser surface with a nil store — four routes that cannot tell a signed-in user
from a stranger are not a gateway — and an `IDENTITY_URL` that is not an http(s)
base URL is a **refusal to boot**, because `/auth/*` answering `404` under a
mistyped URL looks like a routing bug and gets debugged as one.

The fixtures are still fixtures, and both directions are guarded:
`internal/sessiontest`'s `TestNoProductionFileImportsTheSessionDouble` runs
`go list -deps ./cmd/...` to prove the map-backed double is not in the binary, and
`internal/sessionredis`'s `TestTheShippedBinaryLinksThisStore` asserts the real one
**is**. A guard that only ever says "no" cannot notice that the "yes" stopped
happening, and that is the shape of the gap this closed.

The store is proved against a **real `redis-server`**, started in-process on a free
port by `internal/httpapi`'s runtime tests — no `GATEWAY_REDIS_URL` and no skip,
because a tier that can pass by not running is a green about nothing. Those tests
sign in, read `/auth/me` with the cookie, sign out, watch the stale cookie get a
`401`, and — the property a `Map` cannot have — build a **second gateway from the
same environment and read a session the first one created**.

The row above is the whole of it; an earlier revision of this section repeated it
as a loose line after a paragraph, where it read as a fourth table.

The `/auth/*` half of "declines with the reference's `404`" belongs here rather
than in the table's own note, because it is `IDENTITY_URL` that decides it and not
a verifier: `createApp({})` does not register `/auth/*` without an identity to
ask, so the reference answers `404` on all four with nothing configured — and so
does the Go service.

**A started Go gateway reads sixteen environment variables, not five.** `PORT`;
`ROUTE_TABLE`; the four `ASSERTION_*` (`ISSUER`, `SIGNING_KEY_FILE`,
`SIGNING_KEY_ID`, `TTL_MS`); `IDENTITY_URL`; `IDENTITY_ISSUER`,
`IDENTITY_JWKS_URL`, `IDENTITY_JWKS_TTL_MS` and `GATEWAY_CLIENT_ID`;
`CORS_ALLOW_ORIGINS`; `REDIS_URL`; and the limiter's three,
`RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW_MS` and `TRUSTED_PROXIES`. The list is written out rather than
counted because `TestTheRuntimeReaderReadsExactlyTheseVariables` holds it as an
exhaustive set in both directions — a variable that starts being read and a
variable that stops are both failures. So there is no longer a class of variable
an operator can set that changes nothing, which was the reason that test exists.

`/readyz` is no longer `{"deps":{}}` either: it names `identity` always, because
the verifier's key set is a dependency whether or not anything has asked it for a
token yet, and it names `redis` as well when `REDIS_URL` is set. A probe list that
claimed a Redis no store was using would report `redis: unavailable` for a limiter
counting in memory, which is a readiness endpoint lying about a healthy deployment.

With no `ROUTE_TABLE` the Go gateway forwards nothing — but it **does** have a
credential gate, and this paragraph used to say the opposite. `credentialGate` is
mounted whenever a verifier is configured (`gate.go:107-110`, mounted at
`httpapi.go:334`), and `RuntimeOptions` always configures one, so an anonymous
caller on a private route is refused `401` with the fixed sentence *"a bearer token
is required"*. A gateway with neither a verifier nor a table still relays
everything, which is `createApp({routes})`'s behaviour reproduced on purpose, and
it is the configuration the equivalence check's `routedUpstream` scenario builds.
The `gatedUpstream` scenario goes one step further and stands up a gate that
**refuses without verifying** (`scenarios.go:62-72`), so the comparison is the
refusal and its position rather than the token check behind it.

### The equivalence check, and what it does not cover

`internal/equivalence` stands the TypeScript reference up as a subprocess, drives
the same requests at both, and fails where the answers differ. It compares status,
`Content-Type`, the presence of the contract-declared headers, and the body **byte
for byte**. The run prints the number of comparisons it actually made and CI fails
under a floor, so a shrinking case list is a red rather than a quieter green.

The base cases are derived: every operation `openapi/v1.yaml` declares is read out
of the generated registrations, which `bin/prime-go` holds in step with the document
by regenerating and diffing, so an operation added to the contract is compared the
day it lands. The remainder are hand-written and are the edge: wrong method, trailing
slash, doubled slash, the root, wrong case, query string, traversal, `HEAD`.

The **browser cases** are in two halves with the same justification. Four are
derived from the generated `/auth` registrations — asked as same-origin requests
with a body, so each reaches its handler instead of stopping at the origin gate.
The rest are this surface's own list, because they are what a *request* looks like
rather than what the contract declares: a correct login, a wrong password, an
unknown account, a correct session, an expired session, a cross-origin POST, a
same-origin POST, a duplicated `Sec-Fetch-Site`, an `Origin` naming this host and
one naming another, no origin signal at all, a cookie the store has forgotten, a body
that is not an object, and a body past the cap. The signed-in cases are only asked
where a sign-in actually succeeds, and that is **derived from the scenario's own
identity overrides** rather than from a list of scenario names — two lists of one
fact is how a scenario that stopped refusing a login kept being asked them.

The **limiter cases** are asked as bursts, because the limiter's decision is a
property of a sequence: one request at an allowance of three is served on both
sides and says nothing about a crossing. Both limiters read a **frozen clock**
(2026-01-01T00:00:00Z, asserted equal to the reference's literal from its own
source), so `RateLimit-Reset` and `Retry-After` are exact numbers rather than a
race between two `Date.now()` calls. Each burst is compared at its first and its
last answer, because GCRA spends the allowance continuously and a burst that
overspends by two reaches an identical refusal — the difference would otherwise
show only in the `RateLimit-Remaining` on the way there. Those headers are compared
**by value** rather than by presence, which is the one place this check goes beyond
the header names, and a 429 that omits `Retry-After` or carries a stale
`RateLimit-Reset` tells a client something different from one that does not.

One of the bursts is on a path the **route table claims**, and it is asked last
on purpose. The allowance is one bucket per identity rather than one per path, so
the two unrouted bursts spend it first and the routed one compares a 429 that the
routed path spent. Asked first it would spend the allowance *on the routed path*,
and the two above would then be comparing a 429 against a path the limiter never
saw — a green that reads as coverage of forwarded traffic while proving nothing
about it.

The two limiter scenarios assert their decisions in **opposite** directions:
`limitsExhausted` must have refused something, and `counterStoreDown` — the same
limiter over a counter store that cannot be reached — must have refused **nothing**.
A fail-closed run is green on the diff alone, because both sides would agree; the
assertion is what catches it. The fail-open case also checks that no part of the
store's failure reaches either response body, against a host, a port, a hostname, a
credential and the connection error.

Two things the check normalises, and both are stated because a byte-for-byte
comparison with an unstated exception is a comparison you cannot trust:

- **`trace_id`.** 32 hex characters of `crypto/rand`, generated per response on
  *both* sides, so it can never agree and comparing it would fail every problem
  document forever. What is **not** normalised is its presence or its shape:
  `TestBothSidesCarryAWellFormedTraceId` asserts, for every problem document both
  sides produced in a run, that there is exactly one, that it is 32 hex characters,
  and that it equals the `X-Trace-Id` header.
- **Header values, for the contract-declared names other than `Content-Type`.**
  `Date`, `Content-Length` and `Connection` are written by the two transports rather
  than by either service, so those are excluded; everything else is compared for
  presence. `Set-Cookie`'s *value* is consequently not compared — and it cannot be,
  because the session id is minted by the implementation under test and the two
  sides necessarily hold different ones.

**What it still does not cover: a revoked key and a valid key.** Those belong to the
API-key gate, which is another packet, and nothing in this repository can serve them
yet — so there is nothing to compare, and a case would compare two `404`s and call it
agreement about API keys. `TestTheSurfaceThisComparesIsTheSurfaceTheSubstrateCanServe`
reads the status enum out of the generated file and fails on any status that is
neither producible nor named with a reason, so that gap is asserted rather than left
for a reader to discover. Rate limiting and the pass-through were listed here as
"Wave 3" until this section was corrected: both are ported, and both are compared —
the limiter by `limitsExhausted` and `counterStoreDown`, the pass-through by
`routedUpstream` and `gatedUpstream`.

**What it found, twice.** First: `json.Encoder.Encode` appends a newline to every
value it writes and Hono's `c.json()` does not, so 63 of 72 comparisons failed on
one byte no client would ever notice. Then, when the browser surface became
reachable: **the problem envelope's field order.** `api.Problem` declares its fields
alphabetically — `oapi-codegen` emits a struct in the order it finds them in the
document's `properties` map — so every problem document differed from the reference
at byte 2, plus three more findings in the new surface itself (`writeRawJSON`
overwriting the problem content type, a BFF auto-registering a probe the reference
does not, and a doubled `Sec-Fetch-Site` being refused where the reference serves
it). All five are in `REPORT-gateway-go-bff-01`.

The generalisable shape is the one the second finding teaches: **an envelope nothing
reaches is an envelope nothing has compared.** The substrate packet ported
`problem+json` for five operations that all declined, so the ordering was never
exercised until this packet made a rejection reachable.

**What it is not:** a claim that the rewrite is done. It is a claim that **these**
two implementations agree on **these** cases. All seven operations are Go now, and
the suite prints what it actually compared on every run, so the two cannot drift
apart quietly:

```
equivalence: 51 cases across 13 scenarios = 912 comparisons, 0 differences
(status, Content-Type, 12 compared headers, body bytes; 22 of them also compared
the request the upstream received)
```

That sentence is output, not arithmetic. **Thirteen scenarios**, not five:
`bare`, `oneProbeOk`, `probesDegraded`, `routedUpstream`, `gatedUpstream`, the six
`bff*` browser scenarios, `limitsExhausted` and `counterStoreDown`
(`internal/equivalence/scenarios.go:122-137`), with the count asserted by
`TestTheInventoryIsEveryScenarioBothSidesDeclareAndNothingTwice` rather than
written down here.

The contract cases are derived: every operation `openapi/v1.yaml` declares is read
out of the generated registrations, which `bin/prime-go` holds in step with the
document by regenerating and diffing, so an operation added to the contract is
compared the day it lands. The rest are hand-written, and they are weighted towards
**refusals** — wrong method, trailing slash, doubled slash, traversal, encoded
separator, a 3xx, a 5xx, a `Set-Cookie`, an anonymous caller to a private route —
because a comparison that only asked the questions whose answer is `200` would
prove almost nothing about a proxy.

### Both sides talk to ONE upstream, so what was sent is compared too

`routedUpstream` and `gatedUpstream` point **both** sides at the same recording
upstream, and for 22 of the comparisons the check then compares the request that
upstream received: method, escaped path, query, body and every header that is not
the client's own.

That is the half that matters for a security core. "The caller's `Authorization`
never crossed", "`set-cookie` was dropped", "the path was rebuilt rather than
forwarded" are claims about the request, and a response comparison alone would pass
for an implementation that forwards the caller's cookie and happens to produce the
same status. `Accept-Encoding`, `User-Agent` and `Connection` are excluded because
they are written by `net/http` and by Bun's `fetch` rather than by either gateway —
and that exclusion was **measured**, not guessed.

`gatedUpstream` stands the reference up with a real verifier and asks it with **no
credential**, so it answers `401` from its own gate without ever fetching a key set.
The Go side's gate refuses rather than verifies. So the standing "an anonymous
caller to a private route gets 401" is compared against the reference's own answer,
byte for byte, envelope included.

**What it does not cover, and the two of those that are subtractions rather than
gaps.** It does not compare the **principal assertion**: no route table in either
scenario declares `principal`, because a minted `jti` differs per mint and cannot be
compared byte for byte. MD19's four properties are covered by
`internal/httpapi`'s own suite, where the claim set can be read. It does not
compare a token that **verifies**. Verification is ported — `internal/auth` is the
real implementation and `RuntimeOptions` builds it — but no scenario supplies an
`Options.Verifier`: `optionsFor` sets `options.Authenticate` to a gate that refuses
(`scenarios.go:319`), so what `gatedUpstream` compares is the refusal and its
position, never a key fetched and a signature checked. Two things are taken *out* of
the byte comparison and only two: `trace_id` inside a problem document, which both
sides mint freshly and which is replaced with a fixed token so nothing else in the
body is loosened; and `X-Trace-Id`'s value across sides, which is compared for
presence only — the header-equals-body property is asserted on each side separately.
`TestTheSurfaceThisComparesIsTheSurfaceTheSubstrateCanServe` reads the status enum
out of the generated file and fails on any status that is neither producible nor
named with a reason.

**What it found.** Twice now, and both times it was a difference no client would
ever notice and every port would have shipped:

- `json.Encoder.Encode` appends a newline to every value it writes and Hono's
  `c.json()` does not, so 63 of 72 comparisons failed on one byte.
- The pass-through's `503` and the credential gate's `401` differ from the
  reference in **field order** and in whether the inbound `Content-Length` is
  copied. `api.Problem` is a *generated* struct whose fields are alphabetical, so
  `json.Marshal` produced `{"code":…}` where `openapi/v1.yaml`'s `Problem.required`
  says `[type, title, status, detail, instance, code, trace_id]`; and the reference
  relays a streamed body chunked with no `Content-Length`, while a Go port that
  copies the inbound value would give an upstream a framing that differs from both.
  Both are the same trap `/readyz` hit, for the same reason: `encoding/json`
  honours struct field order and the generator writes fields sorted.

**What it is not:** a claim that the rewrite is done. Every operation in the
document is Go, and the comparison is still thirteen scenarios wide: it says the two
agree about the cases listed here and about nothing else.

### Running the Go service

```sh
bin/prime-go                    # the Go tier alone: gofmt, build, vet, test, codegen
go run ./cmd/gateway            # http://localhost:8080
curl localhost:8080/healthz     # {"status":"ok"}
curl localhost:8080/readyz      # {"deps":{"identity":"unavailable"}} with no identity
                                 # running; "redis" joins it when REDIS_URL is set
docker build -t anywaye/gateway:dev . # the image this repository ships
docker run --rm -p 8080:8080 anywaye/gateway:dev   # then curl localhost:8080/healthz

ROUTE_TABLE='{"/v1/catalog":{"baseUrl":"http://catalog:8080"}}' \
  go run ./cmd/gateway          # and now /v1/catalog/* goes there
```

`ROUTE_TABLE` is one JSON object holding the whole table, and it is validated
before the process listens — a prefix outside `/v1/`, a glob, a base URL carrying a
path, a token with a newline in it, `{"public":"true"}` as a string, and an entry
that is `public` *and* carries a `token` are each a refusal to boot naming the rule
that fired. `ASSERTION_SIGNING_KEY_FILE` is a **path**, never the PEM in an
environment value; unset means no assertion is minted on any route.

`Dockerfile` builds the Go binary into a `distroless/static` image, and
`docker build .` builds it. There is no second Dockerfile and no
`docker build -f`: for one quarter there were two, and the one named
`Dockerfile.golang` is gone rather than left as a duplicate of this one, because
two files building the same binary is the arrangement where a reader has to guess
which `docker build .` uses.

It is at the repository root and it is not named `*.go`, because `go build ./...`
compiles every `.go` file in the tree and a file called `docker/Dockerfile.go` is a
Go source file to the go command. `pantry/Dockerfile` records the same measurement.

## Not built yet

Each line is a packet, not a plan. The stubs that stand in for them are marked in
the source with the packet that replaces them.

- **The Go rewrite is a partial implementation and `src/` is the reference.** All
  seven operations are Go, with the limiter and the per-route allowance table, the
  RS256 verifier and its JWKS cache, the pass-through, the route table, the principal
  assertion, and the four `/auth` routes on a real Redis-backed session store — see
  [The Go rewrite](#the-go-rewrite) for the row-by-row table and for what the
  equivalence check does and does not compare. This line is the honest one and it
  sits at the top of the list because it is the thing a reader is most likely to get
  wrong in the *other* direction: `src/` is **not** legacy here, it is the reference
  the Go service is measured against, and the packet that deletes it is a later one.
  What is still missing is listed below, not in the size of the table.
- **The API-key store is one process.** Keys are issued, hashed, scoped and
  revoked, and the three `/v1/api-keys` routes and the key gate are ported — but
  the store is a `Map` in one process, so a key issued on one replica does not exist
  on the next and every key is lost on restart. `ApiKeyStore` is the seam;
  `TODO(guard-07)`. Deliberately absent rather than written wrongly.
- **No route declares a scope, so the scope gate usually does not run.** The gate is
  mounted and a route table entry may declare `scopes`, but no deployment has asked
  for one yet, so in practice every verified caller is still forwarded. Turning it on
  is a per-entry configuration decision, and the capability is there.
- **The per-key rate-limit bucket is not shared.** The limiter counts routed traffic
  against the caller, but the counter is in-memory unless `REDIS_URL` names a shared
  store — see [Where the counters live](#where-the-counters-live). A key
  issued on one replica is therefore limited by that replica's counters.

- **The service registry.** Routing exists and is a **static configured table**:
  `ROUTE_TABLE` says which prefix goes where, it is validated at startup, and it
  is the thing a registry would *populate*. What does not exist is discovery,
  health, or dynamic registration — a service appearing at runtime is a different
  packet, and it is written as one because naming it here is how this one grows
  past what it can hold. `RouteTable` is a plain object so that the swap is a
  populate rather than a rewrite.
- **An upstream learns who the caller is; it still cannot learn what the caller
  may do.** Gateway now mints a short-lived signed assertion on a private route
  that declared claims — see [A private upstream learns who is
  calling](#a-private-upstream-learns-who-is-calling) — and that assertion says
  *who*, from *this* route, signed by *this* gateway, *minutes* ago. It says
  nothing about what that caller is entitled to; authorising them remains the
  upstream's own database, which is where it belongs. **The verifying half is not
  built anywhere**: no service in this repository reads `X-Anywaye-Principal`, so
  an assertion configured today is minted, and dropped. MD19 asked for both halves
  at once and this is gateway's; the reader is the upstream's, and it is what
  `current_publisher_id()` there needs before a publisher can write.
- **gateway does not publish its assertion key over HTTP.** The public JWK is
  available from the minter (`publicJwk()`), so wiring a
  `/.well-known/jwks.json` is small — and it is deliberately not done here. It
  would add a route to the public edge of the gateway: an operation in
  `openapi/v1.yaml`, a `registeredAt` anchor in `account_scope.yml` **on each
  implementation** while `src/` and `internal/` are both live, and a
  `surface.minimum` change this packet has no standing to make, all for something
  no *caller* needs. Upstreams are already configured out of band — they need
  gateway's `token` the same way — so the key travels the road the `token` does.
  Serving it becomes worth it when more than one service needs it, or when keys
  rotate.
- **A leaked assertion is bounded but not revocable.** It is useless on any other
  upstream and dead in two minutes, which is the bar MD19 set. It cannot be
  withdrawn inside its window, because there is no key id per assertion to
  denylist and no introspection endpoint to ask. A `jti` denylist is a later
  packet, and until one exists the honest sentence is "minutes, not revocable".
- **No readiness probe per service.** A configured upstream is a dependency and
  is deliberately **not** registered as a probe: `/readyz` failing whenever any
  optional service is down would take a working gateway out of rotation for a
  path nobody called, and a probe per service is health-checking, which is its
  own packet with its own cost to state. Today a service that is down shows up as
  a `503` on the paths that use it and in the log, and nowhere else.
- **A per-prefix rate-limit allowance.** Routed paths spend `gateway-api`, the same
  budget as the rest of `/v1/`. A prefix-specific number is not expressible today
  because the limit table is code and the prefixes are configuration, and a table
  that is half configuration and half code is one where lowering a number is
  mistaken for having lowered it. The pairing is a packet, and an entry marked
  `public` is what makes it urgent: an anonymous read surface wants a generous
  allowance, and every anonymous visitor currently shares one budget with
  everything else under `/v1/`.
- **A public route cannot be edge-cached.** `proxy.ts` sets
  `cache-control: no-store` on every proxied response, for the reason that
  proxied traffic is authenticated. A `public` entry is not authenticated, so the
  reason no longer applies to it and the header is still there — which is the safe
  direction and still wrong for a catalog read that is meant to be cacheable at
  the edge. Making it per entry is the packet, and it needs a decision about
  what gateway will vouch for in a shared cache.
- **The live Redis tier does not run inside the image.** `docker build --target
  test` has no `redis-server` and no way to reach one. Measured on Docker 29.4.0,
  because the reason is not the obvious one: `--network=host` is *accepted*, and a
  `RUN` under it still cannot reach a server on the host's network — the connect is
  refused, so the flag buys nothing and reads like it worked. A sidecar is worse,
  since `docker build` has no way to declare a dependency container. Installing a
  server into the stage is 30 MB and ~15 seconds to obtain a check the `redis` job
  already forces. The tier is instead forced where a server can exist — the `redis`
  CI job, against a pinned `redis:7.4.1-alpine`. The gap is bounded rather than
  hidden: the `image` job compares **test files**, not test counts, precisely so the
  14 skips this causes are expected and a genuinely missing test file is not. If a
  future packet wants the image to execute the script, the honest form is a
  `redis-server` in the test stage, and it changes what the image produces.
- **The Redis script is executed in CI, not in a deployment.** `REDIS_URL`
  selects a real shared store, and the GCRA Lua now runs against a real
  `redis-server` on every push (`redis` job; see
  [Where the counters live](#where-the-counters-live)). What is still unbuilt is
  the *deploy* half: `TODO(guard-06)` in `src/middleware/rateLimitRedis.ts` is to
  run the script where `REDIS_URL` is actually configured, so a deployment that
  sets it is checked against the store it will really use. CI proves the script;
  nothing yet proves a given deployment points at a working Redis.
- **Seventeen test files ship in the runtime image.** The Dockerfile copies `src`
  into the runtime stage, and seventeen `src/**/*.test.ts` come with it. They are
  inert — nothing imports them, and `bun:test` is a runtime builtin rather than a
  dependency the production tree installs — so this is about what the image
  contains, not about what it can do. Removing them means copying the tree with
  the tests excluded, which changes what the image produces, so it is a packet
  rather than a line. `test/dockerStage.test.ts` asserts the runtime stage names
  no `test/` tree and no whole context, which is the half that matters: the
  identity and JWKS doubles under `test/` do not ship.
- **A shared API-key store.** Keys are issued, hashed, scoped and revoked, and a
  revoked key is dead on the next request — but the store is a `Map` in one
  process, so a key issued on one replica does not exist on the next and a
  deployment behind a load balancer authenticates intermittently. `ApiKeyStore` is
  the seam; `TODO(guard-07)`. Deliberately absent rather than written wrongly.
- **No endpoint issues a key.** `createApiKeyAuth` can mint and revoke one, and a
  key authenticates on any route a token does, but nothing in gateway *hands* one
  out: issuing a credential is a control-plane action that wants an authenticated
  account, an audit trail and a rate limit of its own (`gateway-api-keys` is already
  in the table for it), and that route is not one this packet was asked to invent.
  What is missing is the caller, not the capability.
- **A trustworthy client key still needs an edge proxy.** The address key is only
  as good as `TRUSTED_PROXIES`, and at the default of `0` gateway keys on the socket
  peer — so every caller behind one NAT shares one bucket. The old behaviour,
  keying on the first `X-Forwarded-For` hop, was worse: the caller chose it. Both
  are honest now; neither is a substitute for a proxy that overwrites the header.
- **Token lifetime.** gateway verifies `exp` and `nbf` but enforces no ceiling on
  how long a token may live. core's conventions cap access tokens at 15 minutes;
  whether the edge enforces that or trusts identity to mint short-lived ones is
  a later decision.
- **ES256.** RS256 only, per this packet's contract. See the DECISION NEEDED in
  [anywaye.yml](anywaye.yml).
- **One error shape.** `404` and `500` still answer `{ error, message }`; the
  `429` moved onto the envelope with the limiter that writes it. See
  [Errors](#errors).
- **Redis is now a hard requirement for the browser surface.** The session store is
  Redis rather than a `Map`, so a browser's session survives a restart and is shared
  by every replica — but a Go gateway serving `/auth/*` needs `REDIS_URL`, and one
  without it serves no browser surface at all rather than a degraded one. The
  TypeScript reference still uses its `Map` (`TODO(guard-06)` in
  `src/bff/session.ts`), so the two implementations differ here and the Go one is the
  stronger: nothing is lost on restart, and nothing dies with the replica it signed
  in to. A CSRF *token* is also not here — the origin gate is the defence, and a
  double-submit token would be a second thing to get right for the same protection.
- **OIDC at the edge.** No redirect flow, no authorization-code exchange, no
  `/.well-known` discovery for a browser. A browser signs in with an email and a
  password through gateway today; the OIDC packets replace that with a redirect to
  identity, at which point the CSRF state parameter is identity's to issue and
  gateway's to check.
- **Password rules, lockout and enumeration** are identity's, not gateway's. gateway
  forwards the body untouched and maps what comes back: a `423` with its
  `Retry-After`, a `401` with one fixed sentence. Rate limiting is the only
  brute-force control at the edge, and on `/auth/*` it keys on the client address
  because a browser session has no principal — so a login endpoint is exactly
  where `TRUSTED_PROXIES` being wrong matters most, and a lockout at the edge is a
  later decision.
- **SSE / streaming pass-through**, **contract tests against this document**
  (`any contract lint` validating real responses against `openapi/v1.yaml`), and
  **structured logging**. The OpenAPI document itself has shipped — see
  [The HTTP contract](#the-http-contract) — and `anywaye.yml` now declares it, so
  the `DECISION NEEDED` in [anywaye.yml](anywaye.yml) is down to the contract
  questions (algorithms, the scope claim, the error envelopes, Redis) and none of
  them are this packet's.

## Layout

Two implementations live here. `src/` is the TypeScript reference and is still
what ships; `cmd/` and `internal/` are the Go rewrite, which serves the same
contract and serves **all seven operations** — the probes, the error envelope, the
pass-through and the route table, `/v1/me`, the limiter with its per-route
allowance table, the RS256 verifier, and the four `/auth` routes on Redis. What it
does not have is in [Not built yet](#not-built-yet), not in the size of the tree.
See [The Go rewrite](#the-go-rewrite).

```
cmd/gateway/main.go          the Go binary: reads the environment through httpapi.RuntimeOptions, hands the result to httpapi.New, listens
internal/api/api.gen.go      GENERATED from openapi/v1.yaml by oapi-codegen — committed, and gated
internal/api/generate.go     the //go:generate lines, with the generator pinned to an exact version
internal/api/oapi-codegen.yaml   models + chi-server, and why not strict-server
internal/api/stripbaseurl/   makes the route registrations readable to core's account-scope checker
internal/auth/               the bearer verifier: RS256, the JWKS cache and its refresh budget, scopes, ordered claims
internal/httpapi/httpapi.go  Options, New, the chi wiring, and which operations are served
internal/httpapi/table.go    the route table, validated at boot; the path rebuild; the URL parser's dot segments
internal/httpapi/proxy.go    the pass-through: the header allowlists, the relay, the two 503s
internal/httpapi/assertion.go the principal assertion: RS256, bound to the upstream, minimal claims
internal/httpapi/gate.go     the credential gate and the 401 — nil only when no verifier is configured
internal/httpapi/probe.go    NamedProbe and the bounded probe runner
internal/httpapi/problem.go  core's error envelope, ported from src/problem.ts
internal/httpapi/env.go      the ONLY os.Getenv in the module, and it is a named function
internal/ratelimit/limits.go the per-route allowance table, ported from src/middleware/limits.ts
internal/sessionredis/       the browser surface's session store, in Redis
internal/httpapi/runtime.go  RuntimeOptions — the only function that reads the environment
internal/equivalence/        the Go side of the equivalence check, and the scenarios it compares
test/equivalence/reference.ts the TypeScript side, stood up on a port by the same check
test/proxyMutations.sh      27 mutations, each removing one property to show its test goes red
bin/prime-go                 the Go tier of the gate
Dockerfile                   distroless/static; the Go image, and the only one

src/index.ts                 createApp + runtimeOptions + the Bun.serve bootstrap
src/problem.ts               core's error envelope, the one rejection path
src/probe.ts                 what a readiness probe is
src/middleware/jwt.ts        createJwtVerifier — RS256, JWKS cache, scopes
src/middleware/limitKey.ts   which bucket a request is: account > api key > address
src/middleware/limits.ts     the per-route allowance table
src/middleware/rateLimit.ts  the limiter: key, policy, headers, 429, fail-open
src/middleware/rateLimitTypes.ts   the RateLimitStore contract
src/middleware/rateLimitStore.ts   GCRA in memory, per process
src/middleware/rateLimitRedis.ts   GCRA in Redis, one Lua script, plus RESP2
src/middleware/apiKey.ts     API keys: issue, authenticate, revoke
src/middleware/assert.ts     configuration checks, one RangeError each
src/routes/table.ts         which prefix goes where, validated, and the resolver
src/routes/assertion.ts     the principal assertion: gateway's own signed statement of the caller
src/routes/proxy.ts         the pass-through: rebuild, attach gateway's credentials, translate
src/bff/auth.ts              the /auth surface: identity calls, the cookie, the origin gate
src/bff/session.ts           SessionStore + the in-memory v0 implementation
test/fakeIdentity.ts         a stand-in for identity's auth API (never shipped)
test/jwksServer.ts           a stand-in for identity's JWKS (never shipped)
test/limitTable.ts           a one-number limit table, for tests
test/openapiPaths.ts         reads openapi/v1.yaml and Hono's app.routes (never shipped)
test/openapiPaths.test.ts    the reader's own contract: it raises rather than under-reads
test/openapiDocument.test.ts the document held to the router, in both directions
test/dockerStage.ts          reads a Dockerfile's stages and COPY chain (never shipped)
test/dockerStage.test.ts     the test stage's file set held to the repository's
openapi/v1.yaml              the HTTP contract, and the open decisions in its header
bin/prime                    the gate: frozen install, typecheck, bun test, then bin/prime-go
Dockerfile                   oven/bun slim, multi-stage; `docker build --target test` runs the suite in the image
docker-compose.yml          gateway's OVERRIDE: its own service, its own port, and nothing kit already ships
kit.ref                     the pinned kit commit this repository's stack is fetched at
```

Conventions live in [AGENTS.md](AGENTS.md); changes are recorded in
[CHANGELOG.md](CHANGELOG.md).

## License

**Business Source License 1.1.** [LICENSE](LICENSE) is the grant of record, and
its parameters are:

| Parameter | Value |
|---|---|
| Licensor | Anywaye |
| Licensed Work | gateway |
| Additional Use Grant | None |
| Change Date | 2030-10-10 |
| Change Licence | Apache-2.0 |

Until then — or until the fourth anniversary of a version's first publicly
available distribution, whichever comes first — the rights the BSL grants are
copying, modification, derivative works, redistribution and non-production use,
and use beyond that is a commercial licence from Anywaye. On the Change Date
`gateway` becomes Apache-2.0. The BSL is not an Open Source licence and its own
Notice says so; what it does grant is what OPS-D2's services' split describes.

Third-party components remain under their own licenses and notices.

## GHCR authentication for `bin/publish`

Agents must never ask a human to paste a GitHub personal access token in chat, or
pass one as an argument. Every `bin/publish` in this fleet delegates GHCR login
to the one shared helper `kit/bin/ghcr-login`, which uses the **existing `gh`
CLI session**: it checks `gh auth status -h github.com` for `write:packages`,
then pipes `gh auth token` into `docker login ghcr.io -u "$(gh api user --jq
.login)" --password-stdin` and `helm registry login ghcr.io ... --password-stdin`.

If `gh` is not authenticated on that machine, or the session lacks
`write:packages`, the helper prints exactly
`gh auth refresh -h github.com -s write:packages` and exits non-zero. The human
runs that refresh command; the agent does not request, accept or echo a token.
The token is never printed, passed as an argument, captured in a variable, or
written to a file. Set `ANYWAYE_GHCR_LOGIN` if the fleet checkout is not beside
this repo (the helper is also found at `~/.config/anywaye/bin/ghcr-login`).

If a host without `gh` ever needs machine-side GHCR credentials, use the
canonical mf secret store with a **file reference** (injected into the process,
never into chat or argv). No such token is created by this change.
