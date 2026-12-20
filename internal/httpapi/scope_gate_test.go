package httpapi

import (
	"net/http"
	"strings"
	"testing"

	"github.com/anywaye/gateway/internal/ratelimit"
	"github.com/anywaye/gateway/internal/testkeys"
)

func TestARouteThatDeclaresAScopeRefusesACallerWithoutIt(t *testing.T) {
	fixture := newJWKSFixture(t)
	verifier, err := authVerifierFor(t, fixture)
	if err != nil {
		t.Fatalf("building the verifier: %v", err)
	}

	service := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})

	store, err := ratelimit.NewMemoryStore(0)
	if err != nil {
		t.Fatalf("building the counter store: %v", err)
	}
	limiter, err := ratelimit.NewLimiter(ratelimit.Options{
		Limit:  600,
		Window: ratelimit.DefaultWindow,
		Store:  store,
		Exempt: isProbePath,
	}, RateLimitRefuser)
	if err != nil {
		t.Fatalf("building the limiter: %v", err)
	}

	options := Options{
		Verifier: verifier,
		Limiter:  limiter,
		Routes: RouteTable{
			"/v1/pantry": {BaseURL: service.Origin(), Scopes: []string{"pantry:read"}},
		},
	}

	without := fixture.Mint(t, testkeys.Claims{
		ExpiresIn: testkeys.Valid,
		Scope:     "invoices:read",
		AccountID: "cd000000-0000-4000-8000-000000000002",
	})
	rec := ask(t, options, http.MethodGet, "/v1/pantry/items", map[string]string{
		"Authorization": bearer(without),
		"Accept":        "application/json",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("a caller without the route's scope was answered %d, want 403. The scope gate is mounted after the credential gate and before the limiter, so a capability refusal is a 403 and not a 429.", rec.Code)
	}
	if got := rec.Body.String(); got == "" {
		t.Errorf("the refusal wrote no body, so a caller learns nothing about why")
	}
	if service.Count() != 0 {
		t.Errorf("the upstream received %d request(s) for a caller the scope gate refused. A refusal that still spends an upstream call is a gate mounted after the pass-through.", service.Count())
	}

	with := fixture.Mint(t, testkeys.Claims{
		ExpiresIn: testkeys.Valid,
		Scope:     "pantry:read",
		AccountID: "cd000000-0000-4000-8000-000000000003",
	})
	rec = ask(t, options, http.MethodGet, "/v1/pantry/items", map[string]string{
		"Authorization": bearer(with),
		"Accept":        "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("a caller WITH the route's scope was answered %d, want 200. The scope gate must not refuse a caller that holds what the route declared.", rec.Code)
	}
	if service.Count() != 1 {
		t.Errorf("the upstream received %d request(s) for a caller that holds the scope, want 1", service.Count())
	}
}

func TestARouteThatDeclaresNoScopeForwardsAnyVerifiedCaller(t *testing.T) {
	fixture := newJWKSFixture(t)
	verifier, err := authVerifierFor(t, fixture)
	if err != nil {
		t.Fatalf("building the verifier: %v", err)
	}

	service := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})

	options := Options{
		Verifier: verifier,
		Routes: RouteTable{
			"/v1/pantry": {BaseURL: service.Origin()},
		},
	}

	token := fixture.Mint(t, testkeys.Claims{
		ExpiresIn: testkeys.Valid,
		AccountID: "cd000000-0000-4000-8000-000000000002",
	})
	rec := ask(t, options, http.MethodGet, "/v1/pantry/items", map[string]string{
		"Authorization": bearer(token),
		"Accept":        "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("a route that declared no scope forwarded a verified caller to %d, want 200. The field is additive: an entry with no scopes behaves exactly as it did before the field existed.", rec.Code)
	}
	if service.Count() != 1 {
		t.Errorf("the upstream received %d request(s), want 1", service.Count())
	}
}

func TestAFeedbackRouteNeedsATokenButNotAScope(t *testing.T) {
	fixture := newJWKSFixture(t)
	verifier, err := authVerifierFor(t, fixture)
	if err != nil {
		t.Fatalf("building the verifier: %v", err)
	}
	minter := testMinter(t)

	service := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})

	options := Options{
		Verifier: verifier,
		Assert:   minter,
		Routes: RouteTable{
			"/v1/feedback": {BaseURL: service.Origin(), Principal: []string{"sub", "account_id"}},
		},
	}

	anonymous := ask(t, options, http.MethodPost, "/v1/feedback/", map[string]string{
		"Accept": "application/json",
	})
	if anonymous.Code != http.StatusUnauthorized {
		t.Fatalf("an anonymous caller to /v1/feedback was answered %d, want 401. A route with no scopes still requires a verified principal.", anonymous.Code)
	}
	if got := anonymous.Header().Get("Content-Type"); got != problemContentType {
		t.Errorf("the refusal's Content-Type is %q, want %q", got, problemContentType)
	}
	if !strings.Contains(anonymous.Body.String(), "a bearer token is required") {
		t.Errorf("the refusal body %q does not say a bearer token is required", anonymous.Body.String())
	}
	if service.Count() != 0 {
		t.Errorf("the upstream received %d request(s) for an anonymous caller", service.Count())
	}

	const subject = "feedback-user-1"
	const account = "cd000000-0000-4000-8000-000000000004"
	verified := fixture.Mint(t, testkeys.Claims{
		Subject:   subject,
		ExpiresIn: testkeys.Valid,
		Scope:     "invoices:read",
		AccountID: account,
	})
	rec := ask(t, options, http.MethodPost, "/v1/feedback/", map[string]string{
		"Authorization": bearer(verified),
		"X-Account-Id":  "attacker-chosen-account",
		"Accept":        "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("a verified caller holding no feedback scope was answered %d, want 200. The scope gate must stay off for a route that declares no scopes.", rec.Code)
	}
	if service.Count() != 1 {
		t.Fatalf("the upstream received %d request(s) for the verified caller, want 1", service.Count())
	}

	seen := service.Last(t)
	compact := seen.Header.Get(AssertionHeader)
	if compact == "" {
		t.Fatalf("the upstream saw no %s header, so feedback cannot learn who called", AssertionHeader)
	}
	decoded := decodeAssertion(t, compact)
	decoded.verify(t, minter.key.Public)
	if got := decoded.Claims["aud"]; got != service.Origin() {
		t.Errorf("aud is %v, want the feedback base URL %s", got, service.Origin())
	}
	if got := decoded.Claims["sub"]; got != subject {
		t.Errorf("sub is %v, want the verified token's subject %q", got, subject)
	}
	if got := decoded.Claims["account_id"]; got != account {
		t.Errorf("account_id is %v, want the verified token's account %q — a client-supplied X-Account-Id is not a source of identity", got, account)
	}
	if got := seen.Header.Get("X-Account-Id"); got != "" {
		t.Errorf("the upstream saw X-Account-Id %q; caller headers outside the allowlist must not cross the edge", got)
	}
	if got := seen.Header.Get("Authorization"); got != "" {
		t.Errorf("the upstream saw Authorization %q; the caller's own bearer must not cross the edge", got)
	}
}

func TestAPublicRouteCannotDeclareScopes(t *testing.T) {
	_, err := ValidateRouteTable(RouteTable{
		"/v1/catalog": {BaseURL: "http://catalog:8080", Public: true, Scopes: []string{"catalog:read"}},
	})
	if err == nil {
		t.Fatalf("a public route that declares scopes was accepted, and a public route has no verified caller to check a scope against")
	}
}
