package httpapi

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anywaye/gateway/internal/ratelimit"
)

func TestTheAssertionJWKSPublishesTheKeyThatSignsAssertions(t *testing.T) {
	minter := testMinter(t)

	rec := ask(t, Options{Assert: minter}, http.MethodGet, "/.well-known/assertion-jwks.json", map[string]string{
		"Accept": "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200: %s", "/.well-known/assertion-jwks.json", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type is %q, want application/json", got)
	}

	var document struct {
		Keys []struct {
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &document); err != nil {
		t.Fatalf("the document is not a JWKS: %v (%s)", err, rec.Body.String())
	}
	if len(document.Keys) != 1 {
		t.Fatalf("the document has %d key(s), want 1: %s", len(document.Keys), rec.Body.String())
	}
	published := document.Keys[0]
	want, err := minter.PublicJWK()
	if err != nil {
		t.Fatalf("PublicJWK refused: %v", err)
	}
	if published.Kty != want.Kty || published.N != want.N || published.E != want.E || published.Alg != want.Alg || published.Use != want.Use {
		t.Errorf("published key %+v differs from the minter's %+v", published, want)
	}
	if published.Kid != minter.KeyID() {
		t.Errorf("kid is %q, want the minter's KeyID %q", published.Kid, minter.KeyID())
	}
	if published.Alg != "RS256" {
		t.Errorf("alg is %q, want RS256", published.Alg)
	}
	if published.Use != "sig" {
		t.Errorf("use is %q, want sig", published.Use)
	}

	compact, err := minter.Mint(principal(map[string]any{"sub": "user-1"}), AssertionSubject{Audience: "http://feedback:8080", Claims: []string{"sub"}})
	if err != nil {
		t.Fatalf("Mint refused: %v", err)
	}
	decoded := decodeAssertion(t, compact)
	if got := decoded.Header["kid"]; got != published.Kid {
		t.Fatalf("the assertion's kid is %v, want the published kid %q", got, published.Kid)
	}
	modulus, err := base64.RawURLEncoding.DecodeString(published.N)
	if err != nil {
		t.Fatalf("published n is not base64url: %v", err)
	}
	exponent, err := base64.RawURLEncoding.DecodeString(published.E)
	if err != nil {
		t.Fatalf("published e is not base64url: %v", err)
	}
	verifier := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(new(big.Int).SetBytes(exponent).Int64())}
	decoded.verify(t, verifier)
}

func TestTheAssertionJWKSIsPublicAndOnlyAnswersGET(t *testing.T) {
	minter := testMinter(t)
	options := Options{Assert: minter}

	anonymous := ask(t, options, http.MethodGet, "/.well-known/assertion-jwks.json", nil)
	if anonymous.Code != http.StatusOK {
		t.Fatalf("an anonymous GET %s = %d, want 200: a discovery document has no caller credential", "/.well-known/assertion-jwks.json", anonymous.Code)
	}
	garbage := ask(t, options, http.MethodGet, "/.well-known/assertion-jwks.json", map[string]string{"Authorization": "Bearer not-a-token"})
	if garbage.Code != http.StatusOK {
		t.Errorf("a GET with a garbage Authorization = %d, want 200 — no auth gate is mounted here", garbage.Code)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			rec := ask(t, options, method, "/.well-known/assertion-jwks.json", nil)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404 — the discovery document is GET only", method, "/.well-known/assertion-jwks.json", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Errorf("%s Content-Type is %q, want application/json", method, got)
			}
			if got := strings.TrimSpace(rec.Body.String()); got != `{"error":"not_found","message":"no such route"}` {
				t.Errorf("%s body is %s, want the v0 not-found envelope", method, got)
			}
		})
	}
}

func TestTheAssertionJWKSDoesNotCollideWithIdentityDiscovery(t *testing.T) {
	backend := newUpstream(t, nil)
	minter := testMinter(t)
	handler, err := New(Options{Assert: minter, VHosts: VHostTable{"auth.anywaye.test": {BaseURL: backend.Origin()}}})
	if err != nil {
		t.Fatalf("New refused: %v", err)
	}

	gatewayRequest := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/assertion-jwks.json", nil)
	gatewayRequest.Host = "auth.anywaye.test"
	gatewayRec := httptest.NewRecorder()
	handler.ServeHTTP(gatewayRec, gatewayRequest)
	if gatewayRec.Code != http.StatusOK {
		t.Fatalf("GET %s through the identity vhost = %d, want gateway's 200", "/.well-known/assertion-jwks.json", gatewayRec.Code)
	}
	if backend.Count() != 0 {
		t.Fatalf("the identity backend received %d request(s) for gateway's own discovery path", backend.Count())
	}

	identityRequest := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/.well-known/jwks.json", nil)
	identityRequest.Host = "auth.anywaye.test"
	identityRec := httptest.NewRecorder()
	handler.ServeHTTP(identityRec, identityRequest)
	if identityRec.Code != http.StatusOK {
		t.Fatalf("GET identity's discovery path through its vhost = %d, want the backend's 200", identityRec.Code)
	}
	if backend.Count() != 1 {
		t.Fatalf("the identity backend received %d request(s) for its own discovery path, want 1", backend.Count())
	}
}

func TestTheAssertionJWKSPublishesAnEmptySetWithNoKey(t *testing.T) {
	rec := ask(t, Options{}, http.MethodGet, "/.well-known/assertion-jwks.json", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no configured key = %d, want 200", "/.well-known/assertion-jwks.json", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type is %q, want application/json", got)
	}
	if got := string(rec.Body.Bytes()); got != `{"keys":[]}` {
		t.Errorf("body is %s, want {\"keys\":[]}", got)
	}
}

func TestTheAssertionJWKSPublishesOnlyWhileTheLimiterAllows(t *testing.T) {
	store, err := ratelimit.NewMemoryStore(0)
	if err != nil {
		t.Fatalf("building the counter store: %v", err)
	}
	limiter, err := ratelimit.NewLimiter(ratelimit.Options{
		Limit:  1,
		Window: ratelimit.DefaultWindow,
		Store:  store,
		Exempt: isProbePath,
	}, RateLimitRefuser)
	if err != nil {
		t.Fatalf("building the limiter: %v", err)
	}

	options := Options{Assert: testMinter(t), Limiter: limiter}
	first := ask(t, options, http.MethodGet, "/.well-known/assertion-jwks.json", nil)
	if first.Code != http.StatusOK {
		t.Fatalf("the first GET = %d, want 200", first.Code)
	}
	second := ask(t, options, http.MethodGet, "/.well-known/assertion-jwks.json", nil)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("the second GET = %d, want 429 — a public discovery document is still counted", second.Code)
	}
}
