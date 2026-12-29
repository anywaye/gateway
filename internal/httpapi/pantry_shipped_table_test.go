package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/anywaye/gateway/internal/auth"
	"github.com/anywaye/gateway/internal/testkeys"
)

const feedbackBaseURL = "http://feedback.feedback.svc.cluster.local:8080"

var shippedTableFiles = []string{
	"../../docker-compose.yml",
	"../../chart/values.yaml",
}

func shippedRouteTableDoc(t *testing.T, path string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("cannot read the shipped table %s: %v", path, err)
	}

	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimPrefix(trimmed, "#")
		trimmed = strings.TrimSpace(trimmed)
		value, ok := strings.CutPrefix(trimmed, "ROUTE_TABLE:")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			return value[1 : len(value)-1]
		}
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			inner := value[1 : len(value)-1]
			inner = strings.ReplaceAll(inner, `\/`, `/`)
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			return inner
		}
		t.Fatalf("%s carries a ROUTE_TABLE in neither single nor double quotes: %q", path, value)
	}

	t.Fatalf("%s names no ROUTE_TABLE at all", path)
	return ""
}

func shippedEnvValues(t *testing.T, path, name string) []string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}

	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimPrefix(trimmed, "#")
		trimmed = strings.TrimSpace(trimmed)
		value, ok := strings.CutPrefix(trimmed, name+":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		value = strings.Trim(value, `"'`)
		out = append(out, value)
	}
	return out
}

func TestShippedTablesKeepAssertionTTLAtOrUnderTheCeiling(t *testing.T) {
	for _, file := range shippedTableFiles {
		t.Run(file, func(t *testing.T) {
			values := shippedEnvValues(t, file, "ASSERTION_TTL_MS")
			if len(values) == 0 {
				t.Fatalf("%s sets no ASSERTION_TTL_MS alongside its assertion principal entries", file)
			}
			for _, value := range values {
				milliseconds, err := strconv.Atoi(value)
				if err != nil || milliseconds < 1 {
					t.Fatalf("%s sets ASSERTION_TTL_MS=%q, which is not a whole number of milliseconds", file, value)
				}
				if milliseconds > int(MaxAssertionTTL.Milliseconds()) {
					t.Fatalf("%s sets ASSERTION_TTL_MS=%q, above the %s ceiling an upstream verifies against", file, value, MaxAssertionTTL)
				}
			}

			if names := shippedEnvValues(t, file, "ASSERTION_SIGNING_KEY_FILE"); len(names) == 0 {
				t.Fatalf("%s declares principal entries but names no ASSERTION_SIGNING_KEY_FILE — with no key no assertion is minted on any route", file)
			}
		})
	}
}

func TestShippedFeedbackRoutesRequireAuthenticationWithoutAScopeGate(t *testing.T) {
	for _, file := range shippedTableFiles {
		t.Run(file, func(t *testing.T) {
			table, err := ParseRouteTable(shippedRouteTableDoc(t, file))
			if err != nil {
				t.Fatalf("the shipped table in %s does not boot: %v", file, err)
			}

			feedback, ok := table["/v1/feedback"]
			if !ok {
				t.Fatalf("%s names no /v1/feedback route", file)
			}
			if feedback.Public {
				t.Errorf("%s /v1/feedback is public, so an anonymous caller reaches feedback. A bearer token is required for this phase.", file)
			}
			if feedback.Scopes != nil {
				t.Errorf("%s /v1/feedback declares scopes %v, which engages the generic scope gate. Omit the field instead.", file, feedback.Scopes)
			}
			if feedback.BaseURL != feedbackBaseURL {
				t.Errorf("%s /v1/feedback points at %q, want %q", file, feedback.BaseURL, feedbackBaseURL)
			}
			if want := []string{"sub", "account_id", "kind", "scope"}; !reflect.DeepEqual(feedback.Principal, want) {
				t.Fatalf("%s /v1/feedback declares principal %v, want %v — feedback needs sub and account_id to identify the caller, kind to record service_principal, and scope to require feedback:write", file, feedback.Principal, want)
			}
			if feedback.StripPrefix == nil || *feedback.StripPrefix {
				t.Errorf("%s /v1/feedback strips its matched prefix by default, so the upstream receives / instead of /v1/feedback; declare stripPrefix: false", file)
			}

			const subject = "feedback-user-1"
			const account = "cd000000-0000-4000-8000-000000000005"
			minter := testMinter(t)
			proxy := newRouteProxy(proxyOptions{Routes: table, Assertion: minter})

			shippedRoute, ok := ResolveRoute(table, "/v1/feedback/")
			if !ok || shippedRoute.Prefix != "/v1/feedback" {
				t.Fatalf("%s: /v1/feedback/ does not resolve to the feedback prefix", file)
			}
			caller := Principal{Sub: subject, Claims: auth.ClaimsFrom(map[string]any{"sub": subject, "account_id": account})}
			shippedJWS, err := proxy.assertionFor(withPrincipal(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/feedback/", nil), caller), shippedRoute)
			if err != nil {
				t.Fatalf("%s: minting for the shipped feedback route failed: %v", file, err)
			}
			if shippedJWS == "" {
				t.Fatalf("%s: the shipped feedback route minted nothing", file)
			}
			shippedClaims := decodeAssertion(t, shippedJWS)
			shippedClaims.verify(t, minter.key.Public)
			if got := shippedClaims.Claims["aud"]; got != feedbackBaseURL {
				t.Errorf("%s: the shipped assertion's aud is %v, want the feedback base URL %q", file, got, feedbackBaseURL)
			}
			if got := shippedClaims.Claims["sub"]; got != subject {
				t.Errorf("%s: the shipped assertion's sub is %v, want %q", file, got, subject)
			}
			if got := shippedClaims.Claims["account_id"]; got != account {
				t.Errorf("%s: the shipped assertion's account_id is %v, want %q", file, got, account)
			}

			service := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"ok":true}`))
			})
			routedTarget := feedback
			routedTarget.BaseURL = service.Origin()
			routed := RouteTable{"/v1/feedback": routedTarget}

			fixture := newJWKSFixture(t)
			verifier, err := authVerifierFor(t, fixture)
			if err != nil {
				t.Fatalf("building the verifier: %v", err)
			}
			options := Options{Verifier: verifier, Routes: routed, Assert: minter}

			anonymous := ask(t, options, http.MethodPost, "/v1/feedback/", map[string]string{
				"Accept": "application/json",
			})
			if anonymous.Code != http.StatusUnauthorized {
				t.Fatalf("%s: an anonymous caller to /v1/feedback was answered %d, want 401", file, anonymous.Code)
			}
			if service.Count() != 0 {
				t.Errorf("%s: the upstream received %d request(s) for an anonymous caller", file, service.Count())
			}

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
				t.Fatalf("%s: a verified caller with no feedback scope was answered %d, want 200", file, rec.Code)
			}
			if service.Count() != 1 {
				t.Fatalf("%s: the upstream received %d request(s) for the verified caller, want 1", file, service.Count())
			}

			seen := service.Last(t)
			compact := seen.Header.Get(AssertionHeader)
			if compact == "" {
				t.Fatalf("%s: the upstream saw no %s header", file, AssertionHeader)
			}
			decoded := decodeAssertion(t, compact)
			decoded.verify(t, minter.key.Public)
			if got := decoded.Claims["aud"]; got != service.Origin() {
				t.Errorf("%s: aud is %v, want the routed feedback base URL %s", file, got, service.Origin())
			}
			if got := decoded.Claims["sub"]; got != subject {
				t.Errorf("%s: sub is %v, want the verified token's subject %q", file, got, subject)
			}
			if got := decoded.Claims["account_id"]; got != account {
				t.Errorf("%s: account_id is %v, want the verified token's account %q, not a client-supplied X-Account-Id", file, got, account)
			}
			if got := seen.Header.Get("X-Account-Id"); got != "" {
				t.Errorf("%s: the upstream saw X-Account-Id %q; caller headers outside the allowlist must not cross the edge", file, got)
			}
			if got := seen.Header.Get("Authorization"); got != "" {
				t.Errorf("%s: the upstream saw Authorization %q; the caller's own bearer must not cross the edge", file, got)
			}

			if strings.Contains(file, "values.yaml") {
				issuers := shippedEnvValues(t, file, "ASSERTION_ISSUER")
				if len(issuers) != 1 || issuers[0] != "https://api.anywaye.com" {
					t.Errorf("%s sets ASSERTION_ISSUER to %v, want exactly [https://api.anywaye.com]", file, issuers)
				}
			}
		})
	}
}

func TestShippedTablesNameNoPantryOrWidgetPrefix(t *testing.T) {
	for _, file := range shippedTableFiles {
		t.Run(file, func(t *testing.T) {
			table, err := ParseRouteTable(shippedRouteTableDoc(t, file))
			if err != nil {
				t.Fatalf("the shipped table in %s does not boot: %v", file, err)
			}

			for prefix := range table {
				lower := strings.ToLower(prefix)
				if strings.Contains(lower, "pantry") || strings.Contains(lower, "widget") {
					t.Errorf("%s still ships %q; the pantry service is unused and the widget route is gone", file, prefix)
				}
			}

			feedback, ok := table["/v1/feedback"]
			if !ok {
				t.Fatalf("%s names no /v1/feedback route", file)
			}
			if feedback.Public {
				t.Errorf("%s /v1/feedback is public, so an anonymous caller reaches feedback", file)
			}
			if feedback.Scopes != nil {
				t.Errorf("%s /v1/feedback declares scopes %v, which engages the scope gate", file, feedback.Scopes)
			}
			if want := []string{"sub", "account_id", "kind", "scope"}; !reflect.DeepEqual(feedback.Principal, want) {
				t.Errorf("%s /v1/feedback declares principal %v, want %v", file, feedback.Principal, want)
			}
			if feedback.BaseURL != feedbackBaseURL {
				t.Errorf("%s /v1/feedback points at %q, want %q", file, feedback.BaseURL, feedbackBaseURL)
			}
		})
	}
}
