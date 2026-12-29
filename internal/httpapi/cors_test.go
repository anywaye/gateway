package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

const (
	corsAllowedOrigin = "https://app.example.com"
	corsSecondOrigin  = "https://console.example.com"
	corsDeniedOrigin  = "https://evil.example"
)

func corsConfig(t *testing.T, vars map[string]string) Config {
	t.Helper()

	if vars == nil {
		vars = map[string]string{}
	}
	vars["IDENTITY_JWKS_URL"] = newJWKSFixture(t).URL

	config, err := RuntimeOptions(mapEnv(vars))
	if err != nil {
		t.Fatalf("RuntimeOptions refused a CORS environment %v: %v", vars, err)
	}
	t.Cleanup(config.CloseResources)
	return config
}

func corsAsk(t *testing.T, options Options, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	handler, err := New(options)
	if err != nil {
		t.Fatalf("New refused the gateway: %v", err)
	}

	request := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, request)
	return rec
}

func corsUpstreamConfig(t *testing.T, vars map[string]string) (Config, *upstream) {
	t.Helper()

	service := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/bad" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	vars["ROUTE_TABLE"] = fmt.Sprintf(
		`{"/v1/ok":{"baseUrl":%q,"public":true,"stripPrefix":false},"/v1/bad":{"baseUrl":%q,"public":true,"stripPrefix":false}}`,
		service.Origin(), service.Origin(),
	)
	return corsConfig(t, vars), service
}

func assertCORSActual(t *testing.T, rec *httptest.ResponseRecorder, origin string) {
	t.Helper()

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
		t.Errorf("Access-Control-Allow-Origin is %q, want the exact origin %q", got, origin)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Errorf("Vary is %q, want Origin — a cache must not serve one origin's answer to another", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("Access-Control-Allow-Credentials is %q, want it absent — this is bearer-token traffic, not cookies", got)
	}
}

func assertNoCORS(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	for _, name := range []string{
		"Access-Control-Allow-Origin", "Vary", "Access-Control-Allow-Methods",
		"Access-Control-Allow-Headers", "Access-Control-Max-Age", "Access-Control-Allow-Credentials",
	} {
		if got := rec.Header().Get(name); got != "" {
			t.Errorf("%s is %q on a response that must carry no CORS at all", name, got)
		}
	}
}

func assertCORSPreflight(t *testing.T, rec *httptest.ResponseRecorder, origin string) {
	t.Helper()

	assertCORSActual(t, rec, origin)

	methods := rec.Header().Get("Access-Control-Allow-Methods")
	for _, method := range []string{"GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"} {
		if !strings.Contains(methods, method) {
			t.Errorf("Access-Control-Allow-Methods is %q, which does not cover %s", methods, method)
		}
	}

	headers := rec.Header().Get("Access-Control-Allow-Headers")
	lowered := strings.ToLower(headers)
	for _, name := range []string{"authorization", "content-type", "accept", "idempotency-key"} {
		if !strings.Contains(lowered, name) {
			t.Errorf("Access-Control-Allow-Headers is %q, which does not cover %s", headers, name)
		}
	}

	age, err := strconv.Atoi(rec.Header().Get("Access-Control-Max-Age"))
	if err != nil || age < 1 {
		t.Errorf("Access-Control-Max-Age is %q, want a positive number of seconds", rec.Header().Get("Access-Control-Max-Age"))
	}
}

func TestCORSIsOffWhenNothingConfiguredIt(t *testing.T) {
	config := corsConfig(t, nil)

	for _, tc := range []struct {
		name   string
		method string
		path   string
		status int
	}{
		{"a private API route", http.MethodGet, "/v1/me", http.StatusUnauthorized},
		{"an API preflight", http.MethodOptions, "/v1/me", http.StatusUnauthorized},
		{"liveness", http.MethodGet, "/healthz", http.StatusOK},
		{"readiness", http.MethodGet, "/readyz", http.StatusOK},
		{"the auth surface", http.MethodGet, "/auth/me", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := corsAsk(t, config.Options, tc.method, tc.path, map[string]string{
				"Origin":                        corsAllowedOrigin,
				"Access-Control-Request-Method": "GET",
			})

			if rec.Code != tc.status {
				t.Errorf("status is %d, want %d; body: %s", rec.Code, tc.status, rec.Body.String())
			}
			assertNoCORS(t, rec)
		})
	}
}

func TestCORSHeadersWrapEveryKindOfV1Answer(t *testing.T) {
	config, _ := corsUpstreamConfig(t, map[string]string{"CORS_ALLOW_ORIGINS": corsAllowedOrigin})

	for _, tc := range []struct {
		name    string
		method  string
		path    string
		status  int
		headers map[string]string
		body    string
	}{
		{
			name: "a 401 problem document", method: http.MethodGet, path: "/v1/me",
			status: http.StatusUnauthorized, body: "application/problem+json",
		},
		{
			name: "a relayed 200", method: http.MethodGet, path: "/v1/ok",
			status: http.StatusOK, body: "application/json",
		},
		{
			name: "a 503 problem document", method: http.MethodGet, path: "/v1/bad",
			status: http.StatusServiceUnavailable, body: "application/problem+json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"Origin": corsAllowedOrigin}
			for name, value := range tc.headers {
				headers[name] = value
			}
			rec := corsAsk(t, config.Options, tc.method, tc.path, headers)

			if rec.Code != tc.status {
				t.Errorf("status is %d, want %d; body: %s", rec.Code, tc.status, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tc.body {
				t.Errorf("Content-Type is %q, want %q", got, tc.body)
			}
			assertCORSActual(t, rec, corsAllowedOrigin)
		})
	}
}

func TestCORSHeadersWrapARouteRefusal(t *testing.T) {
	config, err := NewCORSConfig(corsAllowedOrigin)
	if err != nil {
		t.Fatalf("building the CORS config: %v", err)
	}

	rec := corsAsk(t, Options{CORS: config}, http.MethodOptions, "/v1/me", map[string]string{"Origin": corsAllowedOrigin})

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status is %d, want the reference's 404; body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type is %q, want application/json", got)
	}
	assertCORSActual(t, rec, corsAllowedOrigin)
}

type corsRefuseSecond struct{ calls int }

func (l *corsRefuseSecond) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.calls++
		if l.calls == 1 {
			next.ServeHTTP(w, r)
			return
		}
		RateLimitRefuser(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests for this window")
	})
}

func TestCORSHeadersSurviveAThrottledAnswer(t *testing.T) {
	config, err := NewCORSConfig(corsAllowedOrigin)
	if err != nil {
		t.Fatalf("building the CORS config: %v", err)
	}
	options := Options{CORS: config, Limiter: &corsRefuseSecond{}}
	headers := map[string]string{"Origin": corsAllowedOrigin}

	if first := corsAsk(t, options, http.MethodGet, "/v1/me", headers); first.Code == http.StatusTooManyRequests {
		t.Fatal("the fake limiter refused the first request, so the 429 assertion would be vacuous")
	}

	throttled := corsAsk(t, options, http.MethodGet, "/v1/me", headers)
	if throttled.Code != http.StatusTooManyRequests {
		t.Fatalf("status is %d, want 429; body: %s", throttled.Code, throttled.Body.String())
	}
	if got := throttled.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("Content-Type is %q on the 429, want application/problem+json", got)
	}
	assertCORSActual(t, throttled, corsAllowedOrigin)
}

func TestCORSPreflightIsAnsweredWithoutACredentialOrACounter(t *testing.T) {
	config, service := corsUpstreamConfig(t, map[string]string{
		"CORS_ALLOW_ORIGINS":  corsAllowedOrigin,
		"RATE_LIMIT_REQUESTS": "1",
	})

	for _, path := range []string{"/v1/me", "/v1/ok", "/v1/anything"} {
		t.Run(path, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				rec := corsAsk(t, config.Options, http.MethodOptions, path, map[string]string{
					"Origin":                        corsAllowedOrigin,
					"Access-Control-Request-Method": "PATCH",
				})

				if rec.Code != http.StatusNoContent {
					t.Errorf("preflight %d is %d, want 204; body: %s", i+1, rec.Code, rec.Body.String())
				}
				if rec.Body.Len() != 0 {
					t.Errorf("preflight has a body: %s", rec.Body.String())
				}
				assertCORSPreflight(t, rec, corsAllowedOrigin)
			}
		})
	}
	if calls := service.Count(); calls != 0 {
		t.Errorf("the upstream saw %d preflight(s); a preflight must be answered at the edge without reaching a service", calls)
	}
}

func TestCORSPreflightFromADisallowedOriginIsRefusedWithoutHeaders(t *testing.T) {
	config := corsConfig(t, map[string]string{"CORS_ALLOW_ORIGINS": corsAllowedOrigin})

	rec := corsAsk(t, config.Options, http.MethodOptions, "/v1/me", map[string]string{
		"Origin":                        corsDeniedOrigin,
		"Access-Control-Request-Method": "DELETE",
	})

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status is %d, want 403; body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("Content-Type is %q, want application/problem+json", got)
	}
	var problem struct {
		Code   string `json:"code"`
		Status int    `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("the refusal is not the problem envelope: %v; body: %s", err, rec.Body.String())
	}
	if problem.Code != "forbidden" || problem.Status != http.StatusForbidden {
		t.Errorf("the refusal is %+v, want code forbidden at status 403", problem)
	}
	assertNoCORS(t, rec)
}

func TestCORSActualAnswersForADisallowedOriginCarryNothing(t *testing.T) {
	config, _ := corsUpstreamConfig(t, map[string]string{"CORS_ALLOW_ORIGINS": corsAllowedOrigin})

	for _, tc := range []struct {
		name   string
		path   string
		status int
	}{
		{"a refused private route", "/v1/me", http.StatusUnauthorized},
		{"a relayed 200", "/v1/ok", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := corsAsk(t, config.Options, http.MethodGet, tc.path, map[string]string{"Origin": corsDeniedOrigin})

			if rec.Code != tc.status {
				t.Errorf("status is %d, want %d; the browser is not gateway's access-control decision", rec.Code, tc.status)
			}
			assertNoCORS(t, rec)
		})
	}
}

func TestCORSNeverTouchesAuthProbesOrRequestsWithoutAnOrigin(t *testing.T) {
	config := corsConfig(t, map[string]string{"CORS_ALLOW_ORIGINS": corsAllowedOrigin})

	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		status  int
	}{
		{"the auth surface", http.MethodGet, "/auth/me", map[string]string{"Origin": corsAllowedOrigin}, http.StatusNotFound},
		{"an auth preflight", http.MethodOptions, "/auth/login", map[string]string{"Origin": corsAllowedOrigin, "Access-Control-Request-Method": "POST"}, http.StatusNotFound},
		{"liveness", http.MethodGet, "/healthz", map[string]string{"Origin": corsAllowedOrigin}, http.StatusOK},
		{"readiness", http.MethodGet, "/readyz", map[string]string{"Origin": corsAllowedOrigin}, http.StatusOK},
		{"an API route with no Origin", http.MethodGet, "/v1/me", nil, http.StatusUnauthorized},
		{"an API preflight with no Origin", http.MethodOptions, "/v1/me", map[string]string{"Access-Control-Request-Method": "GET"}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := corsAsk(t, config.Options, tc.method, tc.path, tc.headers)

			if rec.Code != tc.status {
				t.Errorf("status is %d, want %d; body: %s", rec.Code, tc.status, rec.Body.String())
			}
			assertNoCORS(t, rec)
		})
	}
}

func TestCORSAllowsSeveralExactOriginsAndHTTPOnlyOnLoopback(t *testing.T) {
	for _, raw := range []string{
		corsAllowedOrigin,
		corsAllowedOrigin + "," + corsSecondOrigin,
		corsAllowedOrigin + ", http://localhost:3000",
		"http://127.0.0.1:3000",
		"http://[::1]:3000",
	} {
		t.Run(raw, func(t *testing.T) {
			config, err := RuntimeOptions(mapEnv(map[string]string{"CORS_ALLOW_ORIGINS": raw}))
			if err != nil {
				t.Fatalf("RuntimeOptions refused a valid allowlist %q: %v", raw, err)
			}
			t.Cleanup(config.CloseResources)
		})
	}

	config := corsConfig(t, map[string]string{
		"CORS_ALLOW_ORIGINS": corsAllowedOrigin + ", " + corsSecondOrigin,
	})
	for _, origin := range []string{corsAllowedOrigin, corsSecondOrigin} {
		rec := corsAsk(t, config.Options, http.MethodGet, "/v1/me", map[string]string{"Origin": origin})
		assertCORSActual(t, rec, origin)
	}
}

func TestCORSRefusesAMalformedAllowlistAtStartup(t *testing.T) {
	for _, raw := range []string{
		"*",
		"https://*",
		"https://*.example.com",
		"https://app.example.com/*",
		"app.example.com",
		"http://app.example.com",
		"http://identity.internal:8080",
		"ftp://app.example.com",
		"https://app.example.com/path",
		"https://app.example.com?x=1",
		"https://app.example.com/#fragment",
		"https://user:pass@app.example.com",
		"https://",
		"https://app.example.com,",
		"https://app.example.com,,https://other.example",
	} {
		t.Run(raw, func(t *testing.T) {
			config, err := RuntimeOptions(mapEnv(map[string]string{"CORS_ALLOW_ORIGINS": raw}))

			if err == nil {
				t.Fatalf("RuntimeOptions accepted %q. A value that cannot be an exact origin must refuse to boot rather than silently emit nothing", raw)
			}
			if !errors.Is(err, ErrNotConfigured) {
				t.Errorf("err is %v, which is not ErrNotConfigured — a caller cannot tell its own mistake from a defect", err)
			}
			if config.Close != nil {
				config.CloseResources()
				t.Error("a refused configuration still carries a closer to call")
			}
		})
	}
}
