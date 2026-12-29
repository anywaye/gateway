package httpapi

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/anywaye/gateway/internal/api"
)

// CORSConfig is the exact-origin allowlist for the `/v1/*` API surface.
//
// The allowlist is operator-owned deployment configuration, not a claim about
// the caller: a browser's registered origins live in identity, and this gateway
// decides which of them may read its answers from a script. An origin is stored
// as the string the browser sends, so the comparison is exact — a suffix rule
// would answer `https://app.example.com.evil.test` with the API's data.
//
// A nil config, or one with no origins, is the fail-closed default: no CORS
// header is written on any response and no preflight is answered specially.
// Native and desktop clients, which send no `Origin`, are untouched either way.
type CORSConfig struct {
	allowed map[string]struct{}
}

// NewCORSConfig parses CORS_ALLOW_ORIGINS, a comma-separated list of exact
// browser origins, and refuses the whole list when any entry is not one.
//
// Only absolute `https://host[:port]` origins are accepted, plus plain `http`
// on a loopback host for local development. A path, query, fragment, userinfo,
// wildcard or bare hostname is refused at startup rather than ignored: an
// operator who wrote `https://app.example.com/*` meant to allow a browser and
// a gateway that started anyway would answer that browser with no headers and
// no explanation. Empty and whitespace-only values are unset, which is what an
// unset variable looks like in a compose file.
func NewCORSConfig(raw string) (*CORSConfig, error) {
	if trimSpace(raw) == "" {
		return nil, nil
	}

	allowed := make(map[string]struct{})
	for _, entry := range strings.Split(raw, ",") {
		origin := trimSpace(entry)
		if err := checkCORSOrigin(origin); err != nil {
			return nil, fmt.Errorf("%w: CORS_ALLOW_ORIGINS: %v", ErrNotConfigured, err)
		}
		allowed[origin] = struct{}{}
	}
	return &CORSConfig{allowed: allowed}, nil
}

func checkCORSOrigin(origin string) error {
	if origin == "" || strings.Contains(origin, "*") {
		return fmt.Errorf("%q is not an exact origin; wildcards and empty entries are refused", origin)
	}

	parsed, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("%q is not an absolute origin: %v", origin, err)
	}
	switch {
	case parsed.Scheme != "https" && parsed.Scheme != "http":
		return fmt.Errorf("%q must use https, or http only on loopback", origin)
	case parsed.Opaque != "" || parsed.User != nil || parsed.Host == "":
		return fmt.Errorf("%q must be a scheme and a host with no userinfo", origin)
	case parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.RawFragment != "":
		return fmt.Errorf("%q must have no path, query or fragment", origin)
	case parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()):
		return fmt.Errorf("%q may use http only on loopback; every other origin must use https", origin)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func corsMiddleware(next http.Handler, config *CORSConfig) http.Handler {
	if config == nil || len(config.allowed) == 0 {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := NormaliseRequestPath(r.URL.EscapedPath())
		if !strings.HasPrefix(path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}

		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		_, allowed := config.allowed[origin]
		preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
		if !allowed {
			if preflight {
				writeProblem(w, r, Problem{
					Status: http.StatusForbidden,
					Code:   api.ProblemCodeForbidden,
					Detail: "this origin is not allowed to call the API",
				})
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		if preflight {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "authorization, content-type, accept, idempotency-key")
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
