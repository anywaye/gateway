package httpapi

import (
	"net/http"

	"github.com/anywaye/gateway/internal/api"
)

// AssertionJWKSPath is the public discovery document for gateway's assertion key.
const AssertionJWKSPath = "/.well-known/assertion-jwks.json"

// AssertionJWKS publishes the public half of the key that signs x-anywaye-principal.
//
// No credential is required: a verifier must fetch the key before it can check a
// caller, so a gate here would make verification circular. With no key configured
// the set is empty, matching the configuration that mints no assertion at all.
func (s *server) AssertionJWKS(w http.ResponseWriter, r *http.Request) {
	document := api.AssertionJWKS{Keys: []api.JSONWebKey{}}
	if s.assertion == nil {
		writeJSON(w, r, http.StatusOK, document)
		return
	}

	key, err := s.assertion.PublicJWK()
	if err != nil {
		writeJSON(w, r, http.StatusInternalServerError, api.V0Error{
			Error:   api.V0ErrorErrorInternalError,
			Message: "the assertion key could not be published",
		})
		return
	}

	document.Keys = []api.JSONWebKey{{
		Kty: key.Kty,
		N:   key.N,
		E:   key.E,
		Kid: s.assertion.KeyID(),
		Alg: key.Alg,
		Use: key.Use,
	}}
	writeJSON(w, r, http.StatusOK, document)
}
