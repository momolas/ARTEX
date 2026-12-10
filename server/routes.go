package server

import (
	"net/http"

	"github.com/Autumn-27/artex/server/perm"
)

// apiMux is the /api/ mux plus the permission recorded for each pattern.
// Routes are added with Server.handle. requirePerm applies the recorded
// permission and denies a pattern that has none, so a route added with a
// plain HandleFunc call answers 403 instead of being served.
type apiMux struct {
	*http.ServeMux
	perms map[string]perm.Perm
}

func newAPIMux() *apiMux {
	return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]perm.Perm{}}
}

// handle registers h for pattern and records the permission it needs.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, h)
}

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - perm.Public: allowed without a session;
//   - perm.Read / perm.Write / perm.Admin: requires a valid session or PAT
//     whose effective RBAC level covers the route's permission (401 without
//     credentials, 403 on insufficient role/scope or failed cookie CSRF).
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			p := mux.perms[pattern]
			switch p {
			case perm.Public:
			case perm.Read, perm.Write, perm.Admin:
				principal := principalFromRequest(r)
				if principal == nil {
					var err error
					principal, err = s.authenticateRequest(r)
					if err != nil {
						writeErr(w, 503, errDataSourceUnavailable)
						return
					}
					if principal == nil {
						writeErr(w, 401, "Unauthorized")
						return
					}
					if principal.AuthMethod == "cookie" && isMutatingMethod(r.Method) && !s.csrfValid(r) {
						writeErr(w, 403, "CSRF validation failed")
						return
					}
					r = r.WithContext(withPrincipal(r.Context(), principal))
				}
				if !principal.Can(p) {
					writeErr(w, 403, "Forbidden")
					return
				}
			default:
				writeErr(w, 403, "Forbidden")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
