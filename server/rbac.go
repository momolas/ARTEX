package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

const (
	sessionCookieName = "artex_session"
	csrfCookieName    = "artex_csrf"
	csrfHeaderName    = "X-CSRF-Token"
	routeGuardCookie  = "artex_token"
	patPrefix         = "atx_"
)

// AuthPrincipal identifies the authenticated user, effective capability level,
// and tenant company restriction for an incoming API request.
type AuthPrincipal struct {
	UserID       int64
	Username     string
	Role         string
	Scope        string // "read", "write", "admin"
	CompanyIDs   []int64
	Unrestricted bool
	AuthMethod   string // "bearer_jwt", "bearer_pat", "cookie"
	SessionID    string
	TokenID      int64
	Claims       *sessionClaims
}

type authPrincipalKey struct{}

// principalFromRequest returns the authenticated principal attached by middleware, or nil.
func principalFromRequest(r *http.Request) *AuthPrincipal {
	if r == nil {
		return nil
	}
	p, _ := r.Context().Value(authPrincipalKey{}).(*AuthPrincipal)
	return p
}

func rbacLevel(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case db.UserRoleAdmin:
		return 3
	case db.UserRoleOperator, db.TokenScopeWrite:
		return 2
	case db.UserRoleViewer, db.TokenScopeRead:
		return 1
	default:
		return 0
	}
}

// EffectiveLevel returns min(roleLevel, scopeLevel).
func (p *AuthPrincipal) EffectiveLevel() int {
	if p == nil {
		return 0
	}
	rl := rbacLevel(p.Role)
	if p.Scope == "" {
		return rl
	}
	sl := rbacLevel(p.Scope)
	if sl < rl {
		return sl
	}
	return rl
}

// Can reports whether the principal satisfies required permission req.
func (p *AuthPrincipal) Can(req perm.Perm) bool {
	if req == perm.Public {
		return true
	}
	if p == nil {
		return false
	}
	lvl := p.EffectiveLevel()
	switch req {
	case perm.Read:
		return lvl >= 1
	case perm.Write:
		return lvl >= 2
	case perm.Admin:
		return lvl >= 3
	default:
		return false
	}
}

// AllowsCompany reports whether the principal may access companyID.
func (p *AuthPrincipal) AllowsCompany(companyID int64) bool {
	if p == nil {
		return false
	}
	if p.Unrestricted {
		return true
	}
	if companyID <= 0 {
		return false
	}
	return slices.Contains(p.CompanyIDs, companyID)
}

// AllowsCompanyPtr reports whether the principal may access a nullable company_id.
func (p *AuthPrincipal) AllowsCompanyPtr(companyID *int64) bool {
	if p == nil {
		return false
	}
	if p.Unrestricted {
		return true
	}
	if companyID == nil {
		return false
	}
	return p.AllowsCompany(*companyID)
}

// AllowedCompanySet returns (companyIDs, unrestricted). For unit tests or
// callers without a principal in context, returns (nil, true) unless restricted.
func (p *AuthPrincipal) AllowedCompanySet() ([]int64, bool) {
	if p == nil {
		return nil, true
	}
	if p.Unrestricted {
		return nil, true
	}
	return slices.Clone(p.CompanyIDs), false
}

// TenantFilterFromRequest returns nil if unrestricted, or a non-nil pointer to
// the sorted allowed company ID slice if restricted.
func TenantFilterFromRequest(r *http.Request) *[]int64 {
	p := principalFromRequest(r)
	if p == nil || p.Unrestricted {
		return nil
	}
	cids := slices.Clone(p.CompanyIDs)
	if cids == nil {
		cids = []int64{}
	}
	return &cids
}

// rbacStore exposes user, company-membership, and API token lookups/writes
// used by auth & RBAC handlers. *db.DB satisfies this interface.
type rbacStore interface {
	GetUserByID(id int64) (*db.User, error)
	GetUserByUsername(username string) (*db.User, error)
	ListUsers() ([]db.User, error)
	CreateUser(n db.NewUser) (*db.User, error)
	UpdateUser(id int64, displayName string, email *string, role string) (*db.User, error)
	SetUserPassword(id int64, hash string) (bool, error)
	DisableUser(id int64) (bool, error)
	EnableUser(id int64) (bool, error)
	RevokeUserSessions(userID int64) (int64, error)
	TouchUserLastLogin(id int64) error
	GetUserCompanyIDs(userID int64) ([]int64, error)
	SetUserCompanies(userID int64, companyIDs []int64) error
	CreateAPIToken(userID int64, name, prefix, hash, scope string, companyIDs []int64, expiresAt *time.Time) (*db.APIToken, error)
	LookupAPITokenByHash(hash string) (*db.APITokenLookup, error)
	ListAPITokens(userID int64) ([]db.APIToken, error)
	RevokeAPIToken(userID, tokenID int64) (bool, error)
	TouchAPIToken(tokenID int64)
}

func (s *Server) rbacStore() rbacStore {
	if s.rbac != nil {
		return s.rbac
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

func hashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateRandomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func generatePAT() (raw, prefix, hash string, err error) {
	secret, err := generateRandomHex(24)
	if err != nil {
		return "", "", "", err
	}
	raw = patPrefix + secret
	prefix = raw[:12]
	hash = hashAPIToken(raw)
	return raw, prefix, hash, nil
}

func intersectCompanyIDs(a, b []int64) []int64 {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := make(map[int64]struct{}, len(b))
	for _, id := range b {
		set[id] = struct{}{}
	}
	var out []int64
	for _, id := range a {
		if _, ok := set[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

// extractRequestCredential resolves (token, source) from Authorization: Bearer first,
// then the HttpOnly session cookie. If Authorization: Bearer is present, it NEVER
// falls back to the cookie. artex_token cookie and URL query tokens are ignored.
func extractRequestCredential(r *http.Request) (tok string, method string) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer "), "bearer"
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		return c.Value, "cookie"
	}
	return "", ""
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func (s *Server) csrfValid(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	hdr := r.Header.Get(csrfHeaderName)
	if hdr == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(hdr)) != 1 {
		return false
	}
	if r.Header.Get("Origin") != "" {
		return s.originMatchesRequest(r) || loopbackOrigin(r)
	}
	return true
}

// authenticateRequest resolves the caller's AuthPrincipal from Bearer (JWT or
// atx_ PAT) or HttpOnly artex_session cookie. Returns nil, nil when missing or
// invalid; returns non-nil err only on backing store outage (503).
func (s *Server) authenticateRequest(r *http.Request) (*AuthPrincipal, error) {
	tok, src := extractRequestCredential(r)
	if tok == "" {
		return nil, nil
	}
	if src == "bearer" && strings.HasPrefix(tok, patPrefix) {
		return s.authenticatePAT(tok)
	}
	claims, err := s.checkSession(tok)
	if err != nil || claims == nil {
		return nil, err
	}
	return s.principalFromClaims(claims, src)
}

func (s *Server) authenticatePAT(raw string) (*AuthPrincipal, error) {
	store := s.rbacStore()
	if store == nil {
		return nil, errNoSessionStore
	}
	res, err := store.LookupAPITokenByHash(hashAPIToken(raw))
	if err != nil {
		logSessionStoreError("api token lookup", err)
		return nil, err
	}
	if res == nil || res.UserDisabled || res.Token.RevokedAt != nil {
		return nil, nil
	}
	if res.Token.ExpiresAt != nil && !time.Now().Before(*res.Token.ExpiresAt) {
		return nil, nil
	}
	store.TouchAPIToken(res.Token.ID)

	p := &AuthPrincipal{
		UserID:     res.Token.UserID,
		Username:   res.Username,
		Role:       res.Role,
		Scope:      res.Token.Scope,
		AuthMethod: "bearer_pat",
		TokenID:    res.Token.ID,
	}
	if p.Role == "" {
		p.Role = db.UserRoleOperator
	}
	switch {
	case len(res.Token.CompanyIDs) > 0:
		if p.Role == db.UserRoleAdmin {
			p.CompanyIDs = slices.Clone(res.Token.CompanyIDs)
		} else {
			p.CompanyIDs = intersectCompanyIDs(res.UserCompanyIDs, res.Token.CompanyIDs)
		}
		p.Unrestricted = false
	case p.Role == db.UserRoleAdmin:
		p.Unrestricted = true
	default:
		p.CompanyIDs = slices.Clone(res.UserCompanyIDs)
		p.Unrestricted = false
	}
	return p, nil
}

func (s *Server) principalFromClaims(claims *sessionClaims, src string) (*AuthPrincipal, error) {
	method := "bearer_jwt"
	if src == "cookie" {
		method = "cookie"
	}
	role := claims.Role
	if role == "" {
		role = db.UserRoleAdmin
	}
	p := &AuthPrincipal{
		UserID:     claims.UID,
		Username:   claims.Subject,
		Role:       role,
		Scope:      db.TokenScopeAdmin,
		AuthMethod: method,
		SessionID:  claims.ID,
		Claims:     claims,
	}
	store := s.rbacStore()
	if store != nil && !(claims.UID == 0 && strings.EqualFold(claims.Subject, artexUsername)) {
		var u *db.User
		var err error
		if claims.UID > 0 {
			u, err = store.GetUserByID(claims.UID)
		} else if claims.Subject != "" {
			u, err = store.GetUserByUsername(claims.Subject)
		}
		if err != nil {
			logSessionStoreError("user lookup", err)
			return nil, err
		}
		if u != nil {
			if u.DisabledAt != nil {
				return nil, nil
			}
			p.UserID = u.ID
			p.Username = u.Username
			if u.Role != "" {
				p.Role = u.Role
			} else if u.IsBreakGlass {
				p.Role = db.UserRoleAdmin
			}
			switch p.Role {
			case db.UserRoleAdmin:
				p.Scope = db.TokenScopeAdmin
				p.Unrestricted = true
			case db.UserRoleOperator:
				p.Scope = db.TokenScopeWrite
				cids, err := store.GetUserCompanyIDs(u.ID)
				if err != nil {
					return nil, err
				}
				p.CompanyIDs = cids
			case db.UserRoleViewer:
				p.Scope = db.TokenScopeRead
				cids, err := store.GetUserCompanyIDs(u.ID)
				if err != nil {
					return nil, err
				}
				p.CompanyIDs = cids
			}
			return p, nil
		}
		// Non-ARTEX user missing from users table is invalid.
		if !strings.EqualFold(claims.Subject, artexUsername) {
			return nil, nil
		}
	}
	// Fallback when no DB store is wired (unit tests / break-glass ARTEX).
	switch p.Role {
	case db.UserRoleAdmin:
		p.Scope = db.TokenScopeAdmin
		p.Unrestricted = true
	case db.UserRoleOperator:
		p.Scope = db.TokenScopeWrite
	case db.UserRoleViewer:
		p.Scope = db.TokenScopeRead
	}
	return p, nil
}

func withPrincipal(ctx context.Context, p *AuthPrincipal) context.Context {
	if p == nil {
		return ctx
	}
	if p.Claims != nil {
		ctx = context.WithValue(ctx, sessionClaimsKey{}, p.Claims)
	}
	return context.WithValue(ctx, authPrincipalKey{}, p)
}

func (s *Server) setAuthCookies(w http.ResponseWriter, r *http.Request, sessionTok, csrfTok string) {
	secure := s.isHTTPS(r)
	maxAge := int(jwtTTL.Seconds())
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionTok,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfTok,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     routeGuardCookie,
		Value:    "1",
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

func (s *Server) clearAuthCookies(w http.ResponseWriter, r *http.Request) {
	secure := s.isHTTPS(r)
	for _, spec := range []struct {
		name     string
		httpOnly bool
	}{
		{sessionCookieName, true},
		{csrfCookieName, false},
		{routeGuardCookie, false},
	} {
		http.SetCookie(w, &http.Cookie{
			Name:     spec.name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
			HttpOnly: spec.httpOnly,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	}
}

func taskAllowedByPrincipal(p *AuthPrincipal, t *Task) bool {
	if p == nil || p.Unrestricted || t == nil {
		return true
	}
	for _, cid := range t.lifecycleSnapshot().CompanyIDs {
		if p.AllowsCompany(cid) {
			return true
		}
	}
	return false
}

// requireTaskTenant checks whether the caller is authorized for taskID's company.
// When unauthorized, writes 403 and returns false. If the task is not found,
// lets the handler return 404.
func (s *Server) requireTaskTenant(w http.ResponseWriter, r *http.Request, taskID int64) bool {
	p := principalFromRequest(r)
	if p == nil || p.Unrestricted {
		return true
	}
	if s.m != nil {
		if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
			if !taskAllowedByPrincipal(p, t) {
				writeErr(w, http.StatusForbidden, "Forbidden: access to this task's company is denied")
				return false
			}
			return true
		}
		if s.m.pg != nil {
			t, err := s.m.pg.GetTask(taskID)
			if err != nil {
				writeInternalErr(w, "lookup task tenant", err)
				return false
			}
			if t == nil {
				return true
			}
			allowed := false
			for _, cid := range t.CompanyIDs {
				if p.AllowsCompany(cid) {
					allowed = true
					break
				}
			}
			if !allowed {
				writeErr(w, http.StatusForbidden, "Forbidden: access to this task's company is denied")
				return false
			}
		}
	}
	return true
}

func (s *Server) requireTaskObjTenant(w http.ResponseWriter, r *http.Request, t *Task) bool {
	p := principalFromRequest(r)
	if !taskAllowedByPrincipal(p, t) {
		writeErr(w, http.StatusForbidden, "Forbidden: access to this task's company is denied")
		return false
	}
	return true
}

// requireFindingTenant checks whether the caller is authorized for findingID.
func (s *Server) requireFindingTenant(w http.ResponseWriter, r *http.Request, findingID int64) bool {
	p := principalFromRequest(r)
	if p == nil || p.Unrestricted || s.m == nil || s.m.pg == nil {
		return true
	}
	ok, err := s.m.pg.FindingBelongsToAnyCompany(findingID, p.CompanyIDs)
	if err != nil {
		writeInternalErr(w, "lookup finding tenant", err)
		return false
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "Forbidden: finding outside user company scope")
		return false
	}
	return true
}

// requireCompanyTenant checks whether the caller may access companyID.
func (s *Server) requireCompanyTenant(w http.ResponseWriter, r *http.Request, companyID int64) bool {
	p := principalFromRequest(r)
	if p == nil || p.Unrestricted {
		return true
	}
	if !p.AllowsCompany(companyID) {
		writeErr(w, http.StatusForbidden, "Forbidden: company outside user scope")
		return false
	}
	return true
}

func (s *Server) allowedTrafficHostsForPrincipal(r *http.Request) ([]string, bool, error) {
	p := principalFromRequest(r)
	if p == nil || p.Unrestricted {
		return nil, false, nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, cid := range p.CompanyIDs {
		hosts, err := s.companyHosts(cid)
		if err != nil {
			return nil, true, err
		}
		for _, h := range hosts {
			key := strings.ToLower(strings.TrimSpace(h))
			if key == "" {
				continue
			}
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				out = append(out, h)
			}
		}
	}
	return out, true, nil
}

func (s *Server) credentialLive(tok, src string) bool {
	if tok == "" {
		return false
	}
	if src == "bearer" && strings.HasPrefix(tok, patPrefix) {
		p, err := s.authenticatePAT(tok)
		return err == nil && p != nil
	}
	return s.sessionOK(tok)
}
