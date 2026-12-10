package server

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) requireRBACStore(w http.ResponseWriter) rbacStore {
	if store := s.rbacStore(); store != nil {
		return store
	}
	writeErr(w, 503, errDataSourceUnavailable)
	return nil
}

// GET /api/auth/me — returns the signed-in principal's identity, role, and company bindings.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	var displayName string
	var email *string
	if store := s.rbacStore(); store != nil {
		var u *db.User
		if p.UserID > 0 {
			u, _ = store.GetUserByID(p.UserID)
		} else if p.Username != "" {
			u, _ = store.GetUserByUsername(p.Username)
		}
		if u != nil {
			displayName = u.DisplayName
			email = u.Email
		}
	}
	if displayName == "" {
		displayName = p.Username
	}
	cids := p.CompanyIDs
	if cids == nil {
		cids = []int64{}
	}
	writeJSON(w, 200, map[string]any{
		"id":           p.UserID,
		"username":     p.Username,
		"name":         displayName,
		"display_name": displayName,
		"email":        email,
		"role":         p.Role,
		"scope":        p.Scope,
		"company_ids":  cids,
		"unrestricted": p.Unrestricted,
		"auth_method":  p.AuthMethod,
	})
}

// GET /api/auth/tokens — lists the current user's Personal Access Tokens (never returns hashes).
func (s *Server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	uid := p.UserID
	if uid == 0 && p.Username != "" {
		if u, err := store.GetUserByUsername(p.Username); err == nil && u != nil {
			uid = u.ID
		}
	}
	if uid <= 0 {
		writeJSON(w, 200, map[string]any{"tokens": []db.APIToken{}})
		return
	}
	tokens, err := store.ListAPITokens(uid)
	if err != nil {
		writeInternalErr(w, "list api tokens", err)
		return
	}
	if tokens == nil {
		tokens = []db.APIToken{}
	}
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

// POST /api/auth/tokens — creates a scoped atx_ Personal Access Token for the current user.
func (s *Server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	uid := p.UserID
	if uid == 0 && p.Username != "" {
		if u, err := store.GetUserByUsername(p.Username); err == nil && u != nil {
			uid = u.ID
		}
	}
	if uid <= 0 {
		writeErr(w, 400, "Authenticated user has no database record")
		return
	}

	var req struct {
		Name          string  `json:"name"`
		Scope         string  `json:"scope"`
		CompanyIDs    []int64 `json:"company_ids"`
		ExpiresInDays int     `json:"expires_in_days"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeErr(w, 400, "Token name is required (1-128 chars)")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = db.TokenScopeRead
	}
	if !db.ValidTokenScope(scope) {
		writeErr(w, 400, "Invalid scope: expected read, write, or admin")
		return
	}
	if rbacLevel(scope) > p.EffectiveLevel() {
		writeErr(w, 403, "Forbidden: requested token scope exceeds your effective permission")
		return
	}
	for _, cid := range req.CompanyIDs {
		if cid <= 0 || (!p.Unrestricted && !slices.Contains(p.CompanyIDs, cid)) {
			writeErr(w, 403, "Forbidden: requested company_ids exceed your assigned scope")
			return
		}
	}
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		if req.ExpiresInDays > 3650 {
			writeErr(w, 400, "expires_in_days must be <= 3650")
			return
		}
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	raw, prefix, hash, err := generatePAT()
	if err != nil {
		writeInternalErr(w, "generate PAT", err)
		return
	}
	tok, err := store.CreateAPIToken(uid, name, prefix, hash, scope, req.CompanyIDs, expiresAt)
	if err != nil {
		writeInternalErr(w, "create api token", err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"token":     raw,
		"api_token": tok,
	})
}

// DELETE /api/auth/tokens/{id} — revokes a Personal Access Token owned by the caller (or any token for admin).
func (s *Server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid token id")
		return
	}
	ownerFilter := p.UserID
	if p.EffectiveLevel() >= 3 {
		ownerFilter = 0 // admins can revoke any token id
	}
	ok, err := store.RevokeAPIToken(ownerFilter, id)
	if err != nil {
		writeInternalErr(w, "revoke api token", err)
		return
	}
	if !ok {
		writeErr(w, 404, "Token not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// userWithCompanies bundles a user record with its assigned company IDs.
type userWithCompanies struct {
	db.User
	CompanyIDs []int64 `json:"company_ids"`
}

// GET /api/users — admin-only list of users and their company assignments.
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	users, err := store.ListUsers()
	if err != nil {
		writeInternalErr(w, "list users", err)
		return
	}
	out := make([]userWithCompanies, 0, len(users))
	for _, u := range users {
		cids, err := store.GetUserCompanyIDs(u.ID)
		if err != nil {
			writeInternalErr(w, "get user companies", err)
			return
		}
		if cids == nil {
			cids = []int64{}
		}
		out = append(out, userWithCompanies{User: u, CompanyIDs: cids})
	}
	writeJSON(w, 200, map[string]any{"users": out})
}

// POST /api/users — admin-only user creation with role and optional company bindings.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	var req struct {
		Username    string  `json:"username"`
		DisplayName string  `json:"display_name"`
		Email       *string `json:"email"`
		Password    string  `json:"password"`
		Role        string  `json:"role"`
		CompanyIDs  []int64 `json:"company_ids"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Password != "" {
		if msg := validatePassword(req.Password); msg != "" {
			writeErr(w, 400, msg)
			return
		}
	}
	var hash string
	if req.Password != "" {
		b, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeErr(w, 500, "Password encryption failed")
			return
		}
		hash = string(b)
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = db.UserRoleOperator
	}
	if !db.ValidUserRole(role) {
		writeErr(w, 400, "Invalid role: expected admin, operator, or viewer")
		return
	}
	u, err := store.CreateUser(db.NewUser{
		Username:     req.Username,
		DisplayName:  strings.TrimSpace(req.DisplayName),
		Email:        req.Email,
		PasswordHash: hash,
		Source:       db.UserSourceLocal,
		Role:         role,
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrUsernameTaken):
			writeErr(w, 409, "Username already exists")
		case errors.Is(err, db.ErrUserInvalid):
			writeErr(w, 400, err.Error())
		default:
			writeInternalErr(w, "create user", err)
		}
		return
	}
	if len(req.CompanyIDs) > 0 {
		if err := store.SetUserCompanies(u.ID, req.CompanyIDs); err != nil {
			writeInternalErr(w, "assign user companies", err)
			return
		}
	}
	cids, _ := store.GetUserCompanyIDs(u.ID)
	if cids == nil {
		cids = []int64{}
	}
	writeJSON(w, 201, userWithCompanies{User: *u, CompanyIDs: cids})
}

// PATCH /api/users/{id} — admin-only user metadata/role update.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		DisplayName string  `json:"display_name"`
		Email       *string `json:"email"`
		Role        string  `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != "" && !db.ValidUserRole(role) {
		writeErr(w, 400, "Invalid role: expected admin, operator, or viewer")
		return
	}
	u, err := store.UpdateUser(id, strings.TrimSpace(req.DisplayName), req.Email, role)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrLastBreakGlass):
			writeErr(w, 409, err.Error())
		case errors.Is(err, db.ErrUserInvalid):
			writeErr(w, 400, err.Error())
		default:
			writeInternalErr(w, "update user", err)
		}
		return
	}
	if u == nil {
		writeErr(w, 404, "User not found")
		return
	}
	_, _ = store.RevokeUserSessions(id)
	s.sessCache.revokedAll()
	cids, _ := store.GetUserCompanyIDs(u.ID)
	if cids == nil {
		cids = []int64{}
	}
	writeJSON(w, 200, userWithCompanies{User: *u, CompanyIDs: cids})
}

// POST /api/users/{id}/disable — admin-only disable user & revoke active sessions.
func (s *Server) disableUser(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid user id")
		return
	}
	ok, err := store.DisableUser(id)
	if err != nil {
		if errors.Is(err, db.ErrLastBreakGlass) {
			writeErr(w, 409, err.Error())
			return
		}
		writeInternalErr(w, "disable user", err)
		return
	}
	if !ok {
		writeErr(w, 404, "User not found")
		return
	}
	s.sessCache.revokedAll()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/users/{id}/enable — admin-only re-enable user.
func (s *Server) enableUser(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid user id")
		return
	}
	ok, err := store.EnableUser(id)
	if err != nil {
		writeInternalErr(w, "enable user", err)
		return
	}
	if !ok {
		writeErr(w, 404, "User not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// PUT /api/users/{id}/companies — admin-only replaces user company bindings.
func (s *Server) setUserCompanies(w http.ResponseWriter, r *http.Request) {
	store := s.requireRBACStore(w)
	if store == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "Invalid user id")
		return
	}
	var req struct {
		CompanyIDs []int64 `json:"company_ids"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if err := store.SetUserCompanies(id, req.CompanyIDs); err != nil {
		switch {
		case errors.Is(err, db.ErrUserDisabled):
			writeErr(w, 404, "User not found")
		case errors.Is(err, db.ErrUserInvalid):
			writeErr(w, 400, err.Error())
		default:
			writeInternalErr(w, "set user companies", err)
		}
		return
	}
	cids, err := store.GetUserCompanyIDs(id)
	if err != nil {
		writeInternalErr(w, "get user companies", err)
		return
	}
	if cids == nil {
		cids = []int64{}
	}
	writeJSON(w, 200, map[string]any{"company_ids": cids})
}
