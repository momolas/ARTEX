package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

type memRBACStore struct {
	mu           sync.Mutex
	nextUserID   int64
	nextTokenID  int64
	users        map[int64]*db.User
	companies    map[int64][]int64
	sessions     map[string]*db.UserSession
	tokens       map[int64]*db.APIToken
	tokensByHash map[string]*db.APIToken
}

func newMemRBACStore() *memRBACStore {
	m := &memRBACStore{
		nextUserID:   1,
		nextTokenID:  1,
		users:        map[int64]*db.User{},
		companies:    map[int64][]int64{},
		sessions:     map[string]*db.UserSession{},
		tokens:       map[int64]*db.APIToken{},
		tokensByHash: map[string]*db.APIToken{},
	}
	m.users[1] = &db.User{
		ID:           1,
		Username:     artexUsername,
		DisplayName:  artexUsername,
		Source:       db.UserSourceLocal,
		Role:         db.UserRoleAdmin,
		IsBreakGlass: true,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	return m
}

func (m *memRBACStore) CreateSession(id string, userID int64, exp time.Time, ua, ip string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok || u.DisabledAt != nil {
		return nil, db.ErrUserDisabled
	}
	s := &db.UserSession{ID: id, UserID: userID, ExpiresAt: exp, UserAgent: ua, ClientIP: ip}
	m.sessions[id] = s
	return s, nil
}

func (m *memRBACStore) GetSession(id string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return nil, nil
	}
	c := *s
	if u := m.users[s.UserID]; u != nil && u.DisabledAt != nil {
		c.UserDisabled = true
	}
	return &c, nil
}

func (m *memRBACStore) TouchSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || !s.Active(time.Now()) {
		return false, nil
	}
	return true, nil
}

func (m *memRBACStore) RevokeSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s.RevokedAt != nil {
		return false, nil
	}
	now := time.Now()
	s.RevokedAt = &now
	return true, nil
}

func (m *memRBACStore) DeleteExpiredSessions() (int64, error) { return 0, nil }

func (m *memRBACStore) GetUserByID(id int64) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[id]
	if u == nil {
		return nil, nil
	}
	c := *u
	return &c, nil
}

func (m *memRBACStore) GetUserByUsername(username string) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if strings.EqualFold(u.Username, strings.TrimSpace(username)) {
			c := *u
			return &c, nil
		}
	}
	return nil, nil
}

func (m *memRBACStore) ListUsers() ([]db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]db.User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b db.User) int { return int(a.ID - b.ID) })
	return out, nil
}

func (m *memRBACStore) CreateUser(n db.NewUser) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uname := strings.TrimSpace(n.Username)
	for _, u := range m.users {
		if strings.EqualFold(u.Username, uname) {
			return nil, db.ErrUsernameTaken
		}
	}
	m.nextUserID++
	role := n.Role
	if role == "" {
		role = db.UserRoleOperator
	}
	src := n.Source
	if src == "" {
		src = db.UserSourceLocal
	}
	u := &db.User{
		ID:           m.nextUserID,
		Username:     uname,
		DisplayName:  n.DisplayName,
		Email:        n.Email,
		PasswordHash: n.PasswordHash,
		Source:       src,
		Role:         role,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	m.users[u.ID] = u
	c := *u
	return &c, nil
}

func (m *memRBACStore) UpdateUser(id int64, displayName string, email *string, role string) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[id]
	if u == nil {
		return nil, nil
	}
	if u.IsBreakGlass && role != "" && role != db.UserRoleAdmin {
		return nil, db.ErrLastBreakGlass
	}
	u.DisplayName = displayName
	u.Email = email
	if role != "" {
		u.Role = role
	}
	c := *u
	return &c, nil
}

func (m *memRBACStore) SetUserPassword(id int64, hash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[id]
	if u == nil {
		return false, nil
	}
	u.PasswordHash = hash
	return true, nil
}

func (m *memRBACStore) DisableUser(id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[id]
	if u == nil {
		return false, nil
	}
	if u.IsBreakGlass {
		return false, db.ErrLastBreakGlass
	}
	now := time.Now()
	u.DisabledAt = &now
	for _, s := range m.sessions {
		if s.UserID == id && s.RevokedAt == nil {
			s.RevokedAt = &now
		}
	}
	return true, nil
}

func (m *memRBACStore) EnableUser(id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.users[id]
	if u == nil {
		return false, nil
	}
	u.DisabledAt = nil
	return true, nil
}

func (m *memRBACStore) RevokeUserSessions(userID int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var n int64
	for _, s := range m.sessions {
		if s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &now
			n++
		}
	}
	return n, nil
}

func (m *memRBACStore) TouchUserLastLogin(int64) error { return nil }

func (m *memRBACStore) GetUserCompanyIDs(userID int64) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.companies[userID]), nil
}

func (m *memRBACStore) SetUserCompanies(userID int64, companyIDs []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.users[userID] == nil {
		return db.ErrUserDisabled
	}
	m.companies[userID] = slices.Clone(companyIDs)
	return nil
}

func (m *memRBACStore) CreateAPIToken(userID int64, name, prefix, hash, scope string, companyIDs []int64, expiresAt *time.Time) (*db.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextTokenID
	m.nextTokenID++
	t := &db.APIToken{
		ID:          id,
		UserID:      userID,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   hash,
		Scope:       scope,
		CompanyIDs:  slices.Clone(companyIDs),
		ExpiresAt:   expiresAt,
		CreatedAt:   time.Now(),
	}
	m.tokens[id] = t
	m.tokensByHash[hash] = t
	c := *t
	return &c, nil
}

func (m *memRBACStore) LookupAPITokenByHash(hash string) (*db.APITokenLookup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tokensByHash[hash]
	if t == nil {
		return nil, nil
	}
	u := m.users[t.UserID]
	if u == nil {
		return nil, nil
	}
	return &db.APITokenLookup{
		Token:          *t,
		Username:       u.Username,
		Role:           u.Role,
		UserDisabled:   u.DisabledAt != nil,
		UserCompanyIDs: slices.Clone(m.companies[t.UserID]),
	}, nil
}

func (m *memRBACStore) ListAPITokens(userID int64) ([]db.APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []db.APIToken
	for _, t := range m.tokens {
		if t.UserID == userID {
			out = append(out, *t)
		}
	}
	return out, nil
}

func (m *memRBACStore) RevokeAPIToken(userID, tokenID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tokens[tokenID]
	if t == nil || (userID > 0 && t.UserID != userID) {
		return false, nil
	}
	now := time.Now()
	t.RevokedAt = &now
	return true, nil
}

func (m *memRBACStore) TouchAPIToken(int64) {}

func newRBACTestServer(t *testing.T) (*Server, *memRBACStore, http.Handler) {
	t.Helper()
	store := newMemRBACStore()
	s := &Server{
		jwtKey:     []byte("0123456789abcdef0123456789abcdef"),
		sessions:   store,
		rbac:       store,
		loginLimit: newLoginLimiter(time.Now),
		pwdLimit:   newLoginLimiter(time.Now),
	}
	mux := newAPIMux()
	s.handle(mux, "GET /api/auth/me", perm.Read, s.authMe)
	s.handle(mux, "GET /api/auth/tokens", perm.Read, s.listAPITokens)
	s.handle(mux, "POST /api/auth/tokens", perm.Read, s.createAPIToken)
	s.handle(mux, "DELETE /api/auth/tokens/{id}", perm.Read, s.revokeAPIToken)
	s.handle(mux, "GET /api/users", perm.Admin, s.listUsers)
	s.handle(mux, "POST /api/users", perm.Admin, s.createUser)
	s.handle(mux, "PATCH /api/users/{id}", perm.Admin, s.updateUser)
	s.handle(mux, "POST /api/users/{id}/disable", perm.Admin, s.disableUser)
	s.handle(mux, "POST /api/users/{id}/enable", perm.Admin, s.enableUser)
	s.handle(mux, "PUT /api/users/{id}/companies", perm.Admin, s.setUserCompanies)
	s.handle(mux, "GET /api/test/read", perm.Read, func(w http.ResponseWriter, r *http.Request) {
		p := principalFromRequest(r)
		writeJSON(w, 200, map[string]any{"user": p.Username, "role": p.Role, "unrestricted": p.Unrestricted})
	})
	s.handle(mux, "POST /api/test/write", perm.Write, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	s.handle(mux, "GET /api/test/company/{cid}", perm.Read, func(w http.ResponseWriter, r *http.Request) {
		cid, _ := strconv.ParseInt(r.PathValue("cid"), 10, 64)
		if !s.requireCompanyTenant(w, r, cid) {
			return
		}
		writeJSON(w, 200, map[string]any{"cid": cid})
	})
	s.handle(mux, "POST /api/test/admin", perm.Admin, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	return s, store, s.handlerFor(mux)
}

func TestRBACRolesAndTenantScope(t *testing.T) {
	s, store, h := newRBACTestServer(t)

	viewer, err := store.CreateUser(db.NewUser{Username: "alice", DisplayName: "Alice", Role: db.UserRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetUserCompanies(viewer.ID, []int64{10}); err != nil {
		t.Fatal(err)
	}
	op, err := store.CreateUser(db.NewUser{Username: "bob", DisplayName: "Bob", Role: db.UserRoleOperator})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetUserCompanies(op.ID, []int64{10, 20}); err != nil {
		t.Fatal(err)
	}

	req := func(tok, method, path string) int {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	viewerTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), viewer, 0)
	if err != nil {
		t.Fatal(err)
	}
	opTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), op, 0)
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}

	if code := req(viewerTok, "GET", "/api/test/read"); code != 200 {
		t.Errorf("viewer read = %d, want 200", code)
	}
	if code := req(viewerTok, "POST", "/api/test/write"); code != 403 {
		t.Errorf("viewer write = %d, want 403", code)
	}
	if code := req(viewerTok, "POST", "/api/test/admin"); code != 403 {
		t.Errorf("viewer admin = %d, want 403", code)
	}
	if code := req(viewerTok, "GET", "/api/test/company/10"); code != 200 {
		t.Errorf("viewer own company = %d, want 200", code)
	}
	if code := req(viewerTok, "GET", "/api/test/company/20"); code != 403 {
		t.Errorf("viewer foreign company = %d, want 403", code)
	}

	if code := req(opTok, "POST", "/api/test/write"); code != 200 {
		t.Errorf("operator write = %d, want 200", code)
	}
	if code := req(opTok, "POST", "/api/test/admin"); code != 403 {
		t.Errorf("operator admin = %d, want 403", code)
	}
	if code := req(opTok, "GET", "/api/test/company/20"); code != 200 {
		t.Errorf("operator company 20 = %d, want 200", code)
	}
	if code := req(opTok, "GET", "/api/test/company/30"); code != 403 {
		t.Errorf("operator company 30 = %d, want 403", code)
	}

	if code := req(adminTok, "POST", "/api/test/admin"); code != 200 {
		t.Errorf("admin = %d, want 200", code)
	}
	if code := req(adminTok, "GET", "/api/test/company/999"); code != 200 {
		t.Errorf("admin any company = %d, want 200", code)
	}
}

func TestScopedPersonalAccessTokens(t *testing.T) {
	s, store, h := newRBACTestServer(t)

	op, err := store.CreateUser(db.NewUser{Username: "bob", Role: db.UserRoleOperator})
	if err != nil {
		t.Fatal(err)
	}
	_ = store.SetUserCompanies(op.ID, []int64{10, 20})
	opTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), op, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Operator cannot mint an admin PAT.
	r := httptest.NewRequest("POST", "/api/auth/tokens", strings.NewReader(`{"name":"esc","scope":"admin"}`))
	r.Header.Set("Authorization", "Bearer "+opTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("scope escalation status=%d, want 403", rec.Code)
	}

	// Operator cannot mint a PAT for an unassigned company.
	r = httptest.NewRequest("POST", "/api/auth/tokens", strings.NewReader(`{"name":"esc2","scope":"read","company_ids":[99]}`))
	r.Header.Set("Authorization", "Bearer "+opTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("company escalation status=%d, want 403", rec.Code)
	}

	// Valid read-only PAT restricted to company 10.
	r = httptest.NewRequest("POST", "/api/auth/tokens", strings.NewReader(`{"name":"ci-read","scope":"read","company_ids":[10]}`))
	r.Header.Set("Authorization", "Bearer "+opTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 201 {
		t.Fatalf("create PAT status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		Token    string      `json:"token"`
		APIToken db.APIToken `json:"api_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || !strings.HasPrefix(created.Token, patPrefix) {
		t.Fatalf("invalid create PAT payload: %s", rec.Body.String())
	}

	callPAT := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+created.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := callPAT("GET", "/api/test/company/10"); code != 200 {
		t.Errorf("PAT allowed company = %d, want 200", code)
	}
	if code := callPAT("GET", "/api/test/company/20"); code != 403 {
		t.Errorf("PAT excluded company = %d, want 403", code)
	}
	if code := callPAT("POST", "/api/test/write"); code != 403 {
		t.Errorf("read PAT write = %d, want 403", code)
	}

	// List never leaks hash; revoke immediately invalidates the PAT.
	r = httptest.NewRequest("GET", "/api/auth/tokens", nil)
	r.Header.Set("Authorization", "Bearer "+opTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if strings.Contains(rec.Body.String(), "token_hash") || strings.Contains(rec.Body.String(), created.Token) {
		t.Fatalf("GET /api/auth/tokens leaked sensitive secret: %s", rec.Body.String())
	}

	r = httptest.NewRequest("DELETE", "/api/auth/tokens/"+strconv.FormatInt(created.APIToken.ID, 10), nil)
	r.Header.Set("Authorization", "Bearer "+opTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("revoke PAT status=%d", rec.Code)
	}
	if code := callPAT("GET", "/api/test/read"); code != 401 {
		t.Errorf("revoked PAT read = %d, want 401", code)
	}
}

func TestUserManagementAdminOnlyAndDisableRevokes(t *testing.T) {
	s, store, h := newRBACTestServer(t)
	admin, _ := store.GetUserByUsername(artexUsername)
	adminTok, err := s.issueSessionForUser(httptest.NewRequest("POST", "/api/auth/login", nil), admin, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Create operator via admin endpoint.
	r := httptest.NewRequest("POST", "/api/users", strings.NewReader(`{"username":"charlie","display_name":"Charlie","password":"correct-horse-9","role":"operator","company_ids":[5]}`))
	r.Header.Set("Authorization", "Bearer "+adminTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 201 {
		t.Fatalf("create user status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID         int64   `json:"id"`
		Username   string  `json:"username"`
		Role       string  `json:"role"`
		CompanyIDs []int64 `json:"company_ids"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == 0 || created.Role != db.UserRoleOperator {
		t.Fatalf("unexpected user payload: %s", rec.Body.String())
	}

	// New user can log in and receives HttpOnly artex_session + artex_csrf cookies.
	loginReq := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"charlie","password":"correct-horse-9"}`))
	loginRec := httptest.NewRecorder()
	s.login(loginRec, loginReq, func(string) (string, bool, error) { return "", false, nil })
	if loginRec.Code != 200 {
		t.Fatalf("charlie login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var sessionCookieVal string
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			if !c.HttpOnly {
				t.Errorf("session cookie missing HttpOnly flag")
			}
			sessionCookieVal = c.Value
		}
	}
	if sessionCookieVal == "" {
		t.Fatal("missing artex_session cookie on login")
	}

	// Non-admin charlie cannot list users.
	r = httptest.NewRequest("GET", "/api/users", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookieVal})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Errorf("non-admin /api/users = %d, want 403", rec.Code)
	}

	// Admin disables charlie -> active session is immediately rejected.
	r = httptest.NewRequest("POST", "/api/users/"+strconv.FormatInt(created.ID, 10)+"/disable", nil)
	r.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("disable user status=%d body=%s", rec.Code, rec.Body.String())
	}
	s.sessCache.revokedAll()

	r = httptest.NewRequest("GET", "/api/auth/me", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookieVal})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Errorf("disabled user session = %d, want 401", rec.Code)
	}
}
