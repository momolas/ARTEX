package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scoped Personal Access Tokens (atx_*) stored in api_tokens (migration 0031).
const (
	TokenScopeRead  = "read"
	TokenScopeWrite = "write"
	TokenScopeAdmin = "admin"
)

var (
	ErrTokenInvalid  = errors.New("invalid api token")
	ErrTokenNotFound = errors.New("api token not found")
)

// ValidTokenScope reports whether scope is read, write, or admin.
func ValidTokenScope(scope string) bool {
	switch scope {
	case TokenScopeRead, TokenScopeWrite, TokenScopeAdmin:
		return true
	}
	return false
}

// APIToken represents one row of api_tokens. TokenHash is never serialized.
type APIToken struct {
	ID          int64      `json:"id"`
	UserID      int64      `json:"user_id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenHash   string     `json:"-"`
	Scope       string     `json:"scope"`
	CompanyIDs  []int64    `json:"company_ids,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// APITokenLookup resolves a presented token hash to the token plus owning user.
type APITokenLookup struct {
	Token          APIToken
	Username       string
	Role           string
	UserDisabled   bool
	UserCompanyIDs []int64
}

func decodeCompanyIDsJSON(raw string, dst *[]int64) error {
	if raw == "" || raw == "null" || raw == "[]" {
		*dst = nil
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

// CreateAPIToken inserts a new hashed Personal Access Token row.
func (d *DB) CreateAPIToken(userID int64, name, prefix, hash, scope string, companyIDs []int64, expiresAt *time.Time) (*APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || prefix == "" || hash == "" {
		return nil, fmt.Errorf("%w: name, prefix, and hash are required", ErrTokenInvalid)
	}
	if !ValidTokenScope(scope) {
		return nil, fmt.Errorf("%w: invalid scope %q", ErrTokenInvalid, scope)
	}
	var cidsArg any
	if len(companyIDs) > 0 {
		cidsArg = formatBigintArray(companyIDs)
	}
	var tok APIToken
	var cidsJSON string
	err := d.QueryRow(`INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, scope, company_ids, expires_at)
VALUES ($1, $2, $3, $4, $5, $6::bigint[], $7)
RETURNING id, user_id, name, token_prefix, scope, COALESCE(array_to_json(company_ids)::text, '[]'), expires_at, last_used_at, revoked_at, created_at`,
		userID, name, prefix, hash, scope, cidsArg, expiresAt).Scan(
		&tok.ID, &tok.UserID, &tok.Name, &tok.TokenPrefix, &tok.Scope, &cidsJSON,
		&tok.ExpiresAt, &tok.LastUsedAt, &tok.RevokedAt, &tok.CreatedAt)
	if err != nil {
		return nil, err
	}
	if err := decodeCompanyIDsJSON(cidsJSON, &tok.CompanyIDs); err != nil {
		return nil, err
	}
	return &tok, nil
}

// LookupAPITokenByHash returns the token, owning user metadata, and user company bindings.
func (d *DB) LookupAPITokenByHash(hash string) (*APITokenLookup, error) {
	if hash == "" {
		return nil, nil
	}
	var out APITokenLookup
	var cidsJSON string
	err := d.QueryRow(`SELECT t.id, t.user_id, t.name, t.token_prefix, t.token_hash, t.scope,
	COALESCE(array_to_json(t.company_ids)::text, '[]'), t.expires_at, t.last_used_at, t.revoked_at, t.created_at,
	u.username, u.role, u.disabled_at IS NOT NULL
FROM api_tokens t
JOIN users u ON u.id = t.user_id
WHERE t.token_hash = $1`, hash).Scan(
		&out.Token.ID, &out.Token.UserID, &out.Token.Name, &out.Token.TokenPrefix,
		&out.Token.TokenHash, &out.Token.Scope, &cidsJSON,
		&out.Token.ExpiresAt, &out.Token.LastUsedAt, &out.Token.RevokedAt, &out.Token.CreatedAt,
		&out.Username, &out.Role, &out.UserDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := decodeCompanyIDsJSON(cidsJSON, &out.Token.CompanyIDs); err != nil {
		return nil, err
	}
	cids, err := d.GetUserCompanyIDs(out.Token.UserID)
	if err != nil {
		return nil, err
	}
	out.UserCompanyIDs = cids
	return &out, nil
}

// ListAPITokens lists all tokens belonging to userID ordered newest first.
func (d *DB) ListAPITokens(userID int64) ([]APIToken, error) {
	rows, err := d.Query(`SELECT id, user_id, name, token_prefix, scope, COALESCE(array_to_json(company_ids)::text, '[]'), expires_at, last_used_at, revoked_at, created_at
FROM api_tokens
WHERE user_id = $1
ORDER BY created_at DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		var cidsJSON string
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenPrefix, &t.Scope,
			&cidsJSON, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		if err := decodeCompanyIDsJSON(cidsJSON, &t.CompanyIDs); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken revokes tokenID if owned by userID (or for any user when userID <= 0).
func (d *DB) RevokeAPIToken(userID, tokenID int64) (bool, error) {
	var res sql.Result
	var err error
	if userID > 0 {
		res, err = d.Exec(`UPDATE api_tokens SET revoked_at=COALESCE(revoked_at, now()) WHERE id=$1 AND user_id=$2`, tokenID, userID)
	} else {
		res, err = d.Exec(`UPDATE api_tokens SET revoked_at=COALESCE(revoked_at, now()) WHERE id=$1`, tokenID)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TouchAPIToken records last_used_at best-effort on active token authentication.
func (d *DB) TouchAPIToken(tokenID int64) {
	_, _ = d.Exec(`UPDATE api_tokens SET last_used_at=now() WHERE id=$1`, tokenID)
}
