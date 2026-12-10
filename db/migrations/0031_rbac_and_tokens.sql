-- Multi-tenant RBAC (roles + user/company bindings), scoped Personal Access
-- Tokens (api_tokens, atx_*), and tenant/owner ownership columns.

ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'operator';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_role_valid') THEN
        ALTER TABLE users ADD CONSTRAINT users_role_valid CHECK (role IN ('admin', 'operator', 'viewer'));
    END IF;
END
$$;

UPDATE users SET role = 'admin' WHERE is_break_glass = TRUE;

CREATE TABLE IF NOT EXISTS user_companies (
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, company_id)
);

CREATE INDEX IF NOT EXISTS idx_user_companies_company ON user_companies (company_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL CONSTRAINT api_tokens_name_nonblank CHECK (btrim(name) <> ''),
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL DEFAULT 'read'
                 CONSTRAINT api_tokens_scope_valid CHECK (scope IN ('read', 'write', 'admin')),
    company_ids  BIGINT[],
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens (user_id);

ALTER TABLE conversations ADD COLUMN IF NOT EXISTS user_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_user ON conversations (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_company ON conversations (company_id) WHERE company_id IS NOT NULL;

ALTER TABLE findings ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_findings_company ON findings (company_id) WHERE company_id IS NOT NULL;
UPDATE findings f
   SET company_id = t.company_id
  FROM tasks t
 WHERE f.task_id = t.id
   AND f.company_id IS NULL
   AND t.company_id IS NOT NULL;
