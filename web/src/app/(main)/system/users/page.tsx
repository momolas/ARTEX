"use client";

import * as React from "react";

import { CopyIcon, KeyRoundIcon, PlusIcon, ShieldIcon, Trash2Icon, UserPlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { APITokenItem, Company, UserAccount } from "@/lib/types";

function parseCompanyIDs(raw: string): number[] {
  return raw
    .split(",")
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n) && n > 0);
}

export default function UsersAndTokensPage() {
  const me = useCurrentUser();
  const isAdmin = me.role === "admin";

  const [tokens, setTokens] = React.useState<APITokenItem[]>([]);
  const [users, setUsers] = React.useState<UserAccount[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [tokName, setTokName] = React.useState("");
  const [tokScope, setTokScope] = React.useState<"read" | "write" | "admin">("read");
  const [tokExpiryDays, setTokExpiryDays] = React.useState("90");
  const [tokCompanyIDs, setTokCompanyIDs] = React.useState("");
  const [createdSecret, setCreatedSecret] = React.useState<string | null>(null);
  const [creatingTok, setCreatingTok] = React.useState(false);

  const [newUsername, setNewUsername] = React.useState("");
  const [newDisplayName, setNewDisplayName] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [newRole, setNewRole] = React.useState<"admin" | "operator" | "viewer">("operator");
  const [newCompanyIDs, setNewCompanyIDs] = React.useState("");
  const [creatingUser, setCreatingUser] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [tokList, compList] = await Promise.all([api.listTokens(), api.companies().catch(() => [])]);
      setTokens(tokList);
      setCompanies(compList);
      if (isAdmin) {
        const userList = await api.listUsers();
        setUsers(userList);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to load account settings"));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleCreateToken(e: React.FormEvent) {
    e.preventDefault();
    if (!tokName.trim()) return;
    setCreatingTok(true);
    try {
      const days = Number.parseInt(tokExpiryDays.trim(), 10);
      const cids = parseCompanyIDs(tokCompanyIDs);
      const res = await api.createToken({
        name: tokName.trim(),
        scope: tokScope,
        ...(cids.length > 0 ? { company_ids: cids } : {}),
        ...(Number.isFinite(days) && days > 0 ? { expires_in_days: days } : {}),
      });
      setCreatedSecret(res.token);
      setTokName("");
      setTokCompanyIDs("");
      await loadAll();
      toast.success(t("API token created"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to create token"));
    } finally {
      setCreatingTok(false);
    }
  }

  async function handleRevokeToken(id: number) {
    try {
      await api.revokeToken(id);
      await loadAll();
      toast.success(t("Token revoked"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to revoke token"));
    }
  }

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    if (!newUsername.trim() || newPassword.length < 12) {
      toast.error(t("Username is required and password must be at least 12 characters"));
      return;
    }
    setCreatingUser(true);
    try {
      await api.createUser({
        username: newUsername.trim(),
        display_name: newDisplayName.trim(),
        password: newPassword,
        role: newRole,
        company_ids: parseCompanyIDs(newCompanyIDs),
      });
      setNewUsername("");
      setNewDisplayName("");
      setNewPassword("");
      setNewCompanyIDs("");
      await loadAll();
      toast.success(t("User created"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to create user"));
    } finally {
      setCreatingUser(false);
    }
  }

  async function handleRoleChange(user: UserAccount, role: "admin" | "operator" | "viewer") {
    try {
      await api.updateUser(user.id, { display_name: user.display_name, email: user.email ?? null, role });
      await loadAll();
      toast.success(t("Role updated"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to update role"));
    }
  }

  async function handleToggleUser(user: UserAccount) {
    try {
      if (user.disabled_at) {
        await api.enableUser(user.id);
        toast.success(t("User enabled"));
      } else {
        await api.disableUser(user.id);
        toast.success(t("User disabled"));
      }
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("Failed to update user status"));
    }
  }

  const maxScopes: ("read" | "write" | "admin")[] =
    me.role === "admin" ? ["read", "write", "admin"] : me.role === "operator" ? ["read", "write"] : ["read"];

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("Users & API Tokens")}</h1>
          <p className="text-sm text-muted-foreground">
            {t("Signed in as")} <span className="font-medium text-foreground">{me.username}</span> ({me.role})
          </p>
        </div>
        {companies.length > 0 && (
          <div className="flex flex-wrap gap-1.5 text-xs text-muted-foreground">
            {companies.map((c) => (
              <Badge key={c.id} variant="outline">
                #{c.id} {c.name}
              </Badge>
            ))}
          </div>
        )}
      </div>

      {/* Personal Access Tokens */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" />
            {t("Personal Access Tokens")}
          </CardTitle>
          <CardDescription>
            {t("Create scoped atx_ Bearer tokens for automation or MCP clients. Raw tokens are shown once.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {createdSecret && (
            <div className="flex items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
              <div className="min-w-0">
                <p className="font-medium">{t("Copy your new token now — it will not be shown again:")}</p>
                <code className="block truncate font-mono text-xs">{createdSecret}</code>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  void navigator.clipboard.writeText(createdSecret);
                  toast.success(t("Copied"));
                }}
              >
                <CopyIcon className="mr-1.5 size-3.5" />
                {t("Copy")}
              </Button>
            </div>
          )}

          <form onSubmit={handleCreateToken} className="grid gap-3 md:grid-cols-5">
            <div className="space-y-1 md:col-span-2">
              <Label htmlFor="pat-name">{t("Token name")}</Label>
              <Input
                id="pat-name"
                value={tokName}
                onChange={(e) => setTokName(e.target.value)}
                placeholder="ci-automation"
              />
            </div>
            <div className="space-y-1">
              <Label>{t("Scope")}</Label>
              <Select value={tokScope} onValueChange={(v) => setTokScope(v as "read" | "write" | "admin")}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {maxScopes.map((sc) => (
                    <SelectItem key={sc} value={sc}>
                      {sc}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="pat-cids">{t("Company IDs (optional)")}</Label>
              <Input
                id="pat-cids"
                value={tokCompanyIDs}
                onChange={(e) => setTokCompanyIDs(e.target.value)}
                placeholder="e.g. 1,2"
              />
            </div>
            <div className="flex items-end gap-2">
              <div className="w-20 space-y-1">
                <Label htmlFor="pat-days">{t("Days")}</Label>
                <Input id="pat-days" value={tokExpiryDays} onChange={(e) => setTokExpiryDays(e.target.value)} />
              </div>
              <Button type="submit" disabled={creatingTok || !tokName.trim()}>
                <PlusIcon className="mr-1 size-4" />
                {t("Create")}
              </Button>
            </div>
          </form>

          <div className="divide-y rounded-md border">
            {loading && tokens.length === 0 ? (
              <div className="p-4 text-sm text-muted-foreground">{t("Loading...")}</div>
            ) : tokens.length === 0 ? (
              <div className="p-4 text-sm text-muted-foreground">{t("No API tokens yet.")}</div>
            ) : (
              tokens.map((tok) => (
                <div key={tok.id} className="flex flex-wrap items-center justify-between gap-2 p-3 text-sm">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2 font-medium">
                      <span>{tok.name}</span>
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{tok.token_prefix}…</code>
                      <Badge variant="secondary">{tok.scope}</Badge>
                      {tok.revoked_at && <Badge variant="destructive">{t("Revoked")}</Badge>}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {tok.company_ids && tok.company_ids.length > 0
                        ? `Companies: ${tok.company_ids.join(", ")}`
                        : "All assigned companies"}{" "}
                      · Created {new Date(tok.created_at).toLocaleDateString()}
                    </p>
                  </div>
                  {!tok.revoked_at && (
                    <Button size="sm" variant="ghost" onClick={() => handleRevokeToken(tok.id)}>
                      <Trash2Icon className="mr-1 size-3.5 text-destructive" />
                      {t("Revoke")}
                    </Button>
                  )}
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>

      {/* Admin Users Management */}
      {isAdmin && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldIcon className="size-4" />
              {t("Users & Tenant Access")}
            </CardTitle>
            <CardDescription>{t("Manage roles (admin, operator, viewer) and company isolation.")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleCreateUser} className="grid gap-3 md:grid-cols-6">
              <div className="space-y-1">
                <Label htmlFor="u-name">{t("Username")}</Label>
                <Input
                  id="u-name"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="analyst1"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="u-disp">{t("Display name")}</Label>
                <Input
                  id="u-disp"
                  value={newDisplayName}
                  onChange={(e) => setNewDisplayName(e.target.value)}
                  placeholder="Analyst One"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="u-pw">{t("Password (≥12 chars)")}</Label>
                <Input id="u-pw" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label>{t("Role")}</Label>
                <Select value={newRole} onValueChange={(v) => setNewRole(v as "admin" | "operator" | "viewer")}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="admin">admin</SelectItem>
                    <SelectItem value="operator">operator</SelectItem>
                    <SelectItem value="viewer">viewer</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="u-cids">{t("Company IDs")}</Label>
                <Input
                  id="u-cids"
                  value={newCompanyIDs}
                  onChange={(e) => setNewCompanyIDs(e.target.value)}
                  placeholder="1,2"
                />
              </div>
              <div className="flex items-end">
                <Button type="submit" disabled={creatingUser}>
                  <UserPlusIcon className="mr-1.5 size-4" />
                  {t("Add")}
                </Button>
              </div>
            </form>

            <div className="divide-y rounded-md border">
              {users.map((u) => (
                <div key={u.id} className="flex flex-wrap items-center justify-between gap-2 p-3 text-sm">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2 font-medium">
                      <span>{u.username}</span>
                      {u.is_break_glass && <Badge variant="outline">break-glass</Badge>}
                      {u.disabled_at && <Badge variant="destructive">{t("Disabled")}</Badge>}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {u.role === "admin"
                        ? "Unrestricted across all companies"
                        : u.company_ids.length > 0
                          ? `Companies: ${u.company_ids.join(", ")}`
                          : "No companies assigned"}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Select
                      value={u.role}
                      disabled={u.is_break_glass}
                      onValueChange={(v) => void handleRoleChange(u, v as "admin" | "operator" | "viewer")}
                    >
                      <SelectTrigger className="w-28">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="admin">admin</SelectItem>
                        <SelectItem value="operator">operator</SelectItem>
                        <SelectItem value="viewer">viewer</SelectItem>
                      </SelectContent>
                    </Select>
                    {!u.is_break_glass && (
                      <Button size="sm" variant="outline" onClick={() => void handleToggleUser(u)}>
                        {u.disabled_at ? t("Enable") : t("Disable")}
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
