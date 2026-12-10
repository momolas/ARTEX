"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = {
  id: "1",
  name: "ARTEX",
  username: "ARTEX",
  email: "",
  avatar: "",
  role: "operator",
  company_ids: [],
  unrestricted: false,
};

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCurrentUser() ?? FALLBACK);

  useEffect(() => {
    const sync = () => {
      const u = auth.getCurrentUser();
      if (u) setUser(u);
    };
    sync();
    return auth.subscribe(sync);
  }, []);

  return user;
}
