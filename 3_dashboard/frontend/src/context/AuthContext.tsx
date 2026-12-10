import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { apiFetch, setCsrfToken } from "../api/client";
import type { AuthStateResponse, OrgMeta, SensorMeta, UserInfo } from "../api/types";

interface AuthContextValue {
  loading: boolean;
  user: UserInfo | null;
  org: OrgMeta;
  sensor: SensorMeta | null;
  theme: "light" | "dark";
  showSplash: boolean;
  dismissSplash: () => void;
  toggleTheme: () => void;
  login: (username: string, password: string) => Promise<UserInfo>;
  logout: () => Promise<void>;
  refreshAuth: () => Promise<void>;
}

const DEFAULT_ORG: OrgMeta = {
  nama_organisasi: "",
  zona_waktu: "WITA",
  zona_label: "WITA",
  zona_teks: "WITA (UTC+8)",
  zona_offset: 8,
};

const AuthContext = createContext<AuthContextValue | null>(null);

function readInitialTheme(): "light" | "dark" {
  try {
    const saved = localStorage.getItem("nids-tema");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    /* ignore */
  }
  if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
    return "dark";
  }
  return "light";
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [loading, setLoading] = useState(true);
  const [user, setUser] = useState<UserInfo | null>(null);
  const [org, setOrg] = useState<OrgMeta>(DEFAULT_ORG);
  const [sensor, setSensor] = useState<SensorMeta | null>(null);
  const [showSplash, setShowSplash] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">(readInitialTheme);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("nids-tema", theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  }, []);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await apiFetch<AuthStateResponse>("/api/auth/me");
      setUser(res.authenticated ? res.user : null);
      setCsrfToken(res.csrf_token);
      if (res.org) setOrg(res.org);
      setSensor(res.sensor);
    } catch {
      setUser(null);
      setCsrfToken(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await apiFetch<{
      user: UserInfo;
      csrf_token: string;
      show_splash?: boolean;
      org: OrgMeta;
      sensor: SensorMeta | null;
    }>("/api/auth/login", {
      method: "POST",
      body: { username, password },
    });
    setCsrfToken(res.csrf_token);
    setUser(res.user);
    if (res.org) setOrg(res.org);
    setSensor(res.sensor);
    if (res.show_splash && !res.user.wajib_ganti_sandi) {
      setShowSplash(true);
    }
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      /* ignore */
    }
    setUser(null);
    setCsrfToken(null);
    setSensor(null);
    setShowSplash(false);
  }, []);

  const dismissSplash = useCallback(() => setShowSplash(false), []);

  return (
    <AuthContext.Provider
      value={{
        loading,
        user,
        org,
        sensor,
        theme,
        showSplash,
        dismissSplash,
        toggleTheme,
        login,
        logout,
        refreshAuth,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
