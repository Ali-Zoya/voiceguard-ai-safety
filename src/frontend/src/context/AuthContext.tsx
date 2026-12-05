import React, { createContext, useContext, useEffect, useState } from "react";
import { api } from "../api/client";
import type { AuthUser } from "../types";

interface AuthContextValue {
  user: AuthUser | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(() => {
    const saved = localStorage.getItem("voiceguard_user");
    const token = localStorage.getItem("voiceguard_token");
    if (saved && token) {
      try {
        return JSON.parse(saved) as AuthUser;
      } catch {
        return null;
      }
    }
    return null;
  });

  useEffect(() => {
    const handleUnauth = () => setUser(null);
    window.addEventListener("voiceguard:unauthorized", handleUnauth);
    return () => window.removeEventListener("voiceguard:unauthorized", handleUnauth);
  }, []);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    const authUser: AuthUser = { email: res.email, role: res.role, full_name: res.full_name };
    localStorage.setItem("voiceguard_token", res.access_token);
    localStorage.setItem("voiceguard_user", JSON.stringify(authUser));
    setUser(authUser);
  };

  const logout = () => {
    localStorage.removeItem("voiceguard_token");
    localStorage.removeItem("voiceguard_user");
    setUser(null);
  };

  return <AuthContext.Provider value={{ user, login, logout }}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
