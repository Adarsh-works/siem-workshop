import React, { createContext, useContext, useEffect, useState } from "react";
import { apiRequest, setCsrfToken, setUnauthorizedHandler } from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  async function refreshSession() {
    try {
      const data = await apiRequest("/api/v1/auth/me");
      if (data.csrf_token) setCsrfToken(data.csrf_token);
      setUser(data.authenticated ? data.user : null);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      refreshSession();
    });
    refreshSession();
    return () => setUnauthorizedHandler(null);
  }, []);

  async function login(username, password, remember = false) {
    const data = await apiRequest("/api/v1/auth/login", {
      method: "POST",
      body: { username, password, remember },
    });
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    setUser(data.user);
    return data.user;
  }

  async function register(payload) {
    return apiRequest("/api/v1/auth/register", {
      method: "POST",
      body: payload,
    });
  }

  async function logout() {
    const data = await apiRequest("/api/v1/auth/logout", { method: "POST" });
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, setUser, loading, login, register, logout, refreshSession }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
