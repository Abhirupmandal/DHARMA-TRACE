"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";

import { ApiError, apiFetch } from "@/lib/api";
import type { MeResponse } from "@/lib/types";

interface SessionContextValue {
  me: MeResponse | null;
  loading: boolean;
  error: ApiError | null;
  reload: () => Promise<void>;
  logout: () => Promise<void>;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [me, setMe] = useState<MeResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiFetch<MeResponse>("/auth/me");
      setMe(data);
      setError(null);
    } catch (caught) {
      setMe(null);
      setError(
        caught instanceof ApiError
          ? caught
          : new ApiError(0, "session.unknown", "The session could not be loaded."),
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    if (!loading && error?.status === 401) {
      router.replace("/login");
    }
  }, [loading, error, router]);

  const logout = useCallback(async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST", retryOnUnauthorized: false });
    } catch {
      // The session may already be gone. Clear local state and return to sign in.
    } finally {
      setMe(null);
      router.replace("/login");
    }
  }, [router]);

  const value = useMemo<SessionContextValue>(
    () => ({ me, loading, error, reload, logout }),
    [me, loading, error, reload, logout],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession must be used inside SessionProvider");
  return value;
}
