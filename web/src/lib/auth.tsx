import { createContext, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { get, type Me, type Role } from "./api";

type Ctx = { me: Me | null; loading: boolean; refresh: () => Promise<void>; can: (r: Role) => boolean };
const AuthCtx = createContext<Ctx>({ me: null, loading: true, refresh: async () => {}, can: () => false });

const rank: Record<Role, number> = { viewer: 1, editor: 2, admin: 3 };

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await get<Me>("/auth/me");
      } catch {
        return null;
      }
    },
    staleTime: 60_000,
  });
  const me = q.data ?? null;
  const value: Ctx = {
    me,
    loading: q.isLoading,
    refresh: async () => {
      await qc.invalidateQueries({ queryKey: ["me"] });
      await q.refetch();
    },
    can: (r) => !!me && !me.mfa_pending && rank[me.role] >= rank[r],
  };
  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export const useAuth = () => useContext(AuthCtx);
