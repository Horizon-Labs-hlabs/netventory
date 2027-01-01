import { StrictMode, Suspense, lazy, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./styles.css";
import "./lib/i18n";
import { ApiError, setUnauthorizedHandler } from "./lib/api";
import { AuthProvider, useAuth } from "./lib/auth";
import { applyTheme } from "./lib/util";
import { Layout } from "./components/Layout";
import { Spinner, Toaster } from "./components/ui";
import { LoginPage } from "./pages/Login";
import { Dashboard } from "./pages/Dashboard";
import { AlertsPage } from "./pages/Alerts";
import { AsmPage } from "./pages/Asm";
import { AsmHostPage } from "./pages/AsmHost";
import { AssetsPage } from "./pages/Assets";
import { AssetDetailPage } from "./pages/AssetDetail";
import { ApplicationsPage } from "./pages/Applications";
import { VulnerabilitiesPage } from "./pages/Vulnerabilities";
import { DnsPage } from "./pages/Dns";
import { PrefixesPage } from "./pages/Prefixes";
import { PrefixDetailPage } from "./pages/PrefixDetail";
import { AddressesPage } from "./pages/Addresses";
import { VlansPage, VrfsPage } from "./pages/VlanVrf";
import { SitesPage } from "./pages/Sites";
import { HeatmapPage } from "./pages/Heatmap";
import { SourcesPage } from "./pages/Sources";
import { SourceDetailPage } from "./pages/SourceDetail";
import { MergePage } from "./pages/Merge";
import { UsersPage } from "./pages/admin/Users";
import { OidcPage } from "./pages/admin/Oidc";
import { SettingsPage } from "./pages/admin/Settings";
import { IrisPage } from "./pages/admin/Iris";
import { AuditPage } from "./pages/admin/Audit";
import { AgentsPage } from "./pages/Agents";
import { ProfilePage } from "./pages/Profile";
import { CostsPage } from "./pages/Costs";

// Cytoscape + ELK are big; load the map on demand.
const MapPage = lazy(() => import("./pages/Map"));

applyTheme();
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => applyTheme());

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2,
      refetchOnWindowFocus: true,
      staleTime: 10_000,
    },
  },
});
setUnauthorizedHandler(() => {
  qc.setQueryData(["me"], null);
  if (!location.pathname.startsWith("/login")) location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
});

function Protected({ children }: { children: ReactNode }) {
  const { me, loading } = useAuth();
  const loc = useLocation();
  if (loading) return <Spinner />;
  if (!me || me.mfa_pending) return <Navigate to={"/login?next=" + encodeURIComponent(loc.pathname + loc.search)} replace />;
  if (me.must_enroll_totp && loc.pathname !== "/profile") return <Navigate to="/profile" replace />;
  return <>{children}</>;
}

function AdminOnly({ children }: { children: ReactNode }) {
  const { can } = useAuth();
  return can("admin") ? <>{children}</> : <Navigate to="/" replace />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<Protected><Layout /></Protected>}>
              <Route index element={<Dashboard />} />
              <Route path="alerts" element={<AlertsPage />} />
              <Route path="asm" element={<AsmPage />} />
              <Route path="asm/hosts/:id" element={<AsmHostPage />} />
              <Route path="assets" element={<AssetsPage />} />
              <Route path="assets/:id" element={<AssetDetailPage />} />
              <Route path="applications" element={<ApplicationsPage />} />
              <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
              <Route path="dns" element={<DnsPage />} />
              <Route path="ipam" element={<PrefixesPage />} />
              <Route path="ipam/prefixes/:id" element={<PrefixDetailPage />} />
              <Route path="ipam/addresses" element={<AddressesPage />} />
              <Route path="ipam/vlans" element={<VlansPage />} />
              <Route path="ipam/vrfs" element={<VrfsPage />} />
              <Route path="sites" element={<SitesPage />} />
              <Route path="map" element={<Suspense fallback={<Spinner />}><MapPage /></Suspense>} />
              <Route path="heatmap" element={<HeatmapPage />} />
              <Route path="sources" element={<SourcesPage />} />
              <Route path="sources/:id" element={<SourceDetailPage />} />
              <Route path="agents" element={<AgentsPage />} />
              <Route path="merge" element={<MergePage />} />
              <Route path="costs" element={<CostsPage />} />
              <Route path="profile" element={<ProfilePage />} />
              <Route path="admin/users" element={<AdminOnly><UsersPage /></AdminOnly>} />
              <Route path="admin/oidc" element={<AdminOnly><OidcPage /></AdminOnly>} />
              <Route path="admin/iris" element={<AdminOnly><IrisPage /></AdminOnly>} />
              <Route path="admin/settings" element={<AdminOnly><SettingsPage /></AdminOnly>} />
              <Route path="admin/audit" element={<AdminOnly><AuditPage /></AdminOnly>} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
        <Toaster />
      </AuthProvider>
    </QueryClientProvider>
  </StrictMode>,
);
