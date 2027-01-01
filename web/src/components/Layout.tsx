import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import {
  AppWindow, AtSign, Bell, Boxes, RadioTower, Cable, Combine, Crosshair, Globe, Grid3x3, Languages, LayoutDashboard, LogOut, MapPin, Menu, Moon, Network, PlugZap, ScrollText,
  Search, ShieldAlert, Settings, Siren, Share2, Sun, SunMoon, UserCog, UserRound, Users, Wallet, Waypoints, X,
} from "lucide-react";
import { get, post, type Settings as AppSettings } from "../lib/api";
import { openAlerts, type AlertGroup } from "../lib/alerts";
import { useAuth } from "../lib/auth";
import { setLanguage } from "../lib/i18n";
import { cx, getTheme, setTheme, type Theme } from "../lib/util";
import { CommandPalette } from "./CommandPalette";
import { LogoMark, Wordmark } from "./Logo";

function Item({ to, icon, children, badge, badgeTitle, end }: { to: string; icon: ReactNode; children: ReactNode; badge?: number; badgeTitle?: string; end?: boolean }) {
  return (
    <NavLink to={to} end={end}
      className={({ isActive }) => cx("group flex items-center gap-3 rounded-lg px-3 py-[7px] text-[13.5px] transition-colors",
        isActive ? "bg-brand/18 text-white" : "text-mist-soft hover:bg-white/5 hover:text-mist")}>
      {({ isActive }) => (
        <>
          <span className={cx(isActive ? "text-brand-lite" : "text-mist-soft group-hover:text-mist")}>{icon}</span>
          <span className="flex-1">{children}</span>
          {!!badge && <span title={badgeTitle} className="rounded-full bg-coral px-1.5 text-[10.5px] font-bold text-white">{badge > 999 ? "999+" : badge}</span>}
        </>
      )}
    </NavLink>
  );
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="mt-5">
      <div className="kicker mb-1.5 px-3 text-[10px] text-mist-soft/70">{label}</div>
      <div className="flex flex-col gap-0.5">{children}</div>
    </div>
  );
}

export function Layout() {
  const { t, i18n } = useTranslation();
  const { me, can } = useAuth();
  const qc = useQueryClient();
  const nav = useNavigate();
  const loc = useLocation();
  const [palette, setPalette] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [theme, setThemeState] = useState<Theme>(getTheme());
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => get<AppSettings>("/settings"), staleTime: 60_000 });
  const dash = useQuery({ queryKey: ["dashboard"], queryFn: () => get<{ counts: { candidates: number }; issues: AlertGroup[] }>("/dashboard"), staleTime: 30_000 });

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); }
      if (e.key === "/" && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement)) {
        e.preventDefault(); setPalette(true);
      }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);
  useEffect(() => setMobile(false), [loc.pathname]);

  const cycleTheme = () => {
    const next: Theme = theme === "system" ? "dark" : theme === "dark" ? "light" : "system";
    setTheme(next); setThemeState(next);
  };
  const logout = async () => {
    await post("/auth/logout").catch(() => {});
    qc.clear();
    nav("/login");
  };
  const ThemeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : SunMoon;
  const isMac = navigator.platform.toLowerCase().includes("mac");

  const sidebar = (
    <aside className="flex h-full w-[248px] shrink-0 flex-col bg-dark-1 text-mist">
      <div className="flex items-center gap-2.5 px-5 pb-2 pt-5">
        <LogoMark size={30} />
        <div className="leading-none">
          <Wordmark className="text-[19px] text-white" />
          <div className="mt-1 text-[9.5px] font-head font-semibold uppercase tracking-[0.14em] text-mist-soft">{t("app.tagline")}</div>
        </div>
      </div>
      <button onClick={() => setPalette(true)}
        className="mx-3 mt-4 flex items-center gap-2 rounded-lg border border-dark-line bg-white/[0.03] px-3 py-2 text-left text-[13px] text-mist-soft hover:border-brand/60 hover:text-mist">
        <Search size={15} /> <span className="flex-1">{t("nav.search")}</span>
        <kbd className="rounded border border-dark-line px-1.5 text-[10.5px]">{isMac ? "⌘K" : "Ctrl K"}</kbd>
      </button>
      <nav className="flex-1 overflow-y-auto px-3 pb-4 scroll-thin">
        <Group label={t("nav.overview")}>
          <Item to="/" end icon={<LayoutDashboard size={17} />}>{t("nav.dashboard")}</Item>
          <Item to="/alerts" icon={<Bell size={17} />} badge={openAlerts(dash.data?.issues)} badgeTitle={t("alerts.badge")}>{t("nav.alerts")}</Item>
          <Item to="/map" icon={<Share2 size={17} />}>{t("nav.map")}</Item>
          <Item to="/heatmap" icon={<Grid3x3 size={17} />}>{t("nav.heatmap")}</Item>
          <Item to="/vulnerabilities" icon={<ShieldAlert size={17} />}>{t("nav.vulns")}</Item>
          <Item to="/asm" icon={<Crosshair size={17} />}>{t("nav.asm")}</Item>
        </Group>
        <Group label={t("assets.kicker")}>
          <Item to="/assets" icon={<Boxes size={17} />}>{t("nav.assets")}</Item>
          <Item to="/applications" icon={<AppWindow size={17} />}>{t("nav.applications")}</Item>
          <Item to="/sites" icon={<MapPin size={17} />}>{t("nav.sites")}</Item>
          <Item to="/merge" icon={<Combine size={17} />} badge={dash.data?.counts.candidates}>{t("nav.merge")}</Item>
          {settings.data?.costs_in_nav && <Item to="/costs" icon={<Wallet size={17} />}>{t("nav.costs")}</Item>}
        </Group>
        <Group label={t("nav.ipam")}>
          <Item to="/ipam" end icon={<Network size={17} />}>{t("nav.prefixes")}</Item>
          <Item to="/ipam/addresses" icon={<Globe size={17} />}>{t("nav.addresses")}</Item>
          <Item to="/ipam/vlans" icon={<Cable size={17} />}>{t("nav.vlans")}</Item>
          <Item to="/ipam/vrfs" icon={<Waypoints size={17} />}>{t("nav.vrfs")}</Item>
          <Item to="/dns" icon={<AtSign size={17} />}>{t("nav.dns")}</Item>
        </Group>
        <Group label={t("nav.sources")}>
          <Item to="/sources" icon={<PlugZap size={17} />}>{t("nav.sources")}</Item>
          <Item to="/agents" icon={<RadioTower size={17} />}>{t("nav.agents")}</Item>
        </Group>
        {can("admin") && (
          <Group label={t("nav.admin")}>
            <Item to="/admin/users" icon={<Users size={17} />}>{t("nav.users")}</Item>
            <Item to="/admin/oidc" icon={<UserCog size={17} />}>{t("nav.oidc")}</Item>
            <Item to="/admin/iris" icon={<Siren size={17} />}>{t("nav.iris")}</Item>
            <Item to="/admin/settings" icon={<Settings size={17} />}>{t("nav.settings")}</Item>
            <Item to="/admin/audit" icon={<ScrollText size={17} />}>{t("nav.audit")}</Item>
          </Group>
        )}
      </nav>
      <div className="border-t border-dark-line px-3 py-3">
        <NavLink to="/profile" className="flex items-center gap-3 rounded-lg px-2 py-2 hover:bg-white/5">
          <span className="grid h-8 w-8 place-items-center rounded-full bg-brand/25 text-brand-lite"><UserRound size={16} /></span>
          <span className="min-w-0 flex-1 leading-tight">
            <span className="block truncate text-[13px] font-semibold text-white">{me?.display_name || me?.username}</span>
            <span className="block text-[11px] text-mist-soft">{t(`admin.roles.${me?.role ?? "viewer"}`)}</span>
          </span>
        </NavLink>
        <div className="mt-1 flex items-center gap-1">
          <button title={t(`theme.${theme}`)} onClick={cycleTheme} className="rounded-md p-2 text-mist-soft hover:bg-white/5 hover:text-mist"><ThemeIcon size={16} /></button>
          <button title="Sprache / Language" onClick={() => setLanguage(i18n.language === "de" ? "en" : "de")}
            className="flex items-center gap-1 rounded-md p-2 text-[11px] font-bold text-mist-soft hover:bg-white/5 hover:text-mist">
            <Languages size={16} /> {i18n.language.toUpperCase()}
          </button>
          <span className="flex-1" />
          <button title={t("nav.logout")} onClick={logout} className="rounded-md p-2 text-mist-soft hover:bg-white/5 hover:text-coral"><LogOut size={16} /></button>
        </div>
      </div>
    </aside>
  );

  return (
    <div className="flex h-full">
      <div className="hidden lg:block">{sidebar}</div>
      {mobile && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          {sidebar}
          <button className="flex-1 bg-dark-2/60" onClick={() => setMobile(false)} aria-label="close"><X className="ml-auto mr-4 text-white" /></button>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center gap-3 border-b border-line px-4 py-2.5 lg:hidden">
          <button onClick={() => setMobile(true)} className="p-1"><Menu size={20} /></button>
          <LogoMark size={22} /> <Wordmark className="text-[16px]" />
          <span className="flex-1" />
          <button onClick={() => setPalette(true)} className="p-1"><Search size={18} /></button>
        </div>
        <main className="min-h-0 flex-1 overflow-y-auto scroll-thin">
          <div className="mx-auto max-w-[1440px] px-5 py-7 lg:px-9">
            <Outlet />
          </div>
          <footer className="px-9 pb-6 pt-2 text-center text-[11.5px] text-fg-soft">
            {t("footer")}
            {me?.version && <> · <span title={t("version")}>Netventory {me.version.startsWith("v") || me.version === "dev" ? me.version : `v${me.version}`}</span></>}
          </footer>
        </main>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}
