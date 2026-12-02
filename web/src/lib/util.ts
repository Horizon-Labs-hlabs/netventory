import i18n from "./i18n";

export function ago(iso: string | null | undefined): string {
  if (!iso) return i18n.t("common.never");
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  const t = s < 60 ? i18n.t("time.s", { n: Math.round(s) }) : s < 3600 ? i18n.t("time.m", { n: Math.round(s / 60) })
    : s < 86400 ? i18n.t("time.h", { n: Math.round(s / 3600) }) : i18n.t("time.d", { n: Math.round(s / 86400) });
  return i18n.t("common.ago", { t });
}

export function fmtDate(iso: string | null | undefined, withTime = false): string {
  if (!iso) return "–";
  const d = new Date(iso);
  return withTime ? d.toLocaleString(i18n.language) : d.toLocaleDateString(i18n.language);
}

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function errMsg(e: unknown): string {
  if (e && typeof e === "object" && "message" in e) return String((e as Error).message);
  return i18n.t("common.error");
}

// Theme: "light" | "dark" | "system"
export type Theme = "light" | "dark" | "system";
export function getTheme(): Theme {
  const t = localStorage.getItem("nv.theme");
  return t === "light" || t === "dark" ? t : "system";
}
export function applyTheme(t: Theme = getTheme()) {
  const dark = t === "dark" || (t === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}
export function setTheme(t: Theme) {
  if (t === "system") localStorage.removeItem("nv.theme");
  else localStorage.setItem("nv.theme", t);
  applyTheme(t);
}

export function parseTags(s: string): string[] {
  return s.split(",").map((x) => x.trim()).filter(Boolean);
}
