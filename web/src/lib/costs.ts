import { useQuery } from "@tanstack/react-query";
import i18n from "./i18n";
import { get, type Settings } from "./api";

export interface MoneyFormat {
  /** Formats a net amount, with VAT added when the settings ask for gross amounts. */
  (net: number | null | undefined, digits?: number): string;
  gross: boolean;
  currency: string;
  /** Turns a displayed amount back into a net one (for inputs). */
  toNet: (shown: number) => number;
  /** Turns a net amount into the displayed one. */
  shown: (net: number) => number;
}

export function moneyFormat(s?: Pick<Settings, "costs_gross" | "costs_vat_rate" | "costs_currency">): MoneyFormat {
  const gross = !!s?.costs_gross;
  const factor = gross ? 1 + (s?.costs_vat_rate ?? 19) / 100 : 1;
  const currency = s?.costs_currency || "EUR";
  const fmt = ((net: number | null | undefined, digits = 2) => {
    if (net == null || Number.isNaN(net)) return "–";
    try {
      return new Intl.NumberFormat(i18n.language, { style: "currency", currency, minimumFractionDigits: digits, maximumFractionDigits: digits }).format(net * factor);
    } catch {
      return `${(net * factor).toFixed(digits)} ${currency}`;
    }
  }) as MoneyFormat;
  fmt.gross = gross;
  fmt.currency = currency;
  fmt.toNet = (shown) => shown / factor;
  fmt.shown = (net) => Math.round(net * factor * 10000) / 10000;
  return fmt;
}

/** Money formatting according to the cost settings (net or gross, currency). */
export function useMoney(): MoneyFormat {
  const s = useQuery({ queryKey: ["settings"], queryFn: () => get<Settings>("/settings"), staleTime: 60_000 });
  return moneyFormat(s.data);
}
