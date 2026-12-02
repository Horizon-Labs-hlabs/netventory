import { useEffect, useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Search } from "lucide-react";
import { get, type AuditEntry } from "../../lib/api";
import { fmtDate } from "../../lib/util";
import { Button, PageHeader, Spinner } from "../../components/ui";

export function AuditPage() {
  const { t } = useTranslation();
  const [q, setQ] = useState("");
  const [dq, setDq] = useState("");
  useEffect(() => { const h = setTimeout(() => setDq(q), 250); return () => clearTimeout(h); }, [q]);
  const list = useInfiniteQuery({
    queryKey: ["audit", dq],
    queryFn: ({ pageParam }) => get<AuditEntry[]>(`/audit?limit=100&q=${encodeURIComponent(dq)}${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.length === 100 ? last[last.length - 1].id : undefined),
  });
  const rows = list.data?.pages.flat() ?? [];
  return (
    <>
      <PageHeader kicker={t("nav.admin")} title={t("admin.auditTitle")} />
      <div className="relative mb-4 max-w-md">
        <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-fg-soft" />
        <input className="input !pl-9" value={q} onChange={(e) => setQ(e.target.value)} placeholder={`${t("admin.action")}, ${t("admin.user")} …`} />
      </div>
      <div className="card overflow-hidden">
        {list.isLoading ? <Spinner /> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>{t("admin.at")}</th><th>{t("admin.user")}</th><th>{t("admin.action")}</th><th>{t("admin.entity")}</th><th>{t("common.description")}</th><th>IP</th></tr></thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap text-[12.5px]">{fmtDate(e.at, true)}</td>
                    <td className="font-medium">{e.username || "system"}</td>
                    <td className="font-mono text-[12px] text-brand-deep dark:text-brand-lite">{e.action}</td>
                    <td className="text-[12.5px]">{e.entity_type}{e.entity_id && <span className="ml-1 font-mono text-[11px] text-fg-soft">{e.entity_id.slice(0, 8)}</span>}</td>
                    <td className="max-w-[380px] truncate text-[12.5px]" title={e.summary}>{e.summary}</td>
                    <td className="font-mono text-[11.5px] text-fg-soft">{e.ip}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {list.hasNextPage && <div className="mt-3 text-center"><Button loading={list.isFetchingNextPage} onClick={() => list.fetchNextPage()}>{t("common.more")}</Button></div>}
    </>
  );
}
