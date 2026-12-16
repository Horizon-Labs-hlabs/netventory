import { useState } from "react";
import { Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { KeyRound, Plus, RadioTower, Trash2 } from "lucide-react";
import { del, get, patch, post, type Agent } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, cx, errMsg } from "../lib/util";
import { Badge, Button, Copy, Empty, ErrorBox, Field, Modal, PageHeader, Spinner, toast, useConfirm } from "../components/ui";

const IMAGE = "ghcr.io/horizon-labs-hlabs/netventory-agent:latest";
const SCANNER_IMAGE = "ghcr.io/horizon-labs-hlabs/netventory-vulnscan:latest";
// Placeholder in the documentation range (RFC 5737): it scans nothing until replaced.
const SCAN_ALLOW_HINT = "192.0.2.0/24";

// The scanner gets no host network and no capabilities: it only opens
// outgoing TCP connections. NV_SCAN_ALLOW is its local, mandatory boundary.
function scannerSnippets(token: string) {
  const url = window.location.origin;
  const docker = [
    "docker run -d --name netventory-vulnscan --restart unless-stopped \\",
    "  --read-only --cap-drop ALL \\",
    "  --security-opt no-new-privileges:true \\",
    "  --tmpfs /tmp:size=64m,noexec,nosuid,nodev \\",
    "  --pids-limit 256 --memory 512m \\",
    `  -e NV_URL=${url} \\`,
    `  -e NV_TOKEN=${token} \\`,
    `  -e NV_SCAN_ALLOW=${SCAN_ALLOW_HINT} \\`,
    `  ${SCANNER_IMAGE}`,
  ].join("\n");
  const compose = [
    "services:",
    "  netventory-vulnscan:",
    `    image: ${SCANNER_IMAGE}`,
    "    restart: unless-stopped",
    "    read_only: true",
    "    tmpfs: [\"/tmp:size=64m,noexec,nosuid,nodev\"]",
    "    cap_drop: [ALL]",
    "    security_opt: [\"no-new-privileges:true\"]",
    "    pids_limit: 256",
    "    mem_limit: 512m",
    "    environment:",
    `      NV_URL: ${url}`,
    `      NV_TOKEN: ${token}`,
    `      NV_SCAN_ALLOW: ${SCAN_ALLOW_HINT}   # the ONLY networks it may scan – replace`,
  ].join("\n");
  return { docker, compose };
}

function runSnippets(token: string) {
  const url = window.location.origin;
  const docker = [
    "docker run -d --name netventory-agent --restart unless-stopped \\",
    "  --network host --read-only --tmpfs /tmp:size=1m \\",
    "  --cap-drop ALL --cap-add NET_RAW \\",
    "  --security-opt no-new-privileges:true \\",
    `  -e NV_URL=${url} \\`,
    `  -e NV_TOKEN=${token} \\`,
    `  ${IMAGE}`,
  ].join("\n");
  const compose = [
    "services:",
    "  netventory-agent:",
    `    image: ${IMAGE}`,
    "    restart: unless-stopped",
    "    network_mode: host",
    "    read_only: true",
    "    tmpfs: [\"/tmp:size=1m\"]",
    "    cap_drop: [ALL]",
    "    cap_add: [NET_RAW]",
    "    security_opt: [\"no-new-privileges:true\"]",
    "    environment:",
    `      NV_URL: ${url}`,
    `      NV_TOKEN: ${token}`,
  ].join("\n");
  return { docker, compose };
}

export function AgentsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const q = useQuery({ queryKey: ["agents"], queryFn: () => get<Agent[]>("/agents"), refetchInterval: 15_000 });
  const [create, setCreate] = useState(false);
  const [f, setF] = useState({ name: "", poll_interval: 30 });
  const [err, setErr] = useState<string | null>(null);
  const [token, setToken] = useState<{ name: string; token: string } | null>(null);
  const [image, setImage] = useState<"agent" | "scanner">("agent");
  const refresh = () => qc.invalidateQueries({ queryKey: ["agents"] });

  const doCreate = async () => {
    setErr(null);
    try {
      const r = await post<{ id: string; token: string }>("/agents", { name: f.name, poll_interval: Number(f.poll_interval) });
      setCreate(false); setToken({ name: f.name, token: r.token }); setF({ name: "", poll_interval: 30 }); void refresh();
    } catch (e) { setErr(errMsg(e)); }
  };
  const rotate = async (a: Agent) => {
    if (!(await confirm.ask(t("agents.rotateConfirm", { name: a.name })))) return;
    try { const r = await post<{ token: string }>(`/agents/${a.id}/rotate-token`); setToken({ name: a.name, token: r.token }); void refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const toggle = async (a: Agent) => {
    try { await patch(`/agents/${a.id}`, { enabled: !a.enabled }); void refresh(); } catch (e) { toast.err(errMsg(e)); }
  };
  const remove = async (a: Agent) => {
    if (!(await confirm.ask(t("common.confirmDelete")))) return;
    try { await del(`/agents/${a.id}`); void refresh(); } catch (e) { toast.err(a.sources > 0 ? t("agents.inUse") : errMsg(e)); }
  };
  const snippets = token ? (image === "scanner" ? scannerSnippets(token.token) : runSnippets(token.token)) : null;

  return (
    <>
      <PageHeader kicker={t("nav.sources")} title={t("agents.title")}
        actions={can("admin") && <Button variant="primary" icon={<Plus size={15} />} onClick={() => { setErr(null); setCreate(true); }}>{t("agents.new")}</Button>}>
        <p className="mb-0 mt-1 text-[13px] text-fg-soft">{t("agents.hint")}</p>
      </PageHeader>
      <ErrorBox error={q.error} />
      <div className="card overflow-hidden">
        {q.isLoading ? <Spinner /> : !q.data?.length ? <Empty icon={<RadioTower size={36} />}>{t("agents.empty")}</Empty> : (
          <div className="overflow-x-auto scroll-thin">
            <table className="data">
              <thead><tr><th>{t("common.name")}</th><th>{t("common.status")}</th><th>{t("agents.host")}</th><th>{t("agents.version")}</th><th>{t("agents.capabilities")}</th><th>{t("nav.sources")}</th><th>{t("common.lastSeen")}</th><th /></tr></thead>
              <tbody>
                {q.data.map((a) => (
                  <tr key={a.id}>
                    <td><div className="font-semibold">{a.name}</div><div className="font-mono text-[11px] text-fg-soft">{a.token_prefix}…</div></td>
                    <td>
                      {!a.enabled ? <Badge>{t("common.disabled")}</Badge>
                        : a.online ? <Badge tone="brand">{t("agents.online")}</Badge>
                        : a.registered_at ? <Badge tone="crit">{t("agents.offline")}</Badge> : <Badge tone="warn">{t("agents.waiting")}</Badge>}
                    </td>
                    <td className="text-[12.5px]">{a.hostname || "–"}<div className="font-mono text-[11px] text-fg-soft">{[a.remote_ip, ...a.ips.slice(0, 2)].filter(Boolean).join(" · ")}</div></td>
                    <td className="text-[12.5px]">{a.version || "–"}{a.arch && <span className="ml-1 text-fg-soft">{a.os}/{a.arch}</span>}</td>
                    <td><div className="flex flex-wrap gap-1">{(a.capabilities ?? []).map((c) => <Badge key={c} tone={c === "vulnscan" || c === "asm" ? "crit" : "neutral"} className="whitespace-nowrap">{t(`agents.caps.${c}`, { defaultValue: c })}</Badge>)}</div>
                      {a.scan_allow.length > 0 && <div className="mt-1 max-w-[260px] text-[11.5px] text-fg-soft">{t("asm.boundary")}: <span className="break-words font-mono">{a.scan_allow.join(", ")}</span></div>}
                      {(a.capabilities ?? []).includes("vulnscan") && !a.capabilities.includes("asm") && <div className="mt-1 text-[11.5px] text-fg-soft">{t("agents.asmUpdate")}</div>}</td>
                    <td><Link to="/sources" className="font-semibold hover:text-brand">{a.sources}</Link></td>
                    <td className="whitespace-nowrap text-[12.5px] text-fg-soft">{ago(a.last_seen_at)}</td>
                    <td className="whitespace-nowrap text-right">
                      {can("admin") && (
                        <div className="flex justify-end gap-1">
                          <Button size="sm" variant="ghost" icon={<KeyRound size={13} />} onClick={() => rotate(a)}>{t("agents.rotate")}</Button>
                          <Button size="sm" variant="ghost" onClick={() => toggle(a)}>{a.enabled ? t("admin.disable") : t("admin.enable")}</Button>
                          <button className="px-1 text-fg-soft hover:text-crit" title={t("common.delete")} onClick={() => remove(a)}><Trash2 size={14} /></button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Modal open={create} onClose={() => setCreate(false)} title={t("agents.new")}
        footer={<><Button onClick={() => setCreate(false)}>{t("common.cancel")}</Button><Button variant="primary" onClick={doCreate}>{t("common.create")}</Button></>}>
        <div className="grid gap-4">
          <ErrorBox error={err} />
          <Field label={t("common.name")}><input className="input" placeholder="pi-office" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label={t("agents.pollInterval")} hint={t("agents.pollHint")}>
            <input className="input" type="number" min={10} max={600} value={f.poll_interval} onChange={(e) => setF({ ...f, poll_interval: Number(e.target.value) })} />
          </Field>
        </div>
      </Modal>

      <Modal open={!!token} onClose={() => setToken(null)} wide title={t("agents.tokenTitle", { name: token?.name })}
        footer={<Button variant="primary" onClick={() => setToken(null)}>{t("common.close")}</Button>}>
        {token && snippets && (
          <div className="grid gap-4">
            <p className="m-0 rounded-lg bg-warn/15 px-3 py-2 text-[12.5px]">{t("agents.tokenOnce")}</p>
            <div className="flex gap-2">
              {(["agent", "scanner"] as const).map((im) => (
                <button key={im} type="button" onClick={() => setImage(im)}
                  className={cx("flex-1 rounded-xl border px-3 py-2 text-left font-head text-[13px] font-bold", image === im ? "border-brand bg-brand/8" : "border-line hover:border-brand/50")}>
                  {t(im === "agent" ? "agents.imageAgent" : "agents.imageScanner")}
                </button>
              ))}
            </div>
            {image === "scanner" && <p className="m-0 rounded-lg bg-crit/10 px-3 py-2 text-[12.5px]">{t("agents.scannerHint")}</p>}
            <Field label="NV_TOKEN">
              <div className="flex items-center gap-2"><code className="input flex-1 overflow-x-auto font-mono text-[12px]">{token.token}</code><Copy text={token.token}><span className="font-sans text-[12px]">{t("common.copy")}</span></Copy></div>
            </Field>
            <div>
              <div className="mb-1 flex items-center justify-between text-[12px] font-semibold text-fg-soft">docker run<Copy text={snippets.docker}><span className="font-sans">{t("common.copy")}</span></Copy></div>
              <pre className="m-0 overflow-x-auto rounded-lg bg-soft p-3 font-mono text-[11.5px]">{snippets.docker}</pre>
            </div>
            <div>
              <div className="mb-1 flex items-center justify-between text-[12px] font-semibold text-fg-soft">docker-compose.yml<Copy text={snippets.compose}><span className="font-sans">{t("common.copy")}</span></Copy></div>
              <pre className="m-0 overflow-x-auto rounded-lg bg-soft p-3 font-mono text-[11.5px]">{snippets.compose}</pre>
            </div>
            {image === "agent" && <p className="m-0 text-[12.5px] text-fg-soft">{t("agents.runHint")}</p>}
          </div>
        )}
      </Modal>
      {confirm.node}
    </>
  );
}
