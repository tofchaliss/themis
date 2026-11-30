// The rebuild policy (EDR-REBUILD-01 D2, D11, D17): seven fixed fields that say when an image
// rebuild is worth asking for. One always exists for the installation; a Product or a Release
// may store its own, which then applies as a whole. This form sends every field and names the
// signed-in user. Every rule is Governance's, and its refusal is shown as it came.
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/native-select";
import { ErrorPanel } from "@/components/states";
import { when } from "@/components/when";
import { apiDelete, apiGet, apiPut, ApiError } from "@/lib/api";
import { asArray } from "@/lib/utils";
import type { components as Governance } from "@/types/api/governance";

export type PolicyRecord = Governance["schemas"]["RebuildPolicyRecord"];
type InForce = Governance["schemas"]["RebuildPolicyInForce"];
type Mode = PolicyRecord["mode"];
type Floor = PolicyRecord["severity_floor"];

export type RebuildPolicyKind = "installation" | "product" | "release";

/** The fields a person edits. The cool-down is typed in hours. */
export type PolicyDraft = {
  mode: Mode;
  fix_required: boolean;
  severity_floor: Floor;
  count_known_exploited: boolean;
  skip_decided: boolean;
  carrier_only: boolean;
  cool_down_hours: string;
};

/** The shipped defaults (D2), used to fill the form of a level that stores nothing yet. */
export const POLICY_DEFAULTS: PolicyDraft = {
  mode: "ask",
  fix_required: true,
  severity_floor: "high",
  count_known_exploited: true,
  skip_decided: true,
  carrier_only: true,
  cool_down_hours: "24",
};

export const MODE_TEXT: Record<Mode, string> = {
  off: "off: no rebuild is asked for",
  ask: "ask: a person is told, and a person starts the build",
  auto: "auto: the request is sent without asking",
};

const MAX_HOURS = 8760;

export const hoursOf = (seconds: number) => String(Math.round((seconds / 3600) * 100) / 100);

export function draftOf(p: PolicyRecord): PolicyDraft {
  return {
    mode: p.mode,
    fix_required: p.fix_required,
    severity_floor: p.severity_floor,
    count_known_exploited: p.count_known_exploited,
    skip_decided: p.skip_decided,
    carrier_only: p.carrier_only,
    cool_down_hours: hoursOf(p.cool_down_seconds),
  };
}

/** The cool-down in seconds, or why it cannot be sent. */
export function coolDownSeconds(hours: string): { seconds: number } | { error: string } {
  const n = Number(hours);
  if (hours.trim() === "" || !Number.isFinite(n) || n < 0 || n > MAX_HOURS) return { error: `the cool-down must be between 0 and ${MAX_HOURS} hours` };
  return { seconds: Math.round(n * 3600) };
}

export function policyPath(kind: RebuildPolicyKind, id: string): string {
  return kind === "installation" ? "/rebuild-policy" : `/${kind}s/${encodeURIComponent(id)}/rebuild-policy`;
}

const failure = (e: unknown) => (e instanceof ApiError ? e.message : "request failed");

const above: Record<RebuildPolicyKind, string> = {
  installation: "",
  product: "It takes the installation policy.",
  release: "It takes its product's policy, or the installation policy.",
};

function Switch({ id, label, hint, checked, onChange }: { id: string; label: string; hint: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label htmlFor={id} className="flex items-start gap-2">
      <input id={id} type="checkbox" className="mt-0.5 size-4 accent-[var(--accent)]" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="font-medium">{label}</span>
        <span className="block text-ink-2">{hint}</span>
      </span>
    </label>
  );
}

function InForceLine({ f }: { f: InForce }) {
  const tag = f.tag?.tag ? `tag ${f.tag.tag} on the ${f.tag.level}` : "no rebuild tag";
  return (
    <p className="text-ink-2" data-testid="in-force">
      In force for this release: the {f.policy.scope_kind} policy, version {f.policy.version}. The policies allow at most <b>{f.mode_ceiling}</b> (set by
      the {f.mode_set_by === "installation" ? "installation policy" : "policy in force"}).{" "}
      {f.tags_applied ? (
        <>
          With the tags ({tag}) the mode is <b>{f.effective_mode}</b>
          {f.effective_mode_set_by === "tag" && !f.tag?.tag ? ": a release with no rebuild tag takes no part." : "."}
        </>
      ) : (
        "The tags could not be read."
      )}
    </p>
  );
}

export function RebuildPolicyEditor({ kind, id, name, actor, canWrite }: { kind: RebuildPolicyKind; id: string; name: string; actor: string; canWrite: boolean }) {
  const qc = useQueryClient();
  const path = policyPath(kind, id);
  const key = ["rebuild-policy", kind, id];
  const stored = useQuery({ queryKey: key, queryFn: () => apiGet<PolicyRecord>("governance", path) });
  const history = useQuery({ queryKey: [...key, "history"], queryFn: async () => asArray<PolicyRecord>(await apiGet("governance", `${path}/history`)) });
  const inForce = useQuery({
    queryKey: ["rebuild-policy-in-force", id],
    enabled: kind === "release",
    retry: false,
    queryFn: () => apiGet<InForce>("governance", `${path}/in-force`),
  });
  const current = stored.data ?? null;
  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [note, setNote] = useState("");
  const value = draft ?? (current ? draftOf(current) : POLICY_DEFAULTS);
  const set = <K extends keyof PolicyDraft>(k: K, v: PolicyDraft[K]) => setDraft({ ...value, [k]: v });
  const done = (said: string) => {
    setDraft(null);
    setNote(said);
    void qc.invalidateQueries({ queryKey: ["rebuild-policy"] });
    void qc.invalidateQueries({ queryKey: ["rebuild-policies"] });
    void qc.invalidateQueries({ queryKey: ["rebuild-policy-in-force"] });
  };
  const save = useMutation({
    mutationFn: (body: Governance["schemas"]["RebuildPolicyPut"]) => apiPut("governance", path, body),
    onSuccess: () => done("saved"),
    onError: (e) => setNote(`not saved: ${failure(e)}`),
  });
  const remove = useMutation({
    mutationFn: () => apiDelete("governance", `${path}?updated_by=${encodeURIComponent(actor)}`),
    onSuccess: () => done("removed"),
    onError: (e) => setNote(`not removed: ${failure(e)}`),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const cd = coolDownSeconds(value.cool_down_hours);
    if ("error" in cd) {
      setNote(`not saved: ${cd.error}`);
      return;
    }
    if (value.mode === "auto" && !window.confirm("Mode auto sends a rebuild request without asking a person. Save it?")) return;
    save.mutate({
      mode: value.mode,
      fix_required: value.fix_required,
      severity_floor: value.severity_floor,
      count_known_exploited: value.count_known_exploited,
      skip_decided: value.skip_decided,
      carrier_only: value.carrier_only,
      cool_down_seconds: cd.seconds,
      updated_by: actor,
    });
  };
  const onRemove = () => {
    if (!window.confirm(`Remove the rebuild policy of this ${kind}? The history is kept.`)) return;
    remove.mutate();
  };
  const busy = save.isPending || remove.isPending;
  const p = `rp-${kind}`;
  const state =
    kind === "installation"
      ? current && current.version > 0
        ? `Version ${current.version}, saved by ${current.updated_by}, ${when(current.updated_at)}.`
        : "Nothing is stored yet: the shipped defaults are in force."
      : current
        ? `Stored here: version ${current.version}, saved by ${current.updated_by}, ${when(current.updated_at)}.`
        : `No policy is stored on this ${kind}. ${above[kind]} The form shows the shipped defaults.`;

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          Rebuild policy — {kind === "installation" ? "installation" : `${kind} ${name}`}
        </CardTitle>
        <CardDescription>
          Says when an image rebuild is worth asking for. A policy applies as a whole: a release's own before its product's before the installation's. A
          product or release policy can lower the mode and never lift it above the installation's. A release takes part only with a tag{" "}
          <code>rebuild:ask</code> or <code>rebuild:auto</code>; <code>rebuild:off</code> always wins.
          {kind === "installation" ? " Changing this one needs an admin key." : " Changing it needs an admin key or the product's own key."}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {stored.isError ? (
          <ErrorPanel error={stored.error} />
        ) : stored.isPending ? (
          <p className="text-ink-2">reading…</p>
        ) : (
          <>
            <p className="text-ink-2">{state}</p>
            {inForce.data && <InForceLine f={inForce.data} />}
            {inForce.isError && <p className="text-ink-2">The policy in force could not be read: {failure(inForce.error)}</p>}
            <form onSubmit={submit} className="flex flex-col gap-3">
              <div className="grid gap-3 md:grid-cols-3">
                <label htmlFor={`${p}-mode`} className="flex flex-col gap-1 font-medium">
                  Mode
                  <Select id={`${p}-mode`} value={value.mode} onChange={(e) => set("mode", e.target.value as Mode)}>
                    {(Object.keys(MODE_TEXT) as Mode[]).map((m) => (
                      <option key={m} value={m}>
                        {MODE_TEXT[m]}
                      </option>
                    ))}
                  </Select>
                </label>
                <label htmlFor={`${p}-floor`} className="flex flex-col gap-1 font-medium">
                  Severity floor
                  <Select id={`${p}-floor`} value={value.severity_floor} onChange={(e) => set("severity_floor", e.target.value as Floor)}>
                    {(["low", "medium", "high", "critical"] as Floor[]).map((s) => (
                      <option key={s} value={s}>
                        {s} and above
                      </option>
                    ))}
                  </Select>
                </label>
                <label htmlFor={`${p}-cool`} className="flex flex-col gap-1 font-medium">
                  Cool-down (hours)
                  <Input
                    id={`${p}-cool`}
                    inputMode="decimal"
                    value={value.cool_down_hours}
                    onChange={(e) => set("cool_down_hours", e.target.value)}
                    title="The shortest time between two rebuild requests for one release. 0 = none."
                  />
                </label>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <Switch
                  id={`${p}-fix`}
                  label="Fix required"
                  hint="Count a finding only when a fixed version of its package is known."
                  checked={value.fix_required}
                  onChange={(v) => set("fix_required", v)}
                />
                <Switch
                  id={`${p}-kev`}
                  label="Count known exploited"
                  hint="A finding attackers already use counts, whatever its severity."
                  checked={value.count_known_exploited}
                  onChange={(v) => set("count_known_exploited", v)}
                />
                <Switch
                  id={`${p}-decided`}
                  label="Skip decided"
                  hint="Do not count a finding decided not affected or accepted risk."
                  checked={value.skip_decided}
                  onChange={(v) => set("skip_decided", v)}
                />
                <Switch
                  id={`${p}-carrier`}
                  label="Carrier only"
                  hint="Count only the package that carries the flaw, not all that were rebuilt with it."
                  checked={value.carrier_only}
                  onChange={(v) => set("carrier_only", v)}
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="submit" disabled={!canWrite || busy} title={canWrite ? undefined : "Your key is read-only"}>
                  Save policy
                </Button>
                {kind !== "installation" && current && (
                  <Button type="button" variant="outline" disabled={!canWrite || busy} onClick={onRemove}>
                    Remove policy
                  </Button>
                )}
                <span className="text-ink-2" role="status">
                  {busy ? "working…" : note}
                </span>
              </div>
            </form>
            {(history.data ?? []).length > 0 && <PolicyTable caption="History" rows={history.data ?? []} historyOf />}
          </>
        )}
      </CardContent>
    </Card>
  );
}

const yes = (b: boolean) => (b ? "yes" : "no");

/** One row per policy record: the list of all policies in force, or the history of one. */
export function PolicyTable({ caption, rows, historyOf, names }: { caption: string; rows: PolicyRecord[]; historyOf?: boolean; names?: Record<string, string> }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left">
        <caption className="pb-1 text-left font-medium">{caption}</caption>
        <thead>
          <tr className="text-ink-2">
            {!historyOf && <th className="py-1.5 pr-3 font-medium">Level</th>}
            <th className="py-1.5 pr-3 font-medium">Version</th>
            <th className="py-1.5 pr-3 font-medium">Mode</th>
            <th className="py-1.5 pr-3 font-medium">Floor</th>
            <th className="py-1.5 pr-3 font-medium">Fix required</th>
            <th className="py-1.5 pr-3 font-medium">Known exploited</th>
            <th className="py-1.5 pr-3 font-medium">Skip decided</th>
            <th className="py-1.5 pr-3 font-medium">Carrier only</th>
            <th className="py-1.5 pr-3 font-medium">Cool-down</th>
            <th className="py-1.5 pr-3 font-medium">By</th>
            <th className="py-1.5 pr-3 font-medium">When</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.scope_kind}:${r.scope_id}:${r.version}`} className="border-t border-line">
              {!historyOf && (
                <td className="py-1.5 pr-3">
                  {r.scope_kind}
                  {r.scope_id && <span className="ml-1 text-ink-2">{names?.[r.scope_id] ?? r.scope_id.slice(0, 8)}</span>}
                </td>
              )}
              <td className="py-1.5 pr-3">
                {r.version === 0 ? "defaults" : r.version}
                {r.removed && (
                  <Badge tone="neutral" className="ml-1">
                    removed
                  </Badge>
                )}
              </td>
              <td className="py-1.5 pr-3">{r.mode}</td>
              <td className="py-1.5 pr-3">{r.severity_floor}</td>
              <td className="py-1.5 pr-3">{yes(r.fix_required)}</td>
              <td className="py-1.5 pr-3">{yes(r.count_known_exploited)}</td>
              <td className="py-1.5 pr-3">{yes(r.skip_decided)}</td>
              <td className="py-1.5 pr-3">{yes(r.carrier_only)}</td>
              <td className="py-1.5 pr-3">{hoursOf(r.cool_down_seconds)} h</td>
              <td className="py-1.5 pr-3">{r.updated_by ?? ""}</td>
              <td className="py-1.5 pr-3">{r.updated_at ? when(r.updated_at) : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
