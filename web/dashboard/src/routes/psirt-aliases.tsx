// The PSIRT alias list (EDR-PSIRT-02 D6; PSIRT-ALIAS-GUI-1): which source name means which of our
// components. A PSIRT card states an alias from one match ("Confirm", "Not ours"); this page lists
// every statement in force with who, when and why, each pair's full history, and states the
// opposite of one, which is the only way back from a wrong "Not ours". Admin only, like the write.
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Empty, ErrorPanel, Loading } from "@/components/states";
import { when } from "@/components/when";
import { apiGet, apiPost } from "@/lib/api";
import { useWhoAmI, type PSIRTAlias } from "@/lib/queries";
import { canEditBulletins } from "@/components/bulletins";

type State = PSIRTAlias["state"];

const STATE_LABEL: Record<State, string> = { confirmed: "Confirmed: ours", rejected: "Not ours", proposed: "Proposed" };
const STATE_TONE: Record<State, "good" | "crit" | "info"> = { confirmed: "good", rejected: "crit", proposed: "info" };

/** The pair a statement is about, as one key. */
export const pairKey = (a: Pick<PSIRTAlias, "source_vendor" | "source_name" | "component_identity">) =>
  `${a.source_vendor}\u0000${a.source_name}\u0000${a.component_identity}`;

/** One pair: the statement in force and every statement about the pair, newest first. */
export type AliasPair = { current: PSIRTAlias; history: PSIRTAlias[] };

/** Groups the full list by pair; a pair with no statement in force (none should exist) is left out. */
export function groupAliases(rows: PSIRTAlias[]): AliasPair[] {
  const byPair = new Map<string, PSIRTAlias[]>();
  for (const a of rows) {
    const k = pairKey(a);
    byPair.set(k, [...(byPair.get(k) ?? []), a]);
  }
  const out: AliasPair[] = [];
  for (const list of byPair.values()) {
    const history = [...list].sort((x, y) => y.set_at.localeCompare(x.set_at) || y.id - x.id);
    const current = history.find((a) => !a.ended_at);
    if (current) out.push({ current, history });
  }
  return out.sort((x, y) => y.current.set_at.localeCompare(x.current.set_at) || y.current.id - x.current.id);
}

/** What "state the opposite" sets: confirmed ⇄ rejected; a proposal is confirmed or rejected. */
export const opposites = (s: State): State[] => (s === "confirmed" ? ["rejected"] : s === "rejected" ? ["confirmed"] : ["confirmed", "rejected"]);

const sourceLabel = (a: PSIRTAlias) => (a.source_vendor ? `${a.source_vendor} : ${a.source_name}` : a.source_name);

function StatePicker({ pair, onDone }: { pair: AliasPair; onDone: () => void }) {
  const qc = useQueryClient();
  const choices = opposites(pair.current.state);
  const [state, setState] = useState<State>(choices[0] ?? "confirmed");
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: () =>
      apiPost("knowledge", "/psirt/aliases", {
        source_vendor: pair.current.source_vendor,
        source_name: pair.current.source_name,
        component_identity: pair.current.component_identity,
        state,
        reason: reason.trim(),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["psirt-aliases"] });
      void qc.invalidateQueries({ queryKey: ["psirt-alerts"] });
      onDone();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (reason.trim()) save.mutate();
  };
  return (
    <form onSubmit={submit} className="mt-2 flex flex-wrap items-end gap-2 rounded-lg border border-line p-2">
      {choices.length > 1 ? (
        <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
          New statement
          <select className="rounded-lg border border-line bg-card px-2 py-1 text-[13px]" value={state} onChange={(e) => setState(e.target.value as State)}>
            {choices.map((c) => (
              <option key={c} value={c}>
                {STATE_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <span className="text-xs text-ink-2">
          New statement: <strong>{STATE_LABEL[state]}</strong>
        </span>
      )}
      <label className="flex min-w-64 flex-1 flex-col gap-1 text-xs font-medium text-ink-2">
        Why (required)
        <Input value={reason} required maxLength={500} onChange={(e) => setReason(e.target.value)} />
      </label>
      <Button type="submit" size="sm" disabled={save.isPending || !reason.trim()}>
        Record
      </Button>
      <Button type="button" size="sm" variant="outline" onClick={onDone}>
        Cancel
      </Button>
      {save.error && (
        <p role="alert" className="w-full text-xs text-crit">
          {save.error.message}
        </p>
      )}
    </form>
  );
}

function PairRow({ pair }: { pair: AliasPair }) {
  const [open, setOpen] = useState(false);
  const [changing, setChanging] = useState(false);
  const a = pair.current;
  return (
    <li className="border-b border-line py-3 last:border-0">
      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <Badge tone={STATE_TONE[a.state]}>{STATE_LABEL[a.state]}</Badge>
        <span className="font-mono text-xs">{sourceLabel(a)}</span>
        <span className="text-ink-2">means</span>
        <span className="font-mono text-xs">{a.component_identity}</span>
      </div>
      <p className="mt-1 text-xs text-ink-2">
        {a.actor_id}, {when(a.set_at)}: “{a.reason}”
      </p>
      <div className="mt-1 flex gap-2">
        <Button size="sm" variant="ghost" onClick={() => setOpen(!open)} aria-expanded={open}>
          {open ? "Hide history" : `History (${pair.history.length})`}
        </Button>
        {!changing && (
          <Button size="sm" variant="outline" onClick={() => setChanging(true)}>
            State the opposite
          </Button>
        )}
      </div>
      {changing && <StatePicker pair={pair} onDone={() => setChanging(false)} />}
      {open && (
        <ol className="mt-2 flex flex-col gap-1 border-l border-line pl-3 text-xs" aria-label="History of this pair">
          {pair.history.map((h) => (
            <li key={h.id}>
              <Badge tone={STATE_TONE[h.state]}>{STATE_LABEL[h.state]}</Badge> {h.actor_id}, {when(h.set_at)}: “{h.reason}”
              {h.ended_at ? (
                <span className="text-muted">
                  {" "}
                  · ended {when(h.ended_at)} by {h.ended_by || "unknown"} ({h.end_cause || "no cause"})
                </span>
              ) : (
                <span className="text-good"> · in force</span>
              )}
            </li>
          ))}
        </ol>
      )}
    </li>
  );
}

export function PSIRTAliases() {
  const who = useWhoAmI();
  const admin = canEditBulletins(who.data);
  const [filter, setFilter] = useState("");
  const list = useQuery({
    queryKey: ["psirt-aliases"],
    queryFn: () => apiGet<PSIRTAlias[]>("knowledge", "/psirt/aliases?history=true"),
    enabled: admin,
  });
  if (who.isPending) return <Loading what="your access" />;
  if (!admin)
    return (
      <Card>
        <CardHeader>
          <CardTitle>PSIRT aliases</CardTitle>
          <CardDescription>This tab is for admin-scope operators: an alias changes matching for every product, so only an admin may state one.</CardDescription>
        </CardHeader>
      </Card>
    );
  if (list.isPending) return <Loading what="aliases" />;
  if (list.error) return <ErrorPanel error={list.error} />;
  if (list.data === null) return <Empty title="No alias list">This Knowledge node does not serve the PSIRT alias list.</Empty>;
  const pairs = groupAliases(list.data);
  const q = filter.trim().toLowerCase();
  const shown = q ? pairs.filter((p) => `${p.current.source_vendor} ${p.current.source_name} ${p.current.component_identity}`.toLowerCase().includes(q)) : pairs;
  return (
    <Card>
      <CardHeader>
        <CardTitle>PSIRT aliases</CardTitle>
        <CardDescription>
          Which source name means which of our components. “Confirmed: ours” raises every match of the pair to “Confirmed name”; “Not ours” removes the
          pair from name matching. A statement is never changed or deleted: a new one ends the one in force, and both stay in the history. A wrong
          “Not ours” is taken back here.
        </CardDescription>
      </CardHeader>
      <div className="px-5 pb-5">
        <label className="mb-2 flex max-w-sm flex-col gap-1 text-xs font-medium text-ink-2">
          Find a name
          <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="vendor, name or component" />
        </label>
        {pairs.length === 0 ? (
          <Empty title="No alias yet">Aliases are stated from a match on a PSIRT card (“Confirm”, “Not ours”).</Empty>
        ) : shown.length === 0 ? (
          <Empty title="No alias matches" />
        ) : (
          <ul aria-label="Aliases in force">
            {shown.map((p) => (
              <PairRow key={pairKey(p.current)} pair={p} />
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}
