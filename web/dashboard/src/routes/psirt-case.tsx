// One PSIRT case (EDR-PSIRT-02 step I6 part 1): what opened it, the workstream of each product
// with its exposures, the accounts of a close, and the history. An admin works the case here;
// every write is Governance's rule, and a refusal is shown as it came. Nothing on this page
// decides whether a release is affected: that is the Position on the Finding a row links to.
import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { canEditBulletins as isAdmin } from "@/components/bulletins";
import { CaseStateBadge } from "@/components/case-state";
import { Paged } from "@/components/pager";
import { Empty, ErrorPanel } from "@/components/states";
import { ago, when } from "@/components/when";
import { errorText } from "@/lib/intake";
import { useProject, useRelease, useWhoAmI } from "@/lib/queries";
import { decideHash, releaseHash } from "@/lib/router";
import {
  CLOSE_REASONS,
  CaseRefused,
  DISPOSITION_CODES,
  OPEN_STATES,
  WORKSTREAM_STATES,
  caseHash,
  caseWrite,
  casesHash,
  exposuresOf,
  groupHistory,
  usePSIRTCase,
  words,
  type PSIRTCase,
  type PSIRTCaseCloseRefused,
  type PSIRTCaseSources,
  type PSIRTWorkstream,
} from "@/lib/psirt-cases";
import { asArray } from "@/lib/utils";
import { cveHash } from "@/routes/whats-new";

const enc = encodeURIComponent;

/** A release by its project and version, read once per release; its id until then. */
function ReleaseName({ id }: { id: string }) {
  const rel = useRelease(id);
  const proj = useProject(rel.data?.project_id);
  const name = rel.data ? `${proj.data?.name ?? ""} ${rel.data.version ?? ""}`.trim() : "";
  return (
    <a className="text-accent" href={releaseHash(id, rel.data?.version)} title={id}>
      {name || <span className="font-mono text-xs">{id}</span>}
    </a>
  );
}

const EVIDENCE: Record<string, [string, "crit" | "elevated" | "info" | "neutral", string]> = {
  match: ["Themis match", "crit", "the engine's own match: it compared the version"],
  identity: ["same package", "elevated", "the source names the same package; no version was compared"],
  alias: ["confirmed name", "info", "a name a person confirmed; no version was compared"],
  name: ["name alike", "neutral", "the names are alike and nothing more"],
};

const VERSION: Record<string, string> = {
  affected: "affected",
  not_affected: "not affected",
  cannot_tell: "cannot tell",
  unknown: "not judged",
};

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
      {label}
      {children}
    </label>
  );
}

function Opening({ c }: { c: PSIRTCase }) {
  const o = c.opening;
  const on = o.on === "match" ? "on an engine match" : o.on === "candidate" ? "on candidates only" : "on nothing it was tied to";
  return (
    <p className="text-[13px]">
      Opened {when(o.at)} by {o.how === "rule" ? `the rule (${o.rule})` : o.by}, {on}.
      {o.how === "rule" && (
        <>
          {" "}
          Trigger: {words(o.trigger ?? "")}, value {o.value}, read from {o.read_from}.
        </>
      )}
      {o.note && <> Note: {o.note}</>}
    </p>
  );
}

function SourceNotes({ sources }: { sources: PSIRTCaseSources | null }) {
  if (!sources) return null;
  const unplaced = asArray<string>(sources.unplaced_findings);
  if (sources.candidates_read && !unplaced.length) return null;
  return (
    <div role="status" aria-label="What could not be read" className="flex flex-col gap-1 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
      {!sources.candidates_read && (
        <span>
          Knowledge's candidates could not be read{sources.candidates_error ? ` (${sources.candidates_error})` : ""}. The exposures known from it
          alone are left as they were.
        </span>
      )}
      {unplaced.length > 0 && (
        <span>
          {unplaced.length} Finding(s) sit on a release whose product Themis could not name, so no workstream took them: {unplaced.join(", ")}.
        </span>
      )}
    </div>
  );
}

function Refusal({ r }: { r: PSIRTCaseCloseRefused }) {
  const undecided = asArray<string>(r.undecided_findings);
  const noTicket = asArray<string>(r.products_without_ticket);
  const unaccounted = asArray<string>(r.workstreams_unaccounted);
  return (
    <div role="alert" className="flex flex-col gap-1 rounded-lg border border-crit/40 bg-crit/10 p-3 text-[13px]">
      <b>The case cannot be closed yet.</b>
      <ul className="list-disc pl-5">
        {r.no_owner && <li>The case has no owner.</li>}
        {undecided.length > 0 && <li>{undecided.length} linked Finding(s) have no decision. Decide them from the rows below.</li>}
        {noTicket.length > 0 && <li>{noTicket.length} product(s) have a Finding decided affected and no ticket linked.</li>}
        {unaccounted.length > 0 && <li>{unaccounted.length} workstream(s) are not done and have no account in this close.</li>}
      </ul>
    </div>
  );
}

type Account = { code: string; reason: string; refs: string };

function CloseForm({ c, run, onDone }: { c: PSIRTCase; run: Runner; onDone: () => void }) {
  const [reason, setReason] = useState<string>(CLOSE_REASONS[0]);
  const [evidence, setEvidence] = useState("");
  const [duplicateOf, setDuplicateOf] = useState("");
  const [accounts, setAccounts] = useState<Record<string, Account>>({});
  const [refused, setRefused] = useState<PSIRTCaseCloseRefused | null>(null);
  const notDone = c.workstreams.filter((w) => w.state !== "done");
  const acc = (id: string): Account => accounts[id] ?? { code: "", reason: "", refs: "" };
  const setAcc = (id: string, patch: Partial<Account>) => setAccounts((a) => ({ ...a, [id]: { ...acc(id), ...patch } }));

  async function close(e: FormEvent) {
    e.preventDefault();
    setRefused(null);
    const dispositions = notDone
      .filter((w) => acc(w.product_id).reason.trim())
      .map((w) => {
        const a = acc(w.product_id);
        return { product_id: w.product_id, code: a.code, reason: a.reason.trim(), evidence_refs: a.refs.split(/[\s,]+/).filter(Boolean) };
      });
    const ok = await run(
      "POST",
      "/close",
      { reason, evidence: evidence.trim(), ...(reason === "duplicate" ? { duplicate_of: duplicateOf.trim() } : {}), dispositions },
      (x) => {
        if (x instanceof CaseRefused && Array.isArray(x.problem.undecided_findings)) setRefused(x.problem as unknown as PSIRTCaseCloseRefused);
      },
    );
    if (ok) onDone();
  }

  return (
    <form className="flex flex-col gap-3 rounded-lg border border-line p-3" onSubmit={close} aria-label="Close the case">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Reason">
          <Select className="w-auto" value={reason} onChange={(e) => setReason(e.target.value)}>
            {CLOSE_REASONS.map((r) => (
              <option key={r} value={r}>
                {words(r)}
              </option>
            ))}
          </Select>
        </Field>
        {reason === "duplicate" && (
          <Field label="The case that stays (its id)">
            <Input required value={duplicateOf} onChange={(e) => setDuplicateOf(e.target.value)} className="w-80 font-mono" autoComplete="off" />
          </Field>
        )}
      </div>
      <Field label="Evidence: why the case can close, in your words">
        <textarea
          required
          rows={2}
          value={evidence}
          onChange={(e) => setEvidence(e.target.value)}
          className="rounded-lg border border-line bg-card p-2 text-[13px] text-ink focus-visible:outline-2 focus-visible:outline-accent"
        />
      </Field>
      {notDone.length > 0 && (
        <fieldset className="flex flex-col gap-2">
          <legend className="text-xs font-medium text-ink-2">A workstream that is not done needs an account: why it is not done.</legend>
          {notDone.map((w) => (
            <div key={w.product_id} className="flex flex-wrap items-end gap-2">
              <span className="w-40 text-[13px]">
                {w.product_name || w.product_id} <span className="text-xs text-muted">({words(w.state)})</span>
              </span>
              <Select
                aria-label={`Code for ${w.product_name || w.product_id}`}
                className="w-auto"
                value={acc(w.product_id).code}
                onChange={(e) => setAcc(w.product_id, { code: e.target.value })}
              >
                <option value="">pick a code</option>
                {DISPOSITION_CODES.map((code) => (
                  <option key={code} value={code}>
                    {words(code)}
                  </option>
                ))}
              </Select>
              <Input
                aria-label={`Account for ${w.product_name || w.product_id}`}
                placeholder="why it is not done"
                value={acc(w.product_id).reason}
                onChange={(e) => setAcc(w.product_id, { reason: e.target.value })}
                className="min-w-64 flex-1"
                autoComplete="off"
              />
              <Input
                aria-label={`What the account for ${w.product_name || w.product_id} rests on`}
                placeholder="rests on: ticket, finding, report"
                value={acc(w.product_id).refs}
                onChange={(e) => setAcc(w.product_id, { refs: e.target.value })}
                className="w-56"
                autoComplete="off"
              />
            </div>
          ))}
        </fieldset>
      )}
      {refused && <Refusal r={refused} />}
      <div className="flex gap-2">
        <Button type="submit">Close the case</Button>
        <Button type="button" variant="outline" onClick={onDone}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

/** Sends one write for this case; true when it was accepted. `refused` sees the refusal. */
type Runner = (method: "POST", path: string, body: unknown, refused?: (x: unknown) => void) => Promise<boolean>;

function WorkstreamCard({ w, cve, open, admin, run }: { w: PSIRTWorkstream; cve: string; open: boolean; admin: boolean; run: Runner }) {
  const [owner, setOwner] = useState(w.owner);
  const [state, setState] = useState<string>(w.state);
  const [ticket, setTicket] = useState(w.ticket);
  const [withEnded, setWithEnded] = useState(false);
  const rows = exposuresOf(w, withEnded);
  const ended = asArray(w.exposures).length - exposuresOf(w, false).length;
  const name = w.product_name || w.product_id;

  function save(e: FormEvent) {
    e.preventDefault();
    void run("POST", `/workstreams/${enc(w.product_id)}`, {
      ...(owner.trim() !== w.owner ? { owner: owner.trim() } : {}),
      ...(state !== w.state ? { state } : {}),
      ...(ticket.trim() !== w.ticket ? { ticket: ticket.trim() } : {}),
    });
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          {name}
          <Badge tone={w.state === "done" ? "good" : "neutral"}>{words(w.state)}</Badge>
        </CardTitle>
        <CardDescription>
          Owner: {w.owner || "nobody yet"} · Ticket: {w.ticket || "none linked"} · added {ago(w.added_at)}. A workstream is progress, never a
          decision.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 px-0">
        {admin && open && (
          <form className="flex flex-wrap items-end gap-3 px-4" onSubmit={save} aria-label={`Workstream of ${name}`}>
            <Field label="Product owner">
              <Input value={owner} onChange={(e) => setOwner(e.target.value)} className="w-44" autoComplete="off" />
            </Field>
            <Field label="Progress">
              <Select className="w-auto" value={state} onChange={(e) => setState(e.target.value)}>
                {WORKSTREAM_STATES.map((s) => (
                  <option key={s} value={s}>
                    {words(s)}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Ticket">
              <Input value={ticket} onChange={(e) => setTicket(e.target.value)} className="w-56" placeholder="key or link" autoComplete="off" />
            </Field>
            <Button type="submit" variant="outline">
              Save
            </Button>
          </form>
        )}
        {rows.length === 0 ? (
          <Empty title="No exposure in force">{ended > 0 ? "Every tie of this product has ended." : "Nothing ties this product to the CVE now."}</Empty>
        ) : (
          <Paged rows={rows} size={25}>
            {(page) => (
              <table className="w-full min-w-[760px] text-left text-[13px]">
                <thead className="border-y border-line text-xs text-ink-2">
                  <tr>
                    <th className="py-2 pr-3 pl-4 font-medium">Release</th>
                    <th className="py-2 pr-3 font-medium">Component</th>
                    <th className="py-2 pr-3 font-medium">How it came in</th>
                    <th className="py-2 pr-3 font-medium">Engine's answer</th>
                    <th className="py-2 pr-3 font-medium">Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {page.map((e) => {
                    const [label, tone, title] = EVIDENCE[e.evidence] ?? [e.evidence, "neutral" as const, ""];
                    return (
                      <tr key={`${e.release_id}/${e.component_key}`} className="border-b border-line align-top last:border-0">
                        <td className="py-2 pr-3 pl-4">
                          <ReleaseName id={e.release_id} />
                        </td>
                        <td className="py-2 pr-3">
                          <span className="block">{e.component_name || e.component_key}</span>
                          {e.component_purl && <span className="block font-mono text-[11px] text-muted">{e.component_purl}</span>}
                        </td>
                        <td className="py-2 pr-3">
                          <Badge tone={tone} title={title}>
                            {label}
                          </Badge>
                          {!e.in_force && <span className="block text-[11px] text-muted">ended {ago(e.ended_at)}</span>}
                        </td>
                        <td className="py-2 pr-3">{VERSION[e.version_status] ?? e.version_status}</td>
                        <td className="py-2 pr-3">
                          {e.finding_id ? (
                            <a className="text-accent" href={decideHash(e.finding_id, e.release_id)} aria-label={`Finding of ${cve} on ${e.release_id}`}>
                              open the Finding
                            </a>
                          ) : (
                            <span className="text-xs text-muted" title="a candidate has no Finding: it is not an affected release">
                              none
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </Paged>
        )}
        {ended > 0 && (
          <div className="px-4">
            <Button size="sm" variant="outline" aria-pressed={withEnded} onClick={() => setWithEnded(!withEnded)}>
              {withEnded ? "Hide" : "Show"} {ended} ended
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function PSIRTCaseView({ id }: { id: string }) {
  const qc = useQueryClient();
  const admin = isAdmin(useWhoAmI().data);
  const q = usePSIRTCase(id);
  const [msg, setMsg] = useState("");
  const [sources, setSources] = useState<PSIRTCaseSources | null>(null);
  const [closing, setClosing] = useState(false);
  const [owner, setOwner] = useState("");
  const [state, setState] = useState("");
  const [reopenReason, setReopenReason] = useState("");
  const names = useMemo(() => new Map((q.data?.workstreams ?? []).map((w) => [w.product_id, w.product_name || w.product_id])), [q.data]);
  const history = useMemo(() => groupHistory(asArray(q.data?.history), names), [q.data, names]);

  if (q.isError) return <ErrorPanel error={q.error} />;
  if (q.isPending) return <Skeleton className="h-40" />;
  if (!q.data)
    return (
      <Empty title="No such case">
        <a className="text-accent" href={casesHash}>
          Back to the cases
        </a>
      </Empty>
    );
  const c = q.data;
  const open = c.state !== "closed";
  const cve = c.issue.key;

  const run: Runner = async (method, path, body, refused) => {
    setMsg("Saving…");
    try {
      const j = await caseWrite<PSIRTCase | { case: PSIRTCase; sources: PSIRTCaseSources }>(method, `/psirt/cases/${enc(id)}${path}`, body);
      setSources("sources" in j ? j.sources : null);
      setMsg("Saved.");
      await Promise.all([qc.invalidateQueries({ queryKey: ["psirt-case", id] }), qc.invalidateQueries({ queryKey: ["psirt-cases"] })]);
      return true;
    } catch (x) {
      setMsg(errorText(x));
      refused?.(x);
      return false;
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            Case of{" "}
            <a className="font-mono text-accent" href={cveHash(cve)}>
              {cve}
            </a>
            <CaseStateBadge state={c.state} />
          </CardTitle>
          <CardDescription>Case owner: {c.owner || "nobody yet"}.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Opening c={c} />
          {(c.open_duplicates?.length ?? 0) > 0 && (
            <p role="note" className="rounded-lg border border-warn/40 bg-warn/10 p-2 text-[13px]">
              Another open case is about the same issue:{" "}
              {c.open_duplicates?.map((d, i) => (
                <span key={d.id}>
                  {i > 0 && ", "}
                  <a className="font-mono text-accent" href={caseHash(d.id)}>
                    {d.id}
                  </a>
                </span>
              ))}
              . An admin consolidates the two (the case of the issue that absorbed the other stays).
            </p>
          )}
          {c.closure && (
            <p className="text-[13px]">
              Closed {when(c.closure.at)} by {c.closure.by}: {words(c.closure.reason)}. {c.closure.evidence}
              {c.closure.duplicate_of && (
                <>
                  {" "}
                  <a className="text-accent" href={caseHash(c.closure.duplicate_of)}>
                    The case that stays
                  </a>
                </>
              )}
            </p>
          )}
          {admin && open && !closing && (
            <div className="flex flex-wrap items-end gap-3">
              <form
                className="flex items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run("POST", "/owner", { owner: owner.trim() }).then((ok) => ok && setOwner(""));
                }}
              >
                <Field label="Case owner">
                  <Input required value={owner} onChange={(e) => setOwner(e.target.value)} className="w-44" placeholder={c.owner || "a name"} autoComplete="off" />
                </Field>
                <Button type="submit" variant="outline">
                  Set owner
                </Button>
              </form>
              <form
                className="flex items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run("POST", "/state", { state: state || c.state });
                }}
              >
                <Field label="State">
                  <Select className="w-auto" value={state || c.state} onChange={(e) => setState(e.target.value)}>
                    {OPEN_STATES.map((s) => (
                      <option key={s} value={s}>
                        {words(s)}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Button type="submit" variant="outline">
                  Move
                </Button>
              </form>
              <Button variant="outline" onClick={() => void run("POST", "/refresh", {})} title="read what the CVE is tied to again">
                Refresh
              </Button>
              <Button variant="outline" onClick={() => setClosing(true)}>
                Close…
              </Button>
            </div>
          )}
          {admin && open && closing && <CloseForm c={c} run={run} onDone={() => setClosing(false)} />}
          {admin && !open && (
            <form
              className="flex flex-wrap items-end gap-2"
              aria-label="Reopen the case"
              onSubmit={(e) => {
                e.preventDefault();
                void run("POST", "/reopen", { reason: reopenReason.trim() }).then((ok) => ok && setReopenReason(""));
              }}
            >
              <Field label="Reopen: the new evidence or the new exposure">
                <Input required value={reopenReason} onChange={(e) => setReopenReason(e.target.value)} className="w-96" autoComplete="off" />
              </Field>
              <Button type="submit" variant="outline">
                Reopen
              </Button>
            </form>
          )}
          {msg && (
            <p role="status" className="text-xs text-ink-2">
              {msg}
            </p>
          )}
          <SourceNotes sources={sources} />
        </CardContent>
      </Card>

      {c.workstreams.length === 0 ? (
        <Card>
          <CardContent>
            <Empty title="No product is tied to this CVE">The case has no workstream. A refresh adds one when a product is tied.</Empty>
          </CardContent>
        </Card>
      ) : (
        c.workstreams.map((w) => (
          <WorkstreamCard key={`${w.product_id}/${w.owner}/${w.state}/${w.ticket}`} w={w} cve={cve} open={open} admin={admin} run={run} />
        ))
      )}

      {c.dispositions.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Accounts of workstreams that were not done</CardTitle>
            <CardDescription>Written at a close. An account is never edited: a newer one supersedes it and both stay.</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-1 text-[13px]">
              {c.dispositions.map((d) => (
                <li key={`${d.product_id}/${d.version}`} className={d.current ? "" : "text-muted"}>
                  <b>{names.get(d.product_id) || d.product_id}</b>, version {d.version} ({words(d.state_at_close)} at the close)
                  {d.code && <>, {words(d.code)}</>}: {d.reason}
                  {d.evidence_refs.length > 0 && <> Rests on: {d.evidence_refs.join(", ")}.</>} {d.recorded_by}, {when(d.recorded_at)}
                  {!d.current && " (superseded)"}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>History</CardTitle>
          <CardDescription>Newest first. One entry for each act; what one act did to many exposures is counted.</CardDescription>
        </CardHeader>
        <CardContent>
          <ol className="flex flex-col gap-2 text-[13px]" aria-label="Case history">
            {history.map((g, i) => (
              <li key={`${g.at}/${g.actor}/${i}`}>
                <span className="text-xs text-ink-2">
                  {when(g.at)} · {g.actor}
                </span>
                <ul className="list-disc pl-5">
                  {g.lines.map((l) => (
                    <li key={l.text}>
                      {l.count > 1 ? `${l.count} × ` : ""}
                      {l.text}
                    </li>
                  ))}
                </ul>
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>
    </div>
  );
}
