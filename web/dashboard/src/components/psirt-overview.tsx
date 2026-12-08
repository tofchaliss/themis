// The Overview as a projection (EDR-PSIRT-02 D8, step I6 part 2): the pieces the PSIRT card
// gains. Everything here shows stored state and decides nothing. Two rules are kept in code:
// the engine's version verdict and the authorised Position are different answers and are never
// one filter; and a counter nobody can count yet says so and is never shown as 0.
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/native-select";
import { CaseStateBadge } from "@/components/case-state";
import { Donut } from "@/components/donut";
import type { Slice } from "@/components/bands";
import { errorText } from "@/lib/intake";
import { caseHash, caseWrite, TRIAGE_STATES, words, type PSIRTCase, type PSIRTOverview, type PSIRTOverviewIssue } from "@/lib/psirt-cases";
import type { PSIRTAlert } from "@/lib/queries";
import { asArray } from "@/lib/utils";

/** The engine's word about a version, as Knowledge states it on a match (D5). */
export const ENGINE_VERDICTS = ["affected", "not_affected", "cannot_tell", "unknown"] as const;

/** What a row has no Position word for: nobody decided, or Governance holds no Finding. */
export const UNDECIDED = "undecided";
export const NO_FINDING = "no_finding";

export type IssueIndex = Map<string, PSIRTOverviewIssue>;

export const indexIssues = (o: PSIRTOverview | null | undefined): IssueIndex =>
  new Map(asArray<PSIRTOverviewIssue>(o?.issues).map((i) => [i.cve, i]));

/** Whether one of the row's matches carries that engine verdict. A match that states none is
 * "unknown": a candidate the engine has not judged. */
export function hasEngineVerdict(a: PSIRTAlert, verdict: string): boolean {
  return asArray<PSIRTAlert["matches"][number]>(a.matches).some((m) => (m.version_status ?? "unknown") === verdict);
}

/** The Position words of a row, each once: every stance in force, "undecided" for a Finding
 * nobody has decided, "no_finding" when Governance holds none. Empty when Governance did not
 * answer for the row: nothing is known, which is not "undecided". */
export function positionsOf(issue: PSIRTOverviewIssue | undefined): string[] {
  if (!issue) return [];
  const findings = asArray<PSIRTOverviewIssue["findings"][number]>(issue.findings);
  if (!findings.length) return [NO_FINDING];
  return [...new Set(findings.map((f) => f.position || UNDECIDED))].sort();
}

/** The Position words a list of rows can be filtered by. */
export function positionChoices(index: IssueIndex): string[] {
  const all = new Set<string>();
  for (const issue of index.values()) for (const p of positionsOf(issue)) all.add(p);
  return [...all].sort();
}

/** "2 undecided, 1 not affected": the Findings of a row by Position. */
export function positionSummary(issue: PSIRTOverviewIssue | undefined): string {
  if (!issue) return "";
  const counts = new Map<string, number>();
  for (const f of asArray<PSIRTOverviewIssue["findings"][number]>(issue.findings)) {
    const p = f.position || UNDECIDED;
    counts.set(p, (counts.get(p) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([p, n]) => `${n} ${words(p)}`)
    .join(", ");
}

// The colours of the triage pie: status colours, never themed (EDR-GUI-01).
const TRIAGE_COLOR: Record<string, string> = {
  awaiting_triage: "var(--st-warn)",
  under_investigation: "var(--st-info)",
  triaged: "var(--st-good)",
};

/** The CVEs tied to our products, split by triage state: one slice per state, and "triage not
 * known" for a row Governance did not answer for. The slices add up to the total. */
export function triageSlices(rows: PSIRTAlert[], index: IssueIndex): Slice[] {
  const n = (state: string) => rows.filter((a) => index.get(a.cve)?.triage.state === state).length;
  const out: Slice[] = TRIAGE_STATES.map((t) => ({ id: t, label: words(t), color: TRIAGE_COLOR[t] ?? "var(--muted)", n: n(t) }));
  const known = new Set<string>(TRIAGE_STATES);
  const rest = rows.filter((a) => !known.has(index.get(a.cve)?.triage.state ?? "")).length;
  if (rest) out.push({ id: "unknown", label: "triage not known", color: "var(--muted)", n: rest });
  return out.filter((s) => s.n > 0);
}

function Count({ label, value, title }: { label: string; value: number | string; title?: string }) {
  return (
    <div className="flex items-baseline justify-between gap-4" title={title}>
      <dt className="text-xs text-ink-2">{label}</dt>
      <dd className={typeof value === "number" ? "font-semibold tabular-nums" : "text-xs text-muted"}>{value}</dd>
    </div>
  );
}

/** The counters of D8 as one pie and its numbers: the CVEs tied to our products by triage state,
 * and beside it the measures that are not parts of that whole (they overlap, so they are no
 * slices). A number Governance could not give reads "not available", never 0. */
export function Counters({
  rows,
  index,
  overview,
  floorWord,
}: {
  rows: PSIRTAlert[];
  index: IssueIndex;
  overview: PSIRTOverview | null | undefined;
  floorWord: string;
}) {
  const none = "not available";
  const c = overview?.counters;
  return (
    <div aria-label="PSIRT counters" role="group" className="flex flex-wrap items-center gap-x-8 gap-y-3">
      {rows.length ? (
        <Donut compact slices={triageSlices(rows, index)} total={rows.length} unit="CVEs" label={`${floorWord} CVEs tied to our products, by triage state`} />
      ) : (
        <p className="text-xs text-ink-2">No {floorWord} CVE is tied to our products.</p>
      )}
      <dl className="flex min-w-[220px] flex-col gap-0.5">
        <Count
          label="Known exploited"
          value={rows.filter((a) => a.known_exploited === true).length}
          title="stated only for a CVE that is in Themis; for any other CVE nobody has looked, which is not 'no'"
        />
        <Count label="Open cases" value={c ? c.open_cases : none} title="case records that are not closed" />
        <Count label="Issues with an open case" value={c ? c.issues_with_open_case : none} title="distinct issues that have at least one open case" />
        <Count label="Cases in remediation coordination" value={c ? c.in_remediation_coordination : none} />
      </dl>
    </div>
  );
}

/** The triage state of a row, and for an admin the control that sets it. Triage is its own
 * state: setting it changes no case and no decision. */
export function TriageCell({ cve, issue, canEdit }: { cve: string; issue: PSIRTOverviewIssue | undefined; canEdit: boolean }) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState("");
  if (!issue) return <span className="text-xs text-muted">not read</span>;
  const state = issue.triage.state;
  if (!canEdit) return <Badge tone={state === "awaiting_triage" ? "warn" : "neutral"}>{words(state)}</Badge>;
  return (
    <span className="flex flex-col gap-1">
      <Select
        aria-label={`Triage of ${cve}`}
        className="h-7 w-auto text-xs"
        value={state}
        onChange={async (e) => {
          setMsg("");
          try {
            await caseWrite("PUT", `/psirt/triage/${encodeURIComponent(cve)}`, { state: e.target.value });
            await qc.invalidateQueries({ queryKey: ["psirt-overview"] });
          } catch (x) {
            setMsg(errorText(x));
          }
        }}
      >
        {TRIAGE_STATES.map((s) => (
          <option key={s} value={s}>
            {words(s)}
          </option>
        ))}
      </Select>
      {msg && (
        <span role="alert" className="text-[11px] text-crit">
          {msg}
        </span>
      )}
    </span>
  );
}

/** The case of a row: a link to it, or for an admin the button that opens one. */
export function CaseCell({ cve, issue, canEdit }: { cve: string; issue: PSIRTOverviewIssue | undefined; canEdit: boolean }) {
  const [msg, setMsg] = useState("");
  if (!issue) return null;
  if (issue.case) {
    return (
      <a href={caseHash(issue.case.id)} aria-label={`Case of ${cve}`} className="inline-flex">
        <CaseStateBadge state={issue.case.state} />
      </a>
    );
  }
  if (!canEdit) return <span className="text-xs text-muted">no case</span>;
  return (
    <span className="flex flex-col gap-1">
      <Button
        size="sm"
        variant="outline"
        aria-label={`Open a case for ${cve}`}
        onClick={async () => {
          setMsg("");
          try {
            const { case: c } = await caseWrite<{ case: PSIRTCase }>("POST", "/psirt/cases", { cve });
            window.location.hash = caseHash(c.id);
          } catch (x) {
            setMsg(errorText(x));
          }
        }}
      >
        Open a case
      </Button>
      {msg && (
        <span role="alert" className="text-[11px] text-crit">
          {msg}
        </span>
      )}
    </span>
  );
}
