// PSIRT cases (EDR-PSIRT-02 step I6 part 1): the list of cases, the form that opens one, the
// case rule and the signals it settled. A case holds the investigation of one CVE across
// products. It decides nothing about a release: only a Position on a Finding does.
import { useState, type FormEvent } from "react";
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
import { useWhoAmI } from "@/lib/queries";
import {
  CaseRefused,
  caseHash,
  caseWrite,
  usePSIRTCaseRule,
  usePSIRTCaseSignals,
  usePSIRTCases,
  words,
  type PSIRTCase,
  type PSIRTCaseRule,
  type PSIRTCaseRuleVersion,
  type PSIRTCaseSignal,
  type PSIRTCaseSummary,
} from "@/lib/psirt-cases";
import { cveHash } from "@/routes/whats-new";

function OpenCase() {
  const [cve, setCve] = useState("");
  const [owner, setOwner] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState("");
  const [existing, setExisting] = useState("");

  async function open(e: FormEvent) {
    e.preventDefault();
    setMsg("Opening…");
    setExisting("");
    try {
      const { case: c } = await caseWrite<{ case: PSIRTCase }>("POST", "/psirt/cases", { cve: cve.trim(), owner: owner.trim(), note: note.trim() });
      window.location.hash = caseHash(c.id);
    } catch (x) {
      setMsg(errorText(x));
      if (x instanceof CaseRefused && typeof x.problem.case_id === "string") setExisting(x.problem.case_id);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Open a case</CardTitle>
        <CardDescription>
          One CVE has one case. Themis reads what the CVE is tied to and adds a workstream for each product. A CVE tied to nothing needs a note
          that says what prompted the case.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="flex flex-wrap items-end gap-3" onSubmit={open}>
          <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
            CVE
            <Input required placeholder="CVE-2026-1234" value={cve} onChange={(e) => setCve(e.target.value)} autoComplete="off" className="w-44 font-mono" />
          </label>
          <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
            Case owner (optional)
            <Input value={owner} onChange={(e) => setOwner(e.target.value)} autoComplete="off" className="w-44" />
          </label>
          <label className="flex min-w-64 flex-1 flex-col gap-1 text-xs font-medium text-ink-2">
            What prompted it
            <Input value={note} onChange={(e) => setNote(e.target.value)} autoComplete="off" placeholder="needed when the CVE is tied to nothing" />
          </label>
          <Button type="submit">Open case</Button>
        </form>
        {msg && (
          <p role="status" className="mt-2 text-xs text-ink-2">
            {msg}{" "}
            {existing && (
              <a className="text-accent" href={caseHash(existing)}>
                Open the existing case
              </a>
            )}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function CaseTable({ rows }: { rows: PSIRTCaseSummary[] }) {
  return (
    <Paged rows={rows} size={25}>
      {(page) => (
        <table className="w-full min-w-[820px] text-left text-[13px]">
          <thead className="border-y border-line text-xs text-ink-2">
            <tr>
              <th className="py-2 pr-3 pl-4 font-medium">CVE</th>
              <th className="py-2 pr-3 font-medium">State</th>
              <th className="py-2 pr-3 font-medium">Case owner</th>
              <th className="py-2 pr-3 font-medium">Opened</th>
              <th className="py-2 pr-3 text-right font-medium">Products</th>
              <th className="py-2 pr-3 text-right font-medium">Exposures</th>
              <th className="py-2 pr-3 text-right font-medium">Findings</th>
              <th className="py-2 pr-3 font-medium">Closed</th>
            </tr>
          </thead>
          <tbody>
            {page.map((c) => (
              <tr key={c.id} className="border-b border-line last:border-0">
                <td className="py-2 pr-3 pl-4">
                  <a className="font-mono text-xs font-medium text-accent" href={caseHash(c.id)}>
                    {c.issue.key}
                  </a>
                </td>
                <td className="py-2 pr-3">
                  <CaseStateBadge state={c.state} />
                </td>
                <td className="py-2 pr-3">{c.owner || <span className="text-xs text-muted">nobody yet</span>}</td>
                <td className="py-2 pr-3 whitespace-nowrap" title={when(c.opened_at)}>
                  {ago(c.opened_at)} <span className="text-xs text-muted">by a {c.opened_how}</span>
                </td>
                <td className="py-2 pr-3 text-right tabular-nums" title={`${c.workstreams_not_done} not done`}>
                  {c.workstreams}
                  {c.workstreams_not_done > 0 && c.state !== "closed" && <span className="text-xs text-muted"> ({c.workstreams_not_done} not done)</span>}
                </td>
                <td className="py-2 pr-3 text-right tabular-nums">{c.exposures}</td>
                <td className="py-2 pr-3 text-right tabular-nums">{c.findings}</td>
                <td className="py-2 pr-3 text-xs">{c.closed_reason ? `${words(c.closed_reason)}, ${ago(c.closed_at)}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

const ruleText = (v: PSIRTCaseRuleVersion) =>
  !v.enabled
    ? "off"
    : `on: ${[v.on_severity && "severity High or Critical", v.on_known_exploited && "known exploited"].filter(Boolean).join(", and ")}`;

/** The case rule: read by everyone, set by an admin. */
export function CaseRuleCard({ rule, canSet }: { rule: PSIRTCaseRule; canSet: boolean }) {
  const qc = useQueryClient();
  const now = rule.in_force;
  const [enabled, setEnabled] = useState(now.enabled);
  const [onSeverity, setOnSeverity] = useState(now.on_severity);
  const [onExploited, setOnExploited] = useState(now.on_known_exploited);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState("");

  async function save(e: FormEvent) {
    e.preventDefault();
    setMsg("Saving…");
    try {
      await caseWrite("PUT", "/psirt/case-rule", { enabled, on_severity: onSeverity, on_known_exploited: onExploited, note: note.trim() });
      setMsg("Saved.");
      setNote("");
      await qc.invalidateQueries({ queryKey: ["psirt-case-rule"] });
    } catch (x) {
      setMsg(errorText(x));
    }
  }

  const check = (label: string, value: boolean, set: (v: boolean) => void, disabled = false) => (
    <label className="flex items-center gap-2 text-[13px]">
      <input type="checkbox" checked={value} disabled={disabled} onChange={(e) => set(e.target.checked)} />
      {label}
    </label>
  );

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          The case rule <Badge tone={now.enabled ? "good" : "neutral"}>{now.enabled ? "on" : "off"}</Badge>
        </CardTitle>
        <CardDescription className="max-w-prose">
          When it is on, Themis opens a case by itself for a match the engine confirmed. It acts only on what happens after it was switched on: a
          new match, a CVE becoming known exploited, a severity rising to High. It never closes a case.{" "}
          {now.version > 0 ? `Setting ${now.version}, by ${now.set_by || "nobody"} ${ago(now.set_at)}.` : "Nobody has set it yet, so it is off."}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {canSet && (
          <form className="flex flex-col gap-2" onSubmit={save} aria-label="Case rule">
            {check("Open cases by rule", enabled, setEnabled)}
            {check("when the severity is High or Critical", onSeverity, setOnSeverity, !enabled)}
            {check("when the CVE is known exploited", onExploited, setOnExploited, !enabled)}
            <div className="flex flex-wrap items-center gap-2">
              <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="why (optional)" aria-label="Note" className="w-72" autoComplete="off" />
              <Button type="submit" variant="outline">
                Save the rule
              </Button>
              <span role="status" className="text-xs text-ink-2">
                {msg}
              </span>
            </div>
          </form>
        )}
        {rule.history.length > 0 && (
          <ul className="flex flex-col gap-0.5 text-xs text-ink-2" aria-label="Rule history">
            {rule.history.map((v) => (
              <li key={v.version}>
                <span className="font-medium text-ink">Setting {v.version}</span> {ruleText(v)} · {v.set_by} · {when(v.set_at)}
                {v.note ? ` · ${v.note}` : ""}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

const OUTCOME_TONE: Record<string, "good" | "accent" | "elevated" | "neutral" | "info"> = {
  opened: "good",
  refreshed: "accent",
  reopened: "elevated",
  noted: "info",
  none: "neutral",
};

function SignalTable({ rows }: { rows: PSIRTCaseSignal[] }) {
  return (
    <Paged rows={rows} size={10}>
      {(page) => (
        <table className="w-full min-w-[760px] text-left text-[13px]">
          <thead className="border-y border-line text-xs text-ink-2">
            <tr>
              <th className="py-2 pr-3 pl-4 font-medium">When</th>
              <th className="py-2 pr-3 font-medium">CVE</th>
              <th className="py-2 pr-3 font-medium">What happened</th>
              <th className="py-2 pr-3 font-medium">What came of it</th>
              <th className="py-2 pr-3 font-medium">Why</th>
            </tr>
          </thead>
          <tbody>
            {page.map((s) => (
              <tr key={s.id} className="border-b border-line last:border-0">
                <td className="py-2 pr-3 pl-4 whitespace-nowrap" title={when(s.noted_at)}>
                  {ago(s.noted_at)}
                </td>
                <td className="py-2 pr-3">
                  <a className="font-mono text-xs text-accent" href={cveHash(s.cve)}>
                    {s.cve}
                  </a>
                </td>
                <td className="py-2 pr-3">
                  {s.kind === "match" ? "new match" : words(s.kind)}
                  {(s.from || s.to) && (
                    <span className="text-xs text-muted">
                      {" "}
                      {s.from || "nothing"} → {s.to || "nothing"}
                    </span>
                  )}
                </td>
                <td className="py-2 pr-3">
                  {s.settled ? (
                    <Badge tone={OUTCOME_TONE[s.outcome ?? "none"]}>{s.outcome === "none" ? "nothing" : s.outcome}</Badge>
                  ) : (
                    <Badge tone="warn">waiting</Badge>
                  )}{" "}
                  {s.case_id && (
                    <a className="text-xs text-accent" href={caseHash(s.case_id)}>
                      case
                    </a>
                  )}
                </td>
                <td className="py-2 pr-3 text-xs text-ink-2">{s.reason}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

export function PSIRTCases() {
  const admin = isAdmin(useWhoAmI().data);
  const list = usePSIRTCases();
  const rule = usePSIRTCaseRule();
  const signals = usePSIRTCaseSignals();
  const [state, setState] = useState("open");
  const all = list.data ?? [];
  const rows = all.filter((c) => (state === "all" ? true : state === "open" ? c.state !== "closed" : c.state === state));
  const openCount = all.filter((c) => c.state !== "closed").length;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            PSIRT cases
            {list.data && (
              <Badge>
                {openCount} open, {all.length - openCount} closed
              </Badge>
            )}
          </CardTitle>
          <CardDescription className="max-w-prose">
            A case holds the investigation of one CVE across products: a workstream for each product with its owner, and the releases and
            components the CVE is tied to. A case decides nothing about a release. Only the decision on a Finding does.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 px-0">
          <div className="px-4">
            <label className="sr-only" htmlFor="case-state">
              Show
            </label>
            <Select id="case-state" className="w-auto" value={state} onChange={(e) => setState(e.target.value)}>
              <option value="open">Open cases</option>
              <option value="all">All cases</option>
              <option value="intake">Intake</option>
              <option value="investigation">Investigation</option>
              <option value="assessment">Assessment</option>
              <option value="remediation_coordination">Remediation coordination</option>
              <option value="closed">Closed</option>
            </Select>
          </div>
          {list.isError ? (
            <div className="px-4">
              <ErrorPanel error={list.error} />
            </div>
          ) : list.isPending ? (
            <Skeleton className="mx-4 h-16" />
          ) : list.data === null ? (
            <Empty title="PSIRT cases are not available">This Governance node has no PSIRT cases yet. Update it to the current build.</Empty>
          ) : rows.length === 0 ? (
            <Empty title={all.length ? "No case in this state" : "No case yet"}>
              {all.length ? "Pick another state." : admin ? "Open the first one below." : "An admin opens a case here."}
            </Empty>
          ) : (
            <CaseTable rows={rows} />
          )}
        </CardContent>
      </Card>

      {admin && list.data !== null && <OpenCase />}

      {rule.isError ? <ErrorPanel error={rule.error} /> : rule.data ? <CaseRuleCard key={rule.data.in_force.version} rule={rule.data} canSet={admin} /> : null}

      {rule.data && (
        <Card>
          <CardHeader>
            <CardTitle>What happened, and what came of it</CardTitle>
            <CardDescription className="max-w-prose">
              A new match, a CVE becoming known exploited and a severity change are recorded when the CVE has a case or the rule is on. Each line
              says what Themis did with it.
            </CardDescription>
          </CardHeader>
          <CardContent className="px-0">
            {signals.isError ? (
              <div className="px-4">
                <ErrorPanel error={signals.error} />
              </div>
            ) : signals.isPending ? (
              <Skeleton className="mx-4 h-12" />
            ) : signals.data.length === 0 ? (
              <Empty title="Nothing recorded yet">With the rule off and no case, nothing is recorded.</Empty>
            ) : (
              <SignalTable rows={signals.data} />
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
