// AI health (AI-MON-1): how the AI is doing per prompt version. Speed, failures, declines and
// tokens come from the Intelligence node's call log; what people decided comes from Governance.
import { useState } from "react";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Count } from "@/components/count";
import { Empty, ErrorPanel } from "@/components/states";
import { ago, when } from "@/components/when";
import { apiGet } from "@/lib/api";
import type { components as Intelligence } from "@/types/api/intelligence";

type Report = Intelligence["schemas"]["Monitoring"];
type Decisions = Intelligence["schemas"]["PromptDecisions"];

const CAPABILITIES: Record<string, string> = {
  recommend_position: "Recommend a decision",
  explain_vulnerability: "Explain a CVE",
  plan_remediation: "Plan the upgrades",
  compare_releases: "Compare releases",
};

const PERIODS = [1, 7, 14, 30, 90];

const seconds = (s?: number) => (s === undefined ? "—" : `${s.toFixed(1)} s`);
const percent = (part: number, whole: number) => (whole ? `${Math.round((part / whole) * 100)}%` : "—");
const confidence = (c?: number) => (c === undefined ? "—" : c.toFixed(2));

function Prompt({ version }: { version: string }) {
  return version ? (
    <span className="font-mono" title={version}>
      {version.slice(0, 8)}
    </span>
  ) : (
    <span className="text-xs text-muted">no prompt sent</span>
  );
}

export function AIHealth() {
  const [days, setDays] = useState(7);
  const rep = useQuery({ queryKey: ["ai-monitoring", days], queryFn: () => apiGet<Report>("intelligence", `/monitoring?days=${days}`) });
  return (
    <div className="flex flex-col gap-4">
      <label className="flex items-center gap-2 text-ink-2">
        Period
        <Select className="w-40" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {PERIODS.map((d) => (
            <option key={d} value={d}>
              {d === 1 ? "Last 24 hours" : `Last ${d} days`}
            </option>
          ))}
        </Select>
      </label>
      {rep.isError ? (
        <ErrorPanel error={rep.error} />
      ) : rep.isPending ? (
        <Skeleton className="h-40" />
      ) : !rep.data ? (
        <Empty title="AI monitoring is not available">The Intelligence node is an older build, or it runs without a database.</Empty>
      ) : (
        <ReportView r={rep.data} />
      )}
    </div>
  );
}

function ReportView({ r }: { r: Report }) {
  if (!r.calls) return <Empty title="No AI calls in this period">Ask the AI on a decision page, or pick a longer period.</Empty>;
  const accepted = r.decisions.reduce((n, d) => n + d.accepted, 0);
  const decided = r.decisions.reduce((n, d) => n + d.accepted + d.rejected, 0);
  const slow = r.warnings.some((w) => w.code === "slow");
  const failing = r.warnings.some((w) => w.code === "failures");
  return (
    <>
      <Status r={r} />
      <Card className="flex flex-wrap gap-x-8 gap-y-2 px-4 py-3">
        <Count value={percent(accepted, decided)} label="Accepted" note={`${accepted} of ${decided} decided proposals`} />
        <Count
          value={seconds(r.recommend_p95_seconds)}
          label="95 of 100 answers within"
          note={`Recommendations only; limit ${r.max_p95_seconds} s`}
          tone={slow ? "text-crit" : undefined}
        />
        <Count value={percent(r.failed, r.calls)} label="Failed" note={`${r.failed} of ${r.calls} calls; limit ${r.max_error_percent}%`} tone={failing ? "text-crit" : undefined} />
        <Count value={r.cut} label="Questions cut" note="too long for the model; answer refused" tone={r.cut ? "text-crit" : undefined} />
      </Card>
      <Calls r={r} />
      <Decided r={r} />
    </>
  );
}

function Status({ r }: { r: Report }) {
  if (!r.warnings.length)
    return (
      <div role="status" className="flex items-center gap-2 rounded-lg border border-good/40 bg-good/10 p-3">
        <CircleCheck className="size-4 text-good" aria-hidden />
        All good: every number is within its limit.
      </div>
    );
  return (
    <div role="alert" className="rounded-lg border border-crit/40 bg-crit/10 p-3">
      <ul className="flex flex-col gap-1">
        {r.warnings.map((w) => (
          <li key={w.code} className="flex items-start gap-2">
            <TriangleAlert className="mt-0.5 size-4 shrink-0 text-crit" aria-hidden />
            {w.message}
          </li>
        ))}
      </ul>
    </div>
  );
}

const TH = "py-2 pr-3 font-medium";
const NUM = "py-2 pr-3 text-right tabular-nums";

function Calls({ r }: { r: Report }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Speed, failures and tokens, per prompt version</CardTitle>
        <CardDescription>
          A prompt version is a fingerprint of the text Themis sends; it changes when that text changes. Declined means the AI said it could not tell,
          or there was nothing to ask about.
        </CardDescription>
      </CardHeader>
      <CardContent className="overflow-x-auto px-0">
        <table className="w-full min-w-[980px] text-left">
          <thead className="border-y border-line text-xs text-ink-2">
            <tr>
              <th className={`${TH} pl-4`}>Task</th>
              <th className={TH}>Prompt</th>
              <th className={TH}>Model</th>
              <th className={`${TH} text-right`}>Calls</th>
              <th className={`${TH} text-right`}>Answered</th>
              <th className={`${TH} text-right`}>Declined</th>
              <th className={`${TH} text-right`}>Failed</th>
              <th className={`${TH} text-right`}>Cut</th>
              <th className={`${TH} text-right`}>Typical time</th>
              <th className={`${TH} text-right`}>95 of 100 within</th>
              <th className={`${TH} text-right`}>Tokens per call</th>
              <th className={TH}>Last used</th>
            </tr>
          </thead>
          <tbody>
            {r.prompts.map((p) => (
              <tr key={`${p.capability} ${p.prompt_version} ${p.model}`} className="border-b border-line">
                <td className="py-2 pr-3 pl-4 font-medium">{CAPABILITIES[p.capability] ?? p.capability}</td>
                <td className="py-2 pr-3">
                  <Prompt version={p.prompt_version} />
                </td>
                <td className="py-2 pr-3">{p.model || <span className="text-xs text-muted">no answer</span>}</td>
                <td className={NUM}>{p.calls}</td>
                <td className={NUM}>{p.answered}</td>
                <td className={NUM}>{p.declined}</td>
                <td className={NUM}>{p.failed}</td>
                <td className={NUM}>{p.cut}</td>
                <td className={NUM}>{seconds(p.typical_seconds)}</td>
                <td className={NUM}>{seconds(p.p95_seconds)}</td>
                <td className={NUM}>{p.average_tokens === undefined ? "—" : Math.round(p.average_tokens).toLocaleString("en-US")}</td>
                <td className="py-2 pr-3" title={when(p.last_used)}>
                  {ago(p.last_used)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardContent>
    </Card>
  );
}

function Decided({ r }: { r: Report }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>What people decided on the AI's proposals</CardTitle>
        <CardDescription>
          Confidence is what the AI said about itself. When it is as high on rejected proposals as on accepted ones, it tells you nothing.
          {r.findings_unread > 0 && <b> The decisions on {r.findings_unread} finding(s) could not be read, so these numbers are incomplete.</b>}
        </CardDescription>
      </CardHeader>
      <CardContent className="overflow-x-auto px-0">
        {r.decisions.length ? (
          <table className="w-full min-w-[760px] text-left">
            <thead className="border-y border-line text-xs text-ink-2">
              <tr>
                <th className={`${TH} pl-4`}>Prompt</th>
                <th className={`${TH} text-right`}>Proposed</th>
                <th className={`${TH} text-right`}>Accepted</th>
                <th className={`${TH} text-right`}>Rejected</th>
                <th className={`${TH} text-right`}>Waiting</th>
                <th className={`${TH} text-right`}>Acceptance</th>
                <th className={`${TH} text-right`}>Confidence, accepted</th>
                <th className={`${TH} text-right`}>Confidence, rejected</th>
              </tr>
            </thead>
            <tbody>
              {r.decisions.map((d: Decisions) => (
                <tr key={d.prompt_version} className="border-b border-line">
                  <td className="py-2 pr-3 pl-4">
                    <Prompt version={d.prompt_version} />
                  </td>
                  <td className={NUM}>{d.proposed}</td>
                  <td className={NUM}>{d.accepted}</td>
                  <td className={NUM}>{d.rejected}</td>
                  <td className={NUM}>{d.waiting}</td>
                  <td className={NUM}>{percent(d.accepted, d.accepted + d.rejected)}</td>
                  <td className={NUM}>{confidence(d.confidence_accepted)}</td>
                  <td className={NUM}>{confidence(d.confidence_rejected)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <Empty title="No AI proposal in this period">Press Ask the AI on a decision page; its proposal is counted here.</Empty>
        )}
      </CardContent>
    </Card>
  );
}
