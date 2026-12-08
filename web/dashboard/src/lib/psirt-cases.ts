// The PSIRT cases of Governance (EDR-PSIRT-02 D7, D13, D14; step I6 part 1): the reads, the one
// write helper, and the small pure pieces the two pages share. Every rule is Governance's; the
// pages show its answer, and its refusal as it came.
import { useQuery } from "@tanstack/react-query";
import { ApiError, apiGet, apiRaw } from "./api";
import { asArray } from "./utils";
import type { components as Governance } from "@/types/api/governance";

export type PSIRTCase = Governance["schemas"]["PSIRTCase"];
export type PSIRTCaseSummary = Governance["schemas"]["PSIRTCaseSummary"];
export type PSIRTCaseSources = Governance["schemas"]["PSIRTCaseSources"];
export type PSIRTWorkstream = Governance["schemas"]["PSIRTWorkstream"];
export type PSIRTExposure = Governance["schemas"]["PSIRTExposure"];
export type PSIRTCaseEvent = Governance["schemas"]["PSIRTCaseEvent"];
export type PSIRTCaseRule = Governance["schemas"]["PSIRTCaseRule"];
export type PSIRTCaseRuleVersion = Governance["schemas"]["PSIRTCaseRuleVersion"];
export type PSIRTCaseSignal = Governance["schemas"]["PSIRTCaseSignal"];
export type PSIRTCaseCloseRefused = Governance["schemas"]["PSIRTCaseCloseRefused"];
export type PSIRTOverview = Governance["schemas"]["PSIRTOverview"];
export type PSIRTOverviewIssue = Governance["schemas"]["PSIRTOverviewIssue"];

const enc = encodeURIComponent;

export const casesHash = "#/psirt/cases";
export const caseHash = (id: string) => `${casesHash}/${enc(id)}`;

export const OPEN_STATES = ["intake", "investigation", "assessment", "remediation_coordination"] as const;
export const WORKSTREAM_STATES = ["open", "assessed", "remediation_linked", "done"] as const;
export const CLOSE_REASONS = ["no_exposure_confirmed", "all_not_affected", "remediation_in_tickets", "duplicate"] as const;
/** The closed set of workstream account codes (EDR-PSIRT-02 F2). The first three must cite what they rest on. */
export const DISPOSITION_CODES = [
  "work_in_tickets",
  "out_of_support",
  "exposure_not_confirmed",
  "superseded_by_release",
  "covered_by_position",
  "no_action_required",
] as const;

export const TRIAGE_STATES = ["awaiting_triage", "under_investigation", "triaged"] as const;

/** Governance answers at most this many CVEs in one overview read. */
export const OVERVIEW_PART = 200;

/** "remediation_coordination" → "remediation coordination". */
export const words = (s: string) => s.replace(/_/g, " ");

/** The cases, open ones first. null = this Governance node has no case routes (an older build). */
export const usePSIRTCases = () =>
  useQuery({
    queryKey: ["psirt-cases"],
    queryFn: async () => {
      const j = await apiGet<PSIRTCaseSummary[]>("governance", "/psirt/cases");
      return j === null ? null : asArray<PSIRTCaseSummary>(j);
    },
  });

/** One case whole. null = no such case. */
export const usePSIRTCase = (id: string) =>
  useQuery({ queryKey: ["psirt-case", id], queryFn: () => apiGet<PSIRTCase>("governance", `/psirt/cases/${enc(id)}`) });

/** The case rule in force and its last settings. null = the node has no rule (an older build). */
export const usePSIRTCaseRule = () =>
  useQuery({ queryKey: ["psirt-case-rule"], queryFn: () => apiGet<PSIRTCaseRule>("governance", "/psirt/case-rule") });

/** The newest case signals, each with what came of it. */
export const usePSIRTCaseSignals = (limit = 50) =>
  useQuery({
    queryKey: ["psirt-case-signals", limit],
    queryFn: async () => asArray<PSIRTCaseSignal>(await apiGet("governance", `/psirt/case-signals?limit=${limit}`)),
  });

/** What Governance holds about the CVEs of the Overview (EDR-PSIRT-02 D8): triage state, case
 * and Findings with their Position for each CVE asked, and the case counters. Asked in parts,
 * because one read takes a bounded list. null = this Governance node has no overview read. */
export const usePSIRTOverview = (cves: string[]) =>
  useQuery({
    queryKey: ["psirt-overview", cves],
    queryFn: async () => {
      const issues: PSIRTOverviewIssue[] = [];
      let counters: PSIRTOverview["counters"] | undefined;
      for (let at = 0; at === 0 || at < cves.length; at += OVERVIEW_PART) {
        const part = cves.slice(at, at + OVERVIEW_PART);
        const j = await apiGet<PSIRTOverview>("governance", `/psirt/overview${part.length ? `?cves=${part.map(enc).join(",")}` : ""}`);
        if (j === null) return null;
        issues.push(...asArray<PSIRTOverviewIssue>(j.issues));
        counters = j.counters;
      }
      return { issues, counters: counters as PSIRTOverview["counters"] };
    },
  });

/** A write refused by Governance, with the whole problem body: a refused close lists what
 * stands in the way, and an existing case names itself. */
export class CaseRefused extends ApiError {
  readonly problem: Record<string, unknown>;
  constructor(status: number, problem: Record<string, unknown>) {
    super(status, String(problem.detail || problem.title || `the request was refused (${status})`));
    this.name = "CaseRefused";
    this.problem = problem;
  }
}

/** POST or PUT a case write and read the JSON answer. A non-2xx is a CaseRefused. */
export async function caseWrite<T>(method: "POST" | "PUT", path: string, body: unknown = {}): Promise<T> {
  const r = await apiRaw("governance", path, { method, body: JSON.stringify(body) });
  const j = (await r.json().catch(() => ({}))) as Record<string, unknown>;
  if (!r.ok) throw new CaseRefused(r.status, j);
  return j as T;
}

/** One act on a case as the history shows it: everything written at one moment by one actor. */
export type HistoryGroup = { at: string; actor: string; lines: { text: string; count: number }[] };

const quiet = new Set(["exposure_added", "exposure_ended", "exposure_back", "finding_linked", "workstream_added"]);

function lineOf(e: PSIRTCaseEvent, names: Map<string, string>): string {
  const move = e.from || e.to ? ` ${e.from || "nothing"} → ${e.to || "nothing"}` : "";
  const product = e.product_id ? ` (${names.get(e.product_id) || e.product_id})` : "";
  const note = e.note ? `: ${e.note}` : "";
  return `${words(e.kind)}${product}${move}${note}`;
}

/** The history, newest act first. The lines one act writes about exposures and Findings are
 * counted, never listed one by one: a case that opens on sixty components is one act. */
export function groupHistory(history: PSIRTCaseEvent[], names = new Map<string, string>()): HistoryGroup[] {
  const groups: HistoryGroup[] = [];
  for (const e of [...history].sort((a, b) => a.seq - b.seq)) {
    let g = groups[groups.length - 1];
    if (!g || g.at !== e.at || g.actor !== e.actor) {
      g = { at: e.at, actor: e.actor, lines: [] };
      groups.push(g);
    }
    const text = quiet.has(e.kind) ? words(e.kind) : lineOf(e, names);
    const same = quiet.has(e.kind) ? g.lines.find((l) => l.text === text) : undefined;
    if (same) same.count++;
    else g.lines.push({ text, count: 1 });
  }
  return groups.reverse();
}

/** The exposures in force of a workstream, the engine's matches first. */
export function exposuresOf(w: PSIRTWorkstream, withEnded: boolean): PSIRTExposure[] {
  const rank = (e: PSIRTExposure) => (e.evidence === "match" ? 0 : 1);
  return asArray<PSIRTExposure>(w.exposures)
    .filter((e) => withEnded || e.in_force)
    .sort((a, b) => rank(a) - rank(b) || a.release_id.localeCompare(b.release_id) || a.component_key.localeCompare(b.component_key));
}
