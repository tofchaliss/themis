// The small pieces every Finding view shares: severity band, decision, SLA, package and fix.
// Status colours are fixed (EDR-GUI-01) and every badge carries its word beside the colour.
import { Badge } from "@/components/ui/badge";
import type { Component, PostureEntry, SLA } from "@/lib/queries";

type Tone =
  | "crit"
  | "serious"
  | "warn"
  | "elevated"
  | "info"
  | "good"
  | "neutral"
  | "accent";

const BAND_TONE: Record<string, Tone> = {
  critical: "crit",
  "high+": "serious",
  high: "warn",
  elevated: "elevated",
  informational: "info",
};

/** Knowledge's exploitability band, shown as the row's severity (D13: one name, not two). */
export function BandBadge({ band }: { band?: string }) {
  if (!band) return <Badge tone="neutral">unbanded</Badge>;
  return <Badge tone={BAND_TONE[band] ?? "neutral"}>{band}</Badge>;
}

export const SEVERITY_TONE: Record<string, Tone> = {
  critical: "crit",
  high: "serious",
  medium: "warn",
  low: "info",
  none: "good",
};

/** The order a list of CVEs is shown in by the source's own severity: critical, high, medium,
 * low, then everything else (none, unknown, not rated). Smaller sorts first. */
const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
export function severityOrder(severity: string | undefined): number {
  return SEVERITY_ORDER[(severity ?? "").toLowerCase()] ?? 4;
}

/** The rpm vendor that built a fix, as a reader's word (EDR-VERDICT-01 D12). Empty when the
 * source did not say: nothing is guessed. */
const FIX_VENDOR: Record<string, string> = { redhat: "Red Hat", rocky: "Rocky", almalinux: "AlmaLinux" };
export function fixVendorLabel(vendor: string | undefined): string {
  return vendor ? (FIX_VENDOR[vendor] ?? vendor) : "";
}

/** A severity word as a badge (Knowledge's reconciled severity, a scanner's claim). */
export function SeverityBadge({ severity }: { severity?: string }) {
  const k = (severity ?? "").toLowerCase();
  return <Badge tone={SEVERITY_TONE[k] ?? "neutral"}>{k || "unknown"}</Badge>;
}

/** Why a Finding has no expert severity: the roll-up state in words (EDR-SCORING-01). */
const UNSCORED: Record<string, string> = {
  no_carrier: "no carrier",
  no_open_occurrences: "cleared",
  no_components: "no components",
  unavailable: "no usable score",
};

/** One CVSS severity: the rating, the number beside it, and "provisional" when it may move.
 * The source's rating ("original") and Themis's after the assessment ("expert") use the same
 * cell so the two read the same way (EDR-GUI-02 D13 amendment). */
export function SeverityCell({
  severity,
  score,
  provisional,
  missing = "not assessed",
}: {
  severity?: string;
  score?: number;
  provisional?: boolean;
  missing?: string;
}) {
  if (typeof score !== "number" || !severity)
    return <span className="text-xs text-muted">{missing}</span>;
  return (
    <span
      className="inline-flex items-center gap-1.5 whitespace-nowrap"
      title={
        provisional ? "provisional: may change as sources arrive" : undefined
      }
    >
      <Badge tone={SEVERITY_TONE[severity] ?? "neutral"}>{severity}</Badge>
      <span className="tabular-nums">{score.toFixed(1)}</span>
      {provisional && <span className="text-xs text-muted">prov.</span>}
    </span>
  );
}

export function OriginalSeverity({ entry }: { entry: PostureEntry }) {
  return (
    <SeverityCell
      severity={entry.original_severity}
      score={entry.original_score}
    />
  );
}

/** The severity that counts for a Finding: the owner-set one while it stands (EDR-SCORING-01
 * section 7.1), else Themis's own after the assessment. */
export function countingSeverity(entry: PostureEntry): string | undefined {
  return entry.owner_severity?.level ?? entry.expert_severity;
}

export function ExpertSeverity({ entry }: { entry: PostureEntry }) {
  const o = entry.owner_severity;
  if (o)
    return (
      <span
        className="inline-flex items-center gap-1.5 whitespace-nowrap"
        title={`Set by ${o.set_by}: ${o.reason}`}
      >
        <SeverityCell severity={o.level} score={o.score} />
        <span className="text-xs text-ink-2">owner-set</span>
        {o.review_reason && (
          <Badge tone="warn" title={`Severity to review: ${o.review_reason}`}>
            review
          </Badge>
        )}
      </span>
    );
  return (
    <SeverityCell
      severity={entry.expert_severity}
      score={entry.expert_score}
      provisional={entry.expert_status === "provisional"}
      missing={UNSCORED[entry.score_state ?? ""] ?? "not assessed"}
    />
  );
}

const STANCE_TONE: Record<string, Tone> = {
  affected: "crit",
  not_affected: "good",
  accepted_risk: "warn",
  mitigated: "elevated",
};

/** A Finding's decision. Undecided but cleared by a vendor fix on every carrier copy
 * (EDR-VERDICT-01 D7: out of the queue) reads "cleared, vendor fix", not "open": the machine's
 * handled is shown, and it is never a person's decision. */
export function StanceBadge({
  stance,
  decided,
  cleared,
}: {
  stance?: string;
  decided?: boolean;
  cleared?: boolean;
}) {
  if (!decided && cleared)
    return (
      <Badge
        tone="accent"
        title="Every installed copy carries the vendor fix. No one has decided it; it left the queue."
      >
        cleared, vendor fix
      </Badge>
    );
  if (!decided) return <Badge tone="neutral">open</Badge>;
  return (
    <Badge tone={STANCE_TONE[stance ?? ""] ?? "neutral"}>
      {(stance || "decided").replace("_", " ")}
    </Badge>
  );
}

const fmtDay = (iso?: string) => (iso ? iso.slice(0, 10) : "");

/** EDR-REMEDIATION-01 D1: the deadline is derived on every read; a breach changes nothing,
 * this only shows it. */
export function SlaCell({ sla }: { sla?: SLA }) {
  if (!sla || sla.state === "not_applicable")
    return <span className="text-muted">—</span>;
  const age = `${sla.age_days} day${sla.age_days === 1 ? "" : "s"} old${sla.days_under_acceptance ? `, ${sla.days_under_acceptance} under acceptance` : ""}`;
  const left = sla.days_left ?? 0;
  const chip: Record<string, [Tone, string]> = {
    breached: ["crit", `breached ${Math.abs(left)}d ago`],
    due_soon: ["warn", `due in ${left}d`],
    within: ["neutral", `${left}d left`],
    paused: ["info", "paused"],
    met: ["good", "met"],
    missed: ["elevated", "missed"],
  };
  const [tone, text] = chip[sla.state] ?? ["neutral", sla.state];
  return (
    <span className="inline-flex flex-wrap items-center gap-1" title={age}>
      <Badge tone={tone}>{text}</Badge>
      {sla.kev_due_applied && (
        <Badge
          tone="crit"
          title="CISA's KEV due date is earlier than the policy's and is the deadline"
        >
          KEV date
        </Badge>
      )}
      {sla.due && sla.state !== "paused" && (
        <span className="font-mono text-xs text-muted">{fmtDay(sla.due)}</span>
      )}
    </span>
  );
}

/** EDR-AITRIAGE-01 D10: the AI looked at this Finding by itself after it breached its SLA.
 * It only proposed; a person still decides. A skipped Finding carries no mark. */
export const isAiTriaged = (p: PostureEntry) => p.ai_triage?.outcome === "proposed";

export function AiTriageBadge({ entry }: { entry: PostureEntry }) {
  const m = entry.ai_triage;
  if (!m || m.outcome === "skipped") return null;
  if (m.outcome === "proposed")
    return (
      <Badge tone="ai" title="Themis asked the AI by itself after the SLA breach, and the AI proposed an answer. It is a proposal only: a person still decides.">
        AI triaged
      </Badge>
    );
  return (
    <Badge tone="neutral" title={`Themis asked the AI after the SLA breach and got no usable answer${m.reason ? ` (${m.reason.replaceAll("_", " ")})` : ""}. Nothing was recorded on the finding.`}>
      AI: no answer
    </Badge>
  );
}

/** Carriers first (unknown counts as carrier: a gap in attribution must never hide a flaw). */
export function packageSummary(components?: Component[]): {
  name: string;
  more: number;
} {
  const cs = components ?? [];
  const carriers = cs.filter((c) => c.claim_class !== "scope");
  const first = (carriers[0] ?? cs[0])?.name ?? "";
  return { name: first, more: Math.max(0, cs.length - 1) };
}

/** The component the row shows: the first carrier, else the first one (same pick as packageSummary). */
export function shownComponent(components?: Component[]): Component | undefined {
  const cs = components ?? [];
  return cs.find((c) => c.claim_class !== "scope") ?? cs[0];
}

/** Owner ask 2026-12-29: the installed version sits beside the fixed version. */
export function InstalledCell({ components }: { components?: Component[] }) {
  const c = shownComponent(components);
  const versions = new Set((components ?? []).map((x) => x.version).filter(Boolean));
  if (!c?.version) return <span className="text-muted">—</span>;
  return (
    <span className="inline-flex items-center gap-1">
      <span className="font-mono text-xs">{c.version}</span>
      {versions.size > 1 && (
        <Badge tone="info" title={[...versions].join(", ")}>
          +{versions.size - 1}
        </Badge>
      )}
    </span>
  );
}

export function PackageCell({ components }: { components?: Component[] }) {
  const { name, more } = packageSummary(components);
  if (!name) return <span className="text-muted">—</span>;
  return (
    <span className="inline-flex items-center gap-1">
      <span className="font-mono text-xs">{name}</span>
      {more > 0 && <Badge tone="info">+{more}</Badge>}
    </span>
  );
}

export function FixCell({ entry }: { entry: PostureEntry }) {
  const fixes = entry.fixes ?? [];
  if (!fixes.length) return <span className="text-muted">none attributed</span>;
  // The fix for the package the row shows comes first, so it sits beside its installed version.
  const name = shownComponent(entry.components)?.name;
  const first = fixes.find((f) => !!name && f.package === name) ?? fixes[0];
  return (
    <span className="inline-flex items-center gap-1">
      <span className="font-mono text-xs">{first?.version}</span>
      {fixes.length > 1 && <Badge tone="info">+{fixes.length - 1}</Badge>}
    </span>
  );
}

/** The two priority numbers stay off the table (D13); they are on hover and in the drawer. */
export function priorityTitle(e: PostureEntry): string {
  const r = e.residual_priority ?? 0;
  const eff = e.effective_priority ?? 0;
  return `priority ${r.toFixed(1)} after decisions (${eff.toFixed(1)} before), base ${e.base_score ?? "—"}`;
}

export const isSuppressed = (e: PostureEntry) =>
  !!e.has_position &&
  ["not_affected", "accepted_risk"].includes(e.stance ?? "");
export const isCleared = (c: Component) =>
  c.verdict_state === "cleared_vendor_fix";
/** The machine's "handled": every carrier copy provably carries its vendor fix. */
export const allCarriersCleared = (e: PostureEntry) => {
  const carriers = (e.components ?? []).filter(
    (c) => c.claim_class !== "scope",
  );
  return carriers.length > 0 && carriers.every(isCleared);
};
