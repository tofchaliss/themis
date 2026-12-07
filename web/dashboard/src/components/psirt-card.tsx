// The PSIRT early alert on the Overview (EDR-PSIRT-01 P3): the first bucket BEFORE the Themis
// engine. CVEs the world published recently with a critical or high ORIGINAL (source) score,
// each with the product components it MAY hit by name. No Themis score anywhere (owner B):
// the team assesses after the alert, and the engine decides.
//
// Since EDR-PSIRT-02 I1 the list is read from a STORED index that a background worker fills.
// So the card says whether the index is fed and what each source's worker has stored: a list
// is never shown as complete beyond that, and "not covered" is never shown as "no match".
//
// Since step I2 a record NVD gave no score or no names waits in a queue for its CVE.org check,
// which the same worker node does in the background. The card says how many wait.
//
// Since step I3 the matches are stored too, each with its strength (psirt-matches.tsx), and
// the card says which releases the background matching could not check.
//
// Since step I6 the card is the Overview of EDR-PSIRT-02 D8, a projection of stored rows: the
// counters, the filters (which window, what is not complete, what is known exploited), the
// triage state and the case of a row, and what the list cannot vouch for. The engine's version
// verdict and the authorised Position are two filters and never one (psirt-overview.tsx).
import { useMemo, useState } from "react";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { SEVERITY_TONE, SeverityCell } from "@/components/finding-bits";
import { Paged } from "@/components/pager";
import { Empty, ErrorPanel } from "@/components/states";
import { ago, when } from "@/components/when";
import { BulletinForm, BulletinTable, canEditBulletins, type BulletinDraft } from "@/components/bulletins";
import { AliasForm, MatchList, matchingGaps, sourcePair, type AliasAsk } from "@/components/psirt-matches";
import {
  CaseCell,
  CompletenessNote,
  Counters,
  ENGINE_VERDICTS,
  hasEngineVerdict,
  indexIssues,
  NO_FINDING,
  positionChoices,
  positionsOf,
  positionSummary,
  TriageCell,
  UNDECIDED,
  type IssueIndex,
} from "@/components/psirt-overview";
import { usePSIRTOverview, words } from "@/lib/psirt-cases";
import {
  useBulletins,
  usePSIRTAlerts,
  useWhoAmI,
  type Bulletin,
  type FeedHealth,
  type PSIRTAlert,
  type PSIRTAlerts,
  type PSIRTWindow,
} from "@/lib/queries";
import { asArray } from "@/lib/utils";

export const PSIRT_WINDOWS = [1, 7, 30] as const;
type Floor = "critical" | "high";
// What the card shows. The first two and the bulletins are the tabs it always had; the rest
// are the filters of D8. Three of them ask Knowledge a different question (VIEW_ASKS).
type View = "products" | "world" | "awaiting" | "exploited" | "unscored" | "updated" | "associated" | "bulletins";

const VIEWS: { view: View; label: string; title: string }[] = [
  { view: "awaiting", label: "Awaiting investigation", title: "tied to our products and not picked up by anybody yet" },
  { view: "exploited", label: "Known exploited", title: "stated only for a CVE that is in Themis" },
  { view: "unscored", label: "Unscored or incomplete", title: "no source has scored it yet, or its record still waits for a second source" },
  { view: "updated", label: "Recently updated", title: "a source changed its record in the window, after publishing it" },
  { view: "associated", label: "Newly associated", title: "first tied to one of our components in the window, whenever it was published" },
];

const windowOf = (view: View): PSIRTWindow => (view === "updated" ? "updated" : view === "associated" ? "associated" : "published");
const WINDOW_WORD: Record<PSIRTWindow, string> = { published: "Published within", updated: "Updated within", associated: "Associated within" };

/** The line that says which of the two applicability filters is on, and what it means. */
export function filterNote(engine: string, position: string): string {
  const out: string[] = [];
  if (engine) out.push(`Showing rows the engine's version check calls ${words(engine)}. That is the engine's answer, not a decision.`);
  if (position === UNDECIDED) out.push("Showing rows with a Finding nobody has decided.");
  else if (position === NO_FINDING) out.push("Showing rows Governance holds no Finding for. That is not the same as not affected.");
  else if (position) out.push(`Showing rows with the Position ${words(position)}: what a person or a policy decided.`);
  return out.join(" ");
}

const cveHash = (cve: string) => `#/cve/${encodeURIComponent(cve)}`;
const nvdURL = (cve: string) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;

/** The sources that are behind: stale or degraded. Informational feeds (a quiet OSV distro)
 * are never "behind" (EDR-PSIRT-01, discovery health beside the alert). */
export function sourcesBehind(feeds: FeedHealth | null | undefined): string[] {
  return asArray<{ source?: string; status?: string }>(feeds?.feeds)
    .filter((f) => f.status === "stale" || f.status === "degraded")
    .map((f) => f.source ?? "unnamed source")
    .sort();
}

function HealthStrip({ feeds, feedsError }: { feeds: FeedHealth | null | undefined; feedsError: boolean }) {
  if (feedsError) {
    return (
      <div role="status" className="flex items-center gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
        <AlertTriangle className="size-3.5 text-warn" aria-hidden />
        Source health could not be read, so this list may be missing issues.
      </div>
    );
  }
  if (!feeds) return null;
  const behind = sourcesBehind(feeds);
  if (!behind.length) {
    return (
      <div role="status" className="rounded-lg border border-line px-3 py-1.5 text-xs text-ink-2">
        Sources: all current.
      </div>
    );
  }
  return (
    <div role="status" className="flex items-center gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
      <AlertTriangle className="size-3.5 text-warn" aria-hidden />
      {behind.length} {behind.length === 1 ? "source is" : "sources are"} behind: {behind.join(", ")}.
    </div>
  );
}

function IssueType({ a }: { a: PSIRTAlert }) {
  const cwes = asArray<string>(a.cwes);
  if (!a.issue_type && !cwes.length) return <span className="text-xs text-muted">not stated</span>;
  return (
    <span className="flex flex-col">
      <span>{a.issue_type}</span>
      {cwes.length > 0 && <span className="font-mono text-[11px] text-muted">{cwes.join(", ")}</span>}
    </span>
  );
}

function BulletinCell({ a, onAdd }: { a: PSIRTAlert; onAdd?: (cve: string) => void }) {
  const b = a.bulletin;
  if (b) {
    return b.bulletin_url ? (
      <a className="font-mono text-xs text-accent" href={b.bulletin_url} target="_blank" rel="noreferrer" title={b.title}>
        {b.bulletin_id}
      </a>
    ) : (
      <span className="font-mono text-xs" title={b.title}>
        {b.bulletin_id}
      </span>
    );
  }
  if (!onAdd) return <span className="text-xs text-muted">none</span>;
  return (
    <Button size="sm" variant="outline" onClick={() => onAdd(a.cve)} aria-label={`Add a bulletin for ${a.cve}`}>
      Add
    </Button>
  );
}

function Table({
  rows,
  product,
  estateUnavailable,
  onAdd,
  onAlias,
  canCheck,
  index,
}: {
  rows: PSIRTAlert[];
  product: string;
  estateUnavailable: boolean;
  onAdd?: (cve: string) => void;
  onAlias?: (ask: AliasAsk) => void;
  canCheck?: boolean;
  // What Governance holds per CVE; undefined when it was not read (an older node, or down).
  index?: IssueIndex;
}) {
  return (
    <Paged rows={rows} size={25}>
      {(page) => (
        <table className="w-full text-left text-[13px]">
          <thead className="text-xs text-ink-2">
            <tr className="border-b border-line">
              <th className="py-2 pr-3 pl-4 font-medium">Original score</th>
              <th className="py-2 pr-3 font-medium">CVE</th>
              <th className="py-2 pr-3 font-medium">Issue type</th>
              <th className="py-2 pr-3 font-medium">Published / updated</th>
              <th className="py-2 pr-3 font-medium">Product · component</th>
              <th className="py-2 pr-3 font-medium">In Themis</th>
              {index && <th className="py-2 pr-3 font-medium">Triage · case</th>}
              <th className="py-2 pr-3 font-medium">Bulletin</th>
            </tr>
          </thead>
          <tbody>
            {page.map((a) => (
              <tr key={a.cve} className="border-b border-line align-top last:border-0">
                {a.original_score ? (
                  <td className="py-2 pr-3 pl-4" title={`from ${sourceName(a.score_source)}`}>
                    <SeverityCell severity={a.original_severity} score={a.original_score} />
                    <span className="block text-[11px] text-muted">{sourceName(a.score_source)}</span>
                    <VendorRating a={a} beside />
                  </td>
                ) : a.vendor_severity ? (
                  <td className="py-2 pr-3 pl-4">
                    <VendorRating a={a} />
                  </td>
                ) : (
                  <td className="py-2 pr-3 pl-4 text-xs text-muted" title="no source has stated a score for this CVE yet">
                    not scored yet
                  </td>
                )}
                <td className="py-2 pr-3">
                  <a className="font-mono text-xs font-medium text-accent" href={nvdURL(a.cve)} target="_blank" rel="noreferrer" title={a.summary}>
                    {a.cve}
                  </a>
                  {a.known_exploited === true && (
                    <Badge tone="crit" className="mt-1 block w-fit">
                      known exploited
                    </Badge>
                  )}
                  {a.incomplete && (
                    <Badge tone="warn" className="mt-1 block w-fit" title="its record still waits for a second source; the score or the names may change">
                      incomplete
                    </Badge>
                  )}
                  {a.named_only && (
                    <Badge
                      tone="neutral"
                      className="mt-1 block w-fit"
                      title="no source holds this CVE's own record yet: a vendor advisory names it. The date shown is the advisory's."
                    >
                      named only
                    </Badge>
                  )}
                </td>
                <td className="py-2 pr-3">
                  <IssueType a={a} />
                </td>
                <td className="py-2 pr-3 whitespace-nowrap">
                  <span className="block" title={when(a.published)}>
                    {ago(a.published)}
                  </span>
                  {a.modified && a.modified !== a.published && (
                    <span className="block text-[11px] text-muted" title={when(a.modified)}>
                      updated {ago(a.modified)}
                    </span>
                  )}
                </td>
                <td className="py-2 pr-3">
                  <MatchList a={a} product={product} estateUnavailable={estateUnavailable} onAlias={onAlias} canCheck={canCheck} />
                </td>
                <td className="py-2 pr-3">
                  {a.carded ? (
                    <a href={cveHash(a.cve)} className="text-accent">
                      in Themis
                    </a>
                  ) : (
                    <span className="text-xs text-muted">not yet</span>
                  )}
                  {index?.has(a.cve) && a.carded && (
                    <span className="block text-[11px] text-muted" title="the Findings of this CVE by Position; a Position is a decision, never the engine's verdict">
                      {positionSummary(index.get(a.cve)) || "no Finding"}
                    </span>
                  )}
                </td>
                {index && (
                  <td className="py-2 pr-3">
                    {index.has(a.cve) ? (
                      <span className="flex flex-col items-start gap-1">
                        <TriageCell cve={a.cve} issue={index.get(a.cve)} canEdit={!!canCheck} />
                        <CaseCell cve={a.cve} issue={index.get(a.cve)} canEdit={!!canCheck} />
                      </span>
                    ) : (
                      <span className="text-xs text-muted" title="triage and cases are read for CVEs tied to our products">
                        not tied
                      </span>
                    )}
                  </td>
                )}
                <td className="py-2 pr-3">
                  <BulletinCell a={a} onAdd={onAdd} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Paged>
  );
}

type Coverage = NonNullable<PSIRTAlerts["coverage"]>[number];

/** What is wrong with the stored index, one line per fact; empty when it is fed and current. An
 * older Knowledge node states neither `fed` nor `coverage` and gets no line. */
export function indexGaps(data: PSIRTAlerts | null | undefined, days: number, now = Date.now()): string[] {
  if (!data || data.fed === undefined) return [];
  const out: string[] = [];
  const coverage = asArray<Coverage>(data.coverage);
  if (!data.fed) {
    out.push(
      "The PSIRT index is not fed on this node, so this list holds only what an earlier run stored. Set THEMIS_PSIRT_INGEST_ENABLED=1 on the Knowledge node.",
    );
  } else if (!coverage.length) {
    out.push("The PSIRT index holds nothing yet: the first run has not stored anything.");
  }
  const windowStart = now - days * 86_400_000;
  for (const c of coverage) {
    const upTo = c.covered_up_to ? `Stored up to ${when(c.covered_up_to)}; newer CVEs are not listed yet.` : "Nothing is stored yet.";
    if (c.status === "not_started") out.push(`${c.source}: nothing is stored yet, the first run is still reading.`);
    else if (c.status === "failing") out.push(`${c.source}: the last run failed${c.last_error ? ` (${c.last_error})` : ""}. ${upTo}`);
    else if (c.status === "behind") out.push(`${c.source} is behind. ${upTo}`);
    if (c.covered_from && Date.parse(c.covered_from) > windowStart) {
      out.push(`${c.source}: CVEs published before ${when(c.covered_from)} are not stored, so the start of this window is not covered.`);
    }
  }
  return out;
}

// sourceName is how a source key is shown: CVE.org's key has no dot, and a vendor has a name.
export const sourceName = (source: string) => (source === "cveorg" ? "cve.org" : source === "redhat" ? "Red Hat" : source);

// VENDOR_BAND is the band a vendor's severity word stands for; the word itself is what is shown.
const VENDOR_BAND: Record<string, string> = { critical: "critical", important: "high", high: "high", moderate: "medium", medium: "medium", low: "low" };

/** vendorAdvisories are the advisory ids of the vendor that rated the row, as its records state them. */
export function vendorAdvisories(a: PSIRTAlert): string[] {
  return asArray<NonNullable<PSIRTAlert["sources"]>[number]>(a.sources)
    .filter((s) => s.source === a.vendor_severity_source && s.source_id.toUpperCase() !== a.cve.toUpperCase())
    .map((s) => s.source_id);
}

/** The severity word a vendor gave its advisory, beside the vendor. It is the rating of the whole
 * advisory, so for one CVE of it an upper bound, and it is never shown as a score. `beside` is the
 * small form under a real score; without it the word stands where the score would. */
function VendorRating({ a, beside }: { a: PSIRTAlert; beside?: boolean }) {
  if (!a.vendor_severity) return null;
  const vendor = sourceName(a.vendor_severity_source ?? "");
  const ids = vendorAdvisories(a);
  const title = `${vendor} rated its advisory ${a.vendor_severity}${ids.length ? ` (${ids.join(", ")})` : ""}. This is the rating of the whole advisory, not a score of this CVE.`;
  if (beside) {
    return (
      <span className="block text-[11px] text-muted" title={title}>
        {vendor}: {a.vendor_severity}
      </span>
    );
  }
  return (
    <span title={title}>
      <Badge tone={SEVERITY_TONE[VENDOR_BAND[a.vendor_severity] ?? ""] ?? "neutral"}>{a.vendor_severity}</Badge>
      <span className="block text-[11px] text-muted">{vendor} advisory, no score yet</span>
    </span>
  );
}

// enrichmentNote says what the CVE.org queue still owes the list: how many records wait, and
// whether the checks fail. Empty when nothing waits and nothing failed, or on an older node.
export function enrichmentNote(data: PSIRTAlerts | null | undefined): { text: string; warn: boolean } | null {
  const e = data?.enrichment;
  if (!e) return null;
  const name = sourceName(e.source);
  const wait =
    e.pending > 0
      ? `${e.pending} ${e.pending === 1 ? "record waits" : "records wait"} for the ${name} check. A waiting record shows as NVD gave it; one without a score is not listed until it is checked.`
      : "";
  if (e.last_error) {
    return { text: `The ${name} check is failing (${e.last_error}); it is tried again by itself. ${wait}`.trim(), warn: true };
  }
  if (!wait) return null;
  const failing = e.failing > 0 ? ` ${e.failing} ${e.failing === 1 ? "lookup" : "lookups"} failed and will be tried again.` : "";
  return { text: wait + failing, warn: false };
}

function IndexStrip({ data, gaps }: { data: PSIRTAlerts | null | undefined; gaps: string[] }) {
  if (!data || data.fed === undefined) return null;
  if (gaps.length) {
    return (
      <div role="status" aria-label="PSIRT index" className="flex flex-col gap-1 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
        {gaps.map((g) => (
          <span key={g} className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden />
            {g}
          </span>
        ))}
      </div>
    );
  }
  return (
    <div role="status" aria-label="PSIRT index" className="rounded-lg border border-line px-3 py-1.5 text-xs text-ink-2">
      {asArray<Coverage>(data.coverage)
        .map((c) => `${c.source}: stored from ${when(c.covered_from)} to ${when(c.covered_up_to)}`)
        .join("; ")}
      .
    </div>
  );
}

export function PSIRTCard({ feeds, feedsError }: { feeds: FeedHealth | null | undefined; feedsError: boolean }) {
  const [days, setDays] = useState<number>(7);
  const [floor, setFloor] = useState<Floor>("high");
  const [tab, setTab] = useState<View>("products");
  const [product, setProduct] = useState("");
  const [engine, setEngine] = useState("");
  const [position, setPosition] = useState("");
  const [draft, setDraft] = useState<BulletinDraft | null>(null);
  const [aliasAsk, setAliasAsk] = useState<AliasAsk | null>(null);
  const win = windowOf(tab);
  const unscored = tab === "unscored";
  const q = usePSIRTAlerts(days, unscored ? "unscored" : floor, win);
  const bq = useBulletins();
  const canEdit = canEditBulletins(useWhoAmI().data);
  const bulletins = useMemo(() => asArray<Bulletin>(bq.data), [bq.data]);
  const alerts = useMemo(() => asArray<PSIRTAlert>(q.data?.alerts), [q.data]);
  const matched = useMemo(() => alerts.filter((a) => asArray(a.matches).length > 0), [alerts]);
  const products = useMemo(() => {
    const m = new Map<string, string>();
    for (const a of matched) for (const x of a.matches) m.set(x.product_id, x.product_name || x.product_id);
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [matched]);
  const pick = products.some(([id]) => id === product) ? product : "";
  // Governance is asked about the CVEs tied to our products: the investigation queue.
  const queueCVEs = useMemo(() => matched.map((a) => a.cve).sort(), [matched]);
  const oq = usePSIRTOverview(queueCVEs);
  const index = useMemo(() => indexIssues(oq.data), [oq.data]);
  const choices = useMemo(() => positionChoices(index), [index]);
  const ours = matched.filter((a) => !pick || a.matches.some((m) => m.product_id === pick));
  const viewed =
    tab === "world" || unscored || tab === "updated"
      ? alerts
      : tab === "awaiting"
        ? matched.filter((a) => index.get(a.cve)?.triage.state === "awaiting_triage")
        : tab === "exploited"
          ? alerts.filter((a) => a.known_exploited === true)
          : tab === "associated"
            ? matched
            : ours;
  const rows = viewed.filter((a) => (!engine || hasEngineVerdict(a, engine)) && (!position || positionsOf(index.get(a.cve)).includes(position)));
  // The counts on the two old tabs are of the default question; another window has its own rows.
  const counted = !!q.data && win === "published" && !unscored;
  const note = filterNote(engine, position);
  const estateUnavailable = !!q.data?.estate_unavailable;
  const behind = sourcesBehind(feeds);
  const gaps = indexGaps(q.data, days);
  const queue = enrichmentNote(q.data);
  const unmatched = matchingGaps(q.data);
  const stored = q.data?.fed !== undefined;
  const floorWord = floor === "critical" ? "critical" : "critical or high";
  const span = `the last ${days === 1 ? "day" : `${days} days`}`;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="size-4 text-crit" aria-hidden />
          PSIRT early alert
          {stored ? (
            <Badge title="read from the stored world index, which a background worker fills; no source is walked when the page opens">stored index</Badge>
          ) : (
            <Badge title="read live from NVD and CVE.org when the page opens; nothing is stored">live, not stored</Badge>
          )}
        </CardTitle>
        <CardDescription className="max-w-prose">
          New CVEs in the world by original score, and the components they may hit, each with how strong the match is. Only "Themis" compared a
          version. Before the Themis engine: the team assesses each one.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="psirt-floor">
            Severity
          </label>
          <Select
            id="psirt-floor"
            className="w-auto"
            value={floor}
            disabled={unscored}
            title={unscored ? "the unscored rows have no severity to filter by" : undefined}
            onChange={(e) => setFloor(e.target.value as Floor)}
          >
            <option value="high">Critical and High</option>
            <option value="critical">Critical only</option>
          </Select>
          <span className="inline-flex gap-1" role="group" aria-label={WINDOW_WORD[win]}>
            {PSIRT_WINDOWS.map((d) => (
              <Button key={d} size="sm" variant={d === days ? "default" : "outline"} aria-pressed={d === days} onClick={() => setDays(d)}>
                {d === 1 ? "1 day" : `${d} days`}
              </Button>
            ))}
          </span>
          <span className="inline-flex flex-wrap gap-1" role="group" aria-label="Show">
            <Button
              size="sm"
              variant={tab === "products" ? "default" : "outline"}
              aria-pressed={tab === "products"}
              onClick={() => setTab("products")}
            >
              Our products{counted ? ` (${matched.length})` : ""}
            </Button>
            <Button size="sm" variant={tab === "world" ? "default" : "outline"} aria-pressed={tab === "world"} onClick={() => setTab("world")}>
              All world{counted ? ` (${alerts.length})` : ""}
            </Button>
            {VIEWS.map((v) => (
              <Button
                key={v.view}
                size="sm"
                variant={tab === v.view ? "default" : "outline"}
                aria-pressed={tab === v.view}
                title={v.title}
                onClick={() => setTab(v.view)}
              >
                {v.label}
              </Button>
            ))}
            <Button
              size="sm"
              variant={tab === "bulletins" ? "default" : "outline"}
              aria-pressed={tab === "bulletins"}
              onClick={() => setTab("bulletins")}
            >
              Bulletins{bq.data ? ` (${bulletins.length})` : ""}
            </Button>
          </span>
          {tab === "products" && products.length > 0 && (
            <>
              <label className="sr-only" htmlFor="psirt-product">
                Product
              </label>
              <Select id="psirt-product" className="w-auto" value={pick} onChange={(e) => setProduct(e.target.value)}>
                <option value="">All products</option>
                {products.map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </Select>
            </>
          )}
          {tab !== "bulletins" && (
            <>
              <label className="sr-only" htmlFor="psirt-engine">
                Engine verdict
              </label>
              <Select id="psirt-engine" className="w-auto" value={engine} onChange={(e) => setEngine(e.target.value)}>
                <option value="">Engine verdict: any</option>
                {ENGINE_VERDICTS.map((v) => (
                  <option key={v} value={v}>
                    Engine verdict: {v === "unknown" ? "not judged yet" : words(v)}
                  </option>
                ))}
              </Select>
              <label className="sr-only" htmlFor="psirt-position">
                Position
              </label>
              <Select
                id="psirt-position"
                className="w-auto"
                value={choices.includes(position) ? position : ""}
                disabled={!oq.data}
                title={oq.data ? undefined : "Governance was not read, so no Position is known"}
                onChange={(e) => setPosition(e.target.value)}
              >
                <option value="">Position: any</option>
                {choices.map((p) => (
                  <option key={p} value={p}>
                    Position: {words(p)}
                  </option>
                ))}
              </Select>
            </>
          )}
          {tab === "bulletins" && canEdit && bq.data !== null && (
            <Button size="sm" variant="outline" className="ml-auto" onClick={() => setDraft({})}>
              Add a bulletin
            </Button>
          )}
        </div>

        {q.data && (
          <Counters rows={matched} index={index} overview={oq.data} floorWord={unscored ? "unscored or incomplete" : floorWord} />
        )}
        {oq.isError && (
          <div role="status" aria-label="Governance" className="flex items-center gap-2 text-xs">
            <AlertTriangle className="size-3.5 text-warn" aria-hidden />
            Triage states, cases and Positions could not be read from Governance, so they are not shown.
          </div>
        )}
        {note && tab !== "bulletins" && (
          <div role="status" aria-label="Filter" className="text-xs text-ink-2">
            {note}
          </div>
        )}
        <HealthStrip feeds={feeds} feedsError={feedsError} />
        <CompletenessNote />
        {estateUnavailable && (
          <div role="alert" className="flex items-center gap-2 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
            <AlertTriangle className="size-3.5 text-warn" aria-hidden />
            The product inventory could not be read, so the matches shown are only what an earlier run stored, and may be missing. Use All
            world until it is back.
          </div>
        )}
        <IndexStrip data={q.data} gaps={gaps} />
        {queue && (
          <div role="status" aria-label="CVE.org checks" className={queue.warn ? "flex items-start gap-2 text-xs" : "text-xs text-ink-2"}>
            {queue.warn && <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden />}
            {queue.text}
          </div>
        )}

        {unmatched.length > 0 && (
          <div role="status" aria-label="PSIRT matching" className="flex flex-col gap-1 rounded-lg border border-warn/50 bg-warn/10 px-3 py-1.5 text-xs">
            {unmatched.map((g) => (
              <span key={g} className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warn" aria-hidden />
                {g}
              </span>
            ))}
          </div>
        )}

        {tab === "bulletins" ? (
          bq.isError ? (
            <ErrorPanel error={bq.error} />
          ) : bq.isPending ? (
            <Skeleton className="h-32 w-full" />
          ) : bq.data === null ? (
            <Empty title="The bulletin register is not available">This Knowledge node has no bulletin register yet. Update it to the current build.</Empty>
          ) : bulletins.length === 0 ? (
            <Empty title="No bulletin yet">{canEdit ? "Add the first one with Add a bulletin." : "An admin adds bulletins here."}</Empty>
          ) : (
            <BulletinTable rows={bulletins} alerts={alerts} canEdit={canEdit} onEdit={(bulletin) => setDraft({ bulletin })} />
          )
        ) : q.isError ? (
          <ErrorPanel error={q.error} />
        ) : q.isPending ? (
          <Skeleton className="h-32 w-full" />
        ) : q.data === null ? (
          <Empty title="The alert is not available">This Knowledge node has no PSIRT alert read yet. Update it to the current build.</Empty>
        ) : rows.length === 0 ? (
          gaps.length > 0 ? (
            <Empty title="No issue listed, but the PSIRT index is not complete">
              See the note above. A CVE the index has not stored is not covered, which is not the same as no match.
            </Empty>
          ) : behind.length > 0 || feedsError ? (
            <Empty title={`No new issues, but ${behind.length || "some"} ${behind.length === 1 ? "source is" : "sources are"} behind`}>
              The list can be missing issues until the sources catch up.
            </Empty>
          ) : tab === "products" && estateUnavailable ? (
            <Empty title="Products could not be checked">See All world for every {floorWord} CVE.</Empty>
          ) : note ? (
            <Empty title="No row passes the filter">{note} Set the filter back to any to see every row.</Empty>
          ) : tab === "products" ? (
            <Empty title={`No ${floorWord} CVE in ${span} names one of our components`}>
              All world lists {alerts.length} {alerts.length === 1 ? "CVE" : "CVEs"} from the same window.
            </Empty>
          ) : tab === "awaiting" ? (
            <Empty title="Nothing awaits investigation">
              {oq.data ? `Every ${floorWord} CVE of ${span} that is tied to our products has been picked up.` : "Governance was not read, so the triage states are not known."}
            </Empty>
          ) : tab === "exploited" ? (
            <Empty title={`No ${floorWord} CVE of ${span} is known exploited`}>
              Known exploited is stated only for a CVE that is in Themis. For any other CVE nobody has looked, which is not "no".
            </Empty>
          ) : unscored ? (
            <Empty title={`No unscored or incomplete CVE in ${span}`} />
          ) : tab === "updated" ? (
            <Empty title={`No ${floorWord} CVE was updated by a source in ${span}`} />
          ) : tab === "associated" ? (
            <Empty title={`No ${floorWord} CVE was newly tied to our components in ${span}`} />
          ) : (
            <Empty title={`No ${floorWord} CVE published in ${span}`} />
          )
        ) : (
          <Table
            rows={rows}
            product={tab === "products" ? pick : ""}
            estateUnavailable={estateUnavailable}
            onAdd={canEdit && bq.data ? (cve) => setDraft({ cve }) : undefined}
            onAlias={canEdit ? setAliasAsk : undefined}
            canCheck={canEdit}
            index={oq.data ? index : undefined}
          />
        )}
        {draft && <BulletinForm key={draft.bulletin?.id ?? draft.cve ?? "new"} draft={draft} onClose={() => setDraft(null)} />}
        {aliasAsk && (
          <AliasForm
            key={`${sourcePair(aliasAsk.match)}/${aliasAsk.match.component_identity}/${aliasAsk.state}`}
            ask={aliasAsk}
            onClose={() => setAliasAsk(null)}
          />
        )}
      </CardContent>
    </Card>
  );
}
