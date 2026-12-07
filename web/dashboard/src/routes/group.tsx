// One project group's findings at one severity (EDR-GUI-02 D17). The Estate page can fold a
// product's projects into groups (by the name before "/" or by a tag key) and shows one
// severity pie per group; a click on a slice opens this list. It reads what the pie read (the
// same sweep of the product, the same query and cache), so the counts cannot disagree.
import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { severitySlices } from "@/components/bands";
import { EstateFindingTable, byUrgency, releaseLabel } from "@/components/estate-findings";
import { countingSeverity } from "@/components/finding-bits";
import { FindingDrawer } from "@/components/finding-drawer";
import { Empty, ErrorPanel } from "@/components/states";
import { groupOf, parseGroupBy } from "@/lib/groups";
import { useEstateSweep, useProduct, type PostureEntry } from "@/lib/queries";
import { groupHash } from "@/lib/router";
import { cn } from "@/lib/utils";

export function GroupRisk({ product, by, group, severity }: { product: string; by: string; group: string; severity: string }) {
  const prod = useProduct(product || undefined);
  const sweep = useEstateSweep(prod.data ? [prod.data] : undefined);
  const [text, setText] = useState("");
  const [drawer, setDrawer] = useState<PostureEntry | null>(null);
  const groupBy = useMemo(() => parseGroupBy(by), [by]);

  const where = useMemo(() => sweep.data?.where ?? {}, [sweep.data]);
  const inGroup = useMemo(() => {
    if (!sweep.data) return [];
    const ids = new Set(sweep.data.projects.filter((p) => groupOf(p, groupBy) === group).map((p) => p.id));
    return sweep.data.findings.filter((f) => ids.has(where[f.release_id ?? ""]?.projectId));
  }, [sweep.data, where, groupBy, group]);
  const slices = useMemo(() => severitySlices(inGroup.map(countingSeverity)), [inGroup]);
  const rows = useMemo(
    () => inGroup.filter((f) => (severity === "unrated" ? !countingSeverity(f) : countingSeverity(f) === severity)).sort(byUrgency),
    [inGroup, severity],
  );
  const needle = text.trim().toLowerCase();
  const shown = rows.filter(
    (f) =>
      !needle ||
      (f.cve ?? "").toLowerCase().includes(needle) ||
      releaseLabel(where, f.release_id).toLowerCase().includes(needle) ||
      (f.components ?? []).some((c) => (c.name ?? "").toLowerCase().includes(needle)),
  );
  const label = slices.find((s) => s.id === severity)?.label ?? severity;
  const how = groupBy.kind === "tag" ? `projects tagged ${groupBy.key}:${group}` : `projects whose name starts with ${group}/`;

  const error = prod.isError ? prod.error : sweep.isError ? sweep.error : null;

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-lg font-semibold">
        {prod.data?.name ?? "Product"} · {group}
      </h1>
      {error ? (
        <ErrorPanel error={error} />
      ) : !sweep.data ? (
        <Skeleton className="h-24" />
      ) : (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>
                {rows.length} {label || "?"} {rows.length === 1 ? "finding" : "findings"}
              </CardTitle>
              <CardDescription>
                In the {how}. One row per CVE and release, most urgent first. The severity is the one that counts: the owner-set one, else Themis's own.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted" aria-hidden />
                <Input aria-label="Filter by CVE, package or release" placeholder="CVE, package or release" className="w-56 pl-7" value={text} onChange={(e) => setText(e.target.value)} />
              </div>
              <nav aria-label="Severity" className="flex gap-0.5 rounded-lg border border-line p-0.5">
                {slices.map((s) => (
                  <a
                    key={s.id}
                    href={groupHash(product, by, group, s.id)}
                    aria-current={s.id === severity ? "page" : undefined}
                    className={cn("rounded-md px-2.5 py-1 text-xs font-medium text-ink-2 hover:text-ink", s.id === severity && "bg-accent text-on-accent hover:text-on-accent")}
                  >
                    {s.label} ({s.n})
                  </a>
                ))}
              </nav>
            </div>
          </CardHeader>
          <CardContent className="overflow-x-auto px-0">
            {rows.length === 0 ? (
              <Empty title="No findings at this severity">Pick another severity above.</Empty>
            ) : shown.length === 0 ? (
              <Empty title="Nothing matches">Change the search.</Empty>
            ) : (
              <EstateFindingTable rows={shown} where={where} onOpen={setDrawer} />
            )}
          </CardContent>
        </Card>
      )}
      <FindingDrawer
        entry={drawer}
        releaseId={drawer?.release_id ?? ""}
        version={where[drawer?.release_id ?? ""]?.version ?? ""}
        onClose={() => setDrawer(null)}
      />
    </div>
  );
}
