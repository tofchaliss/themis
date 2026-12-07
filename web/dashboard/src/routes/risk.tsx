// Estate risk, one band at a time (EDR-GUI-02 D16): the Overview's chart counts every Finding
// of every release by Knowledge's exploitability band, and a click on a band opens this list of
// exactly those Findings. It reads what the chart read (one posture per release, the same query
// and cache), so the count on the chart and the rows here cannot disagree. One row per CVE and
// release; the row opens the same read-only drawer as the release page.
import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { bandSlices } from "@/components/bands";
import { EstateFindingTable, byUrgency, releaseLabel } from "@/components/estate-findings";
import { FindingDrawer } from "@/components/finding-drawer";
import { Empty, ErrorPanel } from "@/components/states";
import { useEstateSweep, useProducts, type PostureEntry } from "@/lib/queries";
import { riskHash } from "@/lib/router";
import { cn } from "@/lib/utils";

export function Risk({ band }: { band: string }) {
  const products = useProducts();
  const sweep = useEstateSweep(products.data);
  const [text, setText] = useState("");
  const [drawer, setDrawer] = useState<PostureEntry | null>(null);

  const all = useMemo(() => sweep.data?.findings ?? [], [sweep.data]);
  // The same slices as the chart, so the buttons carry the chart's own ids and counts.
  const slices = useMemo(() => bandSlices(all.map((f) => f.band)), [all]);
  const where = sweep.data?.where ?? {};
  const releaseName = (id?: string) => releaseLabel(where, id);

  const needle = text.trim().toLowerCase();
  const rows = useMemo(() => {
    const known = new Set(slices.filter((s) => s.id !== "unbanded").map((s) => s.id));
    return all
      .filter((f) => (band === "unbanded" ? !f.band || !known.has(f.band) : f.band === band))
      .sort(byUrgency);
  }, [all, band, slices]);
  const shown = rows.filter(
    (f) =>
      !needle ||
      (f.cve ?? "").toLowerCase().includes(needle) ||
      releaseName(f.release_id).toLowerCase().includes(needle) ||
      (f.components ?? []).some((c) => (c.name ?? "").toLowerCase().includes(needle)),
  );

  const error = products.isError ? products.error : sweep.isError ? sweep.error : null;

  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-lg font-semibold">Estate risk</h1>
      {error ? (
        <ErrorPanel error={error} />
      ) : !sweep.data ? (
        <Skeleton className="h-24" />
      ) : (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>
                {rows.length} {band || "?"} {rows.length === 1 ? "finding" : "findings"}
              </CardTitle>
              <CardDescription>
                One row per CVE and release, most urgent first. The band is Knowledge's exploitability band, not the CVSS severity: critical means CVSS
                9 or more and listed in KEV.
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted" aria-hidden />
                <Input aria-label="Filter by CVE, package or release" placeholder="CVE, package or release" className="w-56 pl-7" value={text} onChange={(e) => setText(e.target.value)} />
              </div>
              <nav aria-label="Band" className="flex gap-0.5 rounded-lg border border-line p-0.5">
                {slices.map((s) => (
                  <a
                    key={s.id}
                    href={riskHash(s.id)}
                    aria-current={s.id === band ? "page" : undefined}
                    className={cn("rounded-md px-2.5 py-1 text-xs font-medium text-ink-2 hover:text-ink", s.id === band && "bg-accent text-on-accent hover:text-on-accent")}
                  >
                    {s.label} ({s.n})
                  </a>
                ))}
              </nav>
            </div>
          </CardHeader>
          <CardContent className="overflow-x-auto px-0">
            {rows.length === 0 ? (
              <Empty title="No findings in this band">Pick another band above.</Empty>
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
