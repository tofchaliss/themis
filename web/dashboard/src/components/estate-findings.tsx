// One row per CVE and release across many releases: the Estate risk list (EDR-GUI-02 D16) and a
// project group's severity list (D17) show the same table. A row opens the read-only drawer.
import { BandBadge, ExpertSeverity, FixCell, InstalledCell, OriginalSeverity, PackageCell, SlaCell, StanceBadge, allCarriersCleared, packageSummary, priorityTitle } from "@/components/finding-bits";
import type { PostureEntry } from "@/lib/queries";
import { releaseHash } from "@/lib/router";

export type Where = Record<string, { project: string; version: string }>;

/** "project v1.2.3" for a release of the sweep, or "unknown release". */
export function releaseLabel(where: Where, id?: string): string {
  const w = where[id ?? ""];
  return w ? `${w.project} v${w.version}`.trim() : "unknown release";
}

/** Most urgent first: the residual priority, then the effective one. */
export function byUrgency(a: PostureEntry, b: PostureEntry): number {
  return (b.residual_priority ?? 0) - (a.residual_priority ?? 0) || (b.effective_priority ?? 0) - (a.effective_priority ?? 0);
}

export function EstateFindingTable({ rows, where, onOpen }: { rows: PostureEntry[]; where: Where; onOpen: (f: PostureEntry) => void }) {
  const releaseName = (id?: string) => releaseLabel(where, id);
  return (
    <table className="w-full min-w-[980px] text-left">
      <thead className="border-y border-line text-xs text-ink-2">
        <tr>
          <th className="py-2 pr-3 pl-4 font-medium">CVE</th>
          <th className="py-2 pr-3 font-medium">Release</th>
          <th className="py-2 pr-3 font-medium" title="The source's own CVSS rating">
            Original severity
          </th>
          <th className="py-2 pr-3 font-medium" title="Themis's CVSS score after the assessment">
            Expert severity
          </th>
          <th className="py-2 pr-3 font-medium">Decision</th>
          <th className="py-2 pr-3 font-medium">Package</th>
          <th className="py-2 pr-3 font-medium">Installed</th>
          <th className="py-2 pr-3 font-medium">Fixed version</th>
          <th className="py-2 pr-3 font-medium">Next SLA</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((f) => (
          <tr
            key={`${f.release_id}/${f.finding_id ?? f.cve}`}
            className="cursor-pointer border-b border-line hover:bg-hover"
            onClick={() => onOpen(f)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && e.target === e.currentTarget) onOpen(f);
            }}
            tabIndex={0}
            title={priorityTitle(f)}
            aria-label={`${f.cve}, ${releaseName(f.release_id)}, ${packageSummary(f.components).name}`}
          >
            <td className="py-2 pr-3 pl-4 font-mono text-xs font-medium">
              {f.cve}
              <span className="ml-1.5 font-sans">
                <BandBadge band={f.band} />
              </span>
            </td>
            <td className="py-2 pr-3 text-xs">
              <a className="hover:underline" href={releaseHash(f.release_id ?? "", where[f.release_id ?? ""]?.version)} onClick={(e) => e.stopPropagation()}>
                {releaseName(f.release_id)}
              </a>
            </td>
            <td className="py-2 pr-3">
              <OriginalSeverity entry={f} />
            </td>
            <td className="py-2 pr-3">
              <ExpertSeverity entry={f} />
            </td>
            <td className="py-2 pr-3">
              <StanceBadge stance={f.stance} decided={f.has_position} cleared={allCarriersCleared(f)} />
            </td>
            <td className="py-2 pr-3">
              <PackageCell components={f.components} />
            </td>
            <td className="py-2 pr-3">
              <InstalledCell components={f.components} />
            </td>
            <td className="py-2 pr-3">
              <FixCell entry={f} />
            </td>
            <td className="py-2 pr-3">
              <SlaCell sla={f.sla} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
