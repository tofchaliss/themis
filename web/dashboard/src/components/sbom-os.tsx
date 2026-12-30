import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { apiGet } from "@/lib/api";
import { useEvidence } from "@/lib/queries";
import { couldBeUbi, sameButUbi, sbomOsLabel } from "@/lib/sbom-os";

async function readLabel(id: string) {
  const doc = await apiGet<{ document: string }>("evidence", `/evidence/${encodeURIComponent(id)}/document`);
  if (!doc) throw new Error("the SBOM document is not there");
  return sbomOsLabel(doc.document);
}

/** The OS the release's newest SBOM in force was made from (owner ask 2026-12-29). A stored
 * document never changes, so it is read once per session and only the answer is kept. When it
 * reads as plain Red Hat, up to two older SBOMs in force are asked whether the image is UBI. */
export function SbomOsLine({ releaseId }: { releaseId: string }) {
  const ev = useEvidence(releaseId);
  const ids = (ev.data ?? [])
    .filter((e) => e.kind === "sbom" && !e.withdrawn_at)
    .sort((a, b) => (b.filed_at ?? "").localeCompare(a.filed_at ?? ""))
    .map((e) => e.id ?? "")
    .slice(0, 3);
  const id = ids[0] ?? "";
  const os = useQuery({
    queryKey: ["sbom-os", ...ids],
    enabled: !!id,
    staleTime: Infinity,
    queryFn: async () => {
      const label = await readLabel(id);
      if (!couldBeUbi(label.text)) return label;
      for (const older of ids.slice(1)) {
        const other = await readLabel(older).catch(() => null);
        if (other && sameButUbi(label.text, other.text)) return other;
      }
      return label;
    },
  });
  if (!id) return null;
  if (os.isPending) return <Skeleton className="h-5 w-40" />;
  const text = os.isError ? "could not be read" : os.data.text;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-ink-2">
      SBOM made from
      <Badge tone={os.data?.found ? "accent" : undefined} title={`Read from SBOM ${id}. An image built on UBI reads as Red Hat Enterprise Linux when no SBOM of the release mentions UBI.`}>
        {text}
      </Badge>
    </span>
  );
}
