import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { apiGet } from "@/lib/api";
import { useEvidence } from "@/lib/queries";
import { sbomOs } from "@/lib/sbom-os";

/** The OS the release's newest SBOM in force was made from (owner ask 2026-12-29). A stored
 * document never changes, so it is read once per session and only the answer is kept. */
export function SbomOsLine({ releaseId }: { releaseId: string }) {
  const ev = useEvidence(releaseId);
  const sbom = (ev.data ?? [])
    .filter((e) => e.kind === "sbom" && !e.withdrawn_at)
    .sort((a, b) => (b.filed_at ?? "").localeCompare(a.filed_at ?? ""))[0];
  const id = sbom?.id ?? "";
  const os = useQuery({
    queryKey: ["sbom-os", id],
    enabled: !!id,
    staleTime: Infinity,
    queryFn: async () => {
      const doc = await apiGet<{ document: string }>("evidence", `/evidence/${encodeURIComponent(id)}/document`);
      if (!doc) throw new Error("the SBOM document is not there");
      return sbomOs(doc.document);
    },
  });
  if (!id) return null;
  if (os.isPending) return <Skeleton className="h-5 w-40" />;
  const text = os.isError ? "could not be read" : os.data ? `${os.data.name} ${os.data.version}`.trim() : "not stated in the SBOM";
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-ink-2">
      SBOM made from
      <Badge tone={os.data ? "accent" : undefined} title={`Read from SBOM ${id}. An image built on UBI reads as Red Hat Enterprise Linux when its SBOM does not mention UBI.`}>
        {text}
      </Badge>
    </span>
  );
}
