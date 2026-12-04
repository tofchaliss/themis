// The state of a PSIRT case as a badge. Colour never carries alone: the state is the label.
import { Badge } from "@/components/ui/badge";
import { words } from "@/lib/psirt-cases";

export function CaseStateBadge({ state }: { state: string }) {
  const tone = state === "closed" ? "neutral" : state === "remediation_coordination" ? "elevated" : state === "intake" ? "warn" : "accent";
  return <Badge tone={tone}>{words(state)}</Badge>;
}
