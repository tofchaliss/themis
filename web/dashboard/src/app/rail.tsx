// The left rail: the everyday screens on top, Settings at the bottom. Admin, Rebuild policy and
// Feeds live under Settings (GUI clean-up 2026-12-08); their old links (#/admin, #/feeds,
// #/rebuild-policy) still open the same screens.
import { Boxes, Eye, FolderKanban, GitCompareArrows, LayoutGrid, Network, Settings, Sparkles, ChartColumn } from "lucide-react";
import type { ComponentType } from "react";
import { cn } from "@/lib/utils";

type Item = { id: string; label: string; hash: string; icon: ComponentType<{ className?: string }> };

export const RAIL: Item[] = [
  { id: "overview", label: "Overview", hash: "#/", icon: LayoutGrid },
  { id: "estate", label: "Estate", hash: "#/estate", icon: Network },
  { id: "sbom", label: "SBOM manager", hash: "#/sbom", icon: Boxes },
  { id: "compare", label: "Compare", hash: "#/compare", icon: GitCompareArrows },
  { id: "new", label: "What's new", hash: "#/new", icon: Sparkles },
  { id: "reports", label: "Reports", hash: "#/reports", icon: ChartColumn },
  { id: "watches", label: "Watches", hash: "#/watches", icon: Eye },
  { id: "psirt-cases", label: "PSIRT cases", hash: "#/psirt/cases", icon: FolderKanban },
];

export const SETTINGS_ITEM: Item = { id: "settings", label: "Settings", hash: "#/settings", icon: Settings };

function RailLink({ item, active }: { item: Item; active: string }) {
  const Icon = item.icon;
  return (
    <a
      href={item.hash}
      title={item.label}
      aria-label={item.label}
      aria-current={active === item.id ? "page" : undefined}
      className={cn(
        "grid size-12 place-items-center rounded-xl text-ink-2 hover:bg-hover hover:text-ink",
        active === item.id && "bg-accent-soft text-accent hover:bg-accent-soft hover:text-accent",
      )}
    >
      <Icon className="size-6" />
    </a>
  );
}

export function Rail({ active }: { active: string }) {
  return (
    <nav aria-label="Primary" className="flex h-dvh w-[72px] flex-col items-center gap-1.5 overflow-y-auto border-r border-line bg-rail pt-3 pb-3">
      <span className="mb-3 text-2xl font-bold text-accent" title="Themis">
        Θ
      </span>
      {RAIL.map((i) => (
        <RailLink key={i.id} item={i} active={active} />
      ))}
      <span className="flex-1" />
      <RailLink item={SETTINGS_ITEM} active={active} />
    </nav>
  );
}
