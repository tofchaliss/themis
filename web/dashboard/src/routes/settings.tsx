// Settings (GUI clean-up 2026-12-08): one place for what sets Themis up rather than what it
// shows. The General page states the running build; Feeds, AI health, Rebuild policy and Admin are the
// screens they always were, reached from the tabs at the top of every Settings page.
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { when } from "@/components/when";
import type { BuildInfo } from "@/lib/api";
import { useWhoAmI } from "@/lib/queries";
import { cn } from "@/lib/utils";

export const SETTINGS_VIEWS = ["settings", "feeds", "ai-health", "rebuild-policy", "psirt-aliases", "admin"] as const;

const TABS: { id: (typeof SETTINGS_VIEWS)[number]; label: string; hash: string; adminOnly?: boolean }[] = [
  { id: "settings", label: "General", hash: "#/settings" },
  { id: "feeds", label: "Feeds", hash: "#/feeds" },
  { id: "ai-health", label: "AI health", hash: "#/ai-health" },
  { id: "rebuild-policy", label: "Rebuild policy", hash: "#/rebuild-policy" },
  { id: "psirt-aliases", label: "PSIRT aliases", hash: "#/psirt-aliases", adminOnly: true },
  { id: "admin", label: "Admin", hash: "#/admin", adminOnly: true },
];

/** The tabs on top of every Settings page. Admin shows only to an admin (or when auth is off). */
export function SettingsNav({ active, showAdmin }: { active: string; showAdmin: boolean }) {
  return (
    <nav aria-label="Settings" className="mb-4 flex gap-1 border-b border-line">
      {TABS.filter((t) => !t.adminOnly || showAdmin).map((t) => (
        <a
          key={t.id}
          href={t.hash}
          aria-current={active === t.id ? "page" : undefined}
          className={cn(
            "-mb-px border-b-2 border-transparent px-3 py-2 text-sm text-ink-2 hover:text-ink",
            active === t.id && "border-accent font-semibold text-ink",
          )}
        >
          {t.label}
        </a>
      ))}
    </nav>
  );
}

/** "v0.5.1 · commit a577127 · 7 Dec 2026", or what is known of it. */
export function buildLine(b: BuildInfo | undefined): string {
  if (!b) return "not stated by this dashboard node";
  const out = [b.version];
  if (b.commit) out.push(`commit ${b.commit}${b.dirty ? " (local changes)" : ""}`);
  if (b.time) out.push(`committed ${when(b.time)}`);
  return out.join(" · ");
}

export function Settings() {
  const who = useWhoAmI();
  return (
    <Card className="max-w-2xl">
      <CardHeader>
        <CardTitle>Running version</CardTitle>
      </CardHeader>
      <CardContent className="pb-4">
        {who.isPending ? (
          <Skeleton className="h-5 w-64" />
        ) : (
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1">
            <dt className="text-ink-2">Dashboard</dt>
            <dd className="font-mono text-[13px]">{buildLine(who.data?.build)}</dd>
          </dl>
        )}
        <p className="mt-3 text-xs text-ink-2">
          This is the build of the dashboard node. The other nodes are built from the same checkout when they are installed together.
        </p>
      </CardContent>
    </Card>
  );
}
