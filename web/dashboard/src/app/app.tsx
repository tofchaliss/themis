import { lazy, Suspense, useEffect, useState } from "react";
import { Rail } from "./rail";
import { TopBar, type Crumb } from "./topbar";
import { applyTheme, loadTheme, type ThemeId } from "@/lib/theme";
import { classicHref, releaseHash, useRoute, type Route } from "@/lib/router";
import { useAdminStatus, useWhoAmI } from "@/lib/queries";
import { Loading } from "@/components/states";
import { SETTINGS_VIEWS, SettingsNav } from "@/routes/settings";

// EDR-GUI-02 D8: one lazy chunk per screen; the first load carries the shell and the screen opened.
const Overview = lazy(() => import("@/routes/overview").then((m) => ({ default: m.Overview })));
const Risk = lazy(() => import("@/routes/risk").then((m) => ({ default: m.Risk })));
const Estate = lazy(() => import("@/routes/estate").then((m) => ({ default: m.Estate })));
const Decide = lazy(() => import("@/routes/decide").then((m) => ({ default: m.Decide })));
const Sbom = lazy(() => import("@/routes/sbom").then((m) => ({ default: m.Sbom })));
const Compare = lazy(() => import("@/routes/compare").then((m) => ({ default: m.Compare })));
const WhatsNew = lazy(() => import("@/routes/whats-new").then((m) => ({ default: m.WhatsNew })));
const Cve = lazy(() => import("@/routes/cve").then((m) => ({ default: m.Cve })));
const Reports = lazy(() => import("@/routes/reports").then((m) => ({ default: m.Reports })));
const Feeds = lazy(() => import("@/routes/feeds").then((m) => ({ default: m.Feeds })));
const AIHealth = lazy(() => import("@/routes/ai-health").then((m) => ({ default: m.AIHealth })));
const Admin = lazy(() => import("@/routes/admin").then((m) => ({ default: m.Admin })));
const Watches = lazy(() => import("@/routes/watches").then((m) => ({ default: m.Watches })));
const WatchView = lazy(() => import("@/routes/watches").then((m) => ({ default: m.WatchView })));
const PSIRTCases = lazy(() => import("@/routes/psirt-cases").then((m) => ({ default: m.PSIRTCases })));
const PSIRTCaseView = lazy(() => import("@/routes/psirt-case").then((m) => ({ default: m.PSIRTCaseView })));
const PSIRTAliases = lazy(() => import("@/routes/psirt-aliases").then((m) => ({ default: m.PSIRTAliases })));
const RebuildPolicies = lazy(() => import("@/routes/rebuild-policy").then((m) => ({ default: m.RebuildPolicies })));
const Scan = lazy(() => import("@/routes/scan").then((m) => ({ default: m.Scan })));
const GroupRisk = lazy(() => import("@/routes/group").then((m) => ({ default: m.GroupRisk })));
const Release = lazy(() => import("@/routes/release").then((m) => ({ default: m.Release })));
const Settings = lazy(() => import("@/routes/settings").then((m) => ({ default: m.Settings })));
const Guide = lazy(() => import("@/routes/help").then((m) => ({ default: m.Guide })));
const Faq = lazy(() => import("@/routes/help").then((m) => ({ default: m.Faq })));

const CRUMBS: Record<string, Crumb[]> = {
  overview: [{ label: "Overview" }],
  estate: [{ label: "Overview", href: "#/" }, { label: "Estate" }],
  risk: [{ label: "Overview", href: "#/" }, { label: "Estate risk" }],
  group: [{ label: "Overview", href: "#/" }, { label: "Estate", href: "#/estate" }, { label: "Project group" }],
  sbom: [{ label: "Overview", href: "#/" }, { label: "SBOM manager" }],
  compare: [{ label: "Overview", href: "#/" }, { label: "Compare releases" }],
  new: [{ label: "Overview", href: "#/" }, { label: "What's new" }],
  reports: [{ label: "Overview", href: "#/" }, { label: "Reports" }],
  settings: [{ label: "Settings" }],
  feeds: [{ label: "Settings", href: "#/settings" }, { label: "Feeds" }],
  "ai-health": [{ label: "Settings", href: "#/settings" }, { label: "AI health" }],
  admin: [{ label: "Settings", href: "#/settings" }, { label: "Admin" }],
  "rebuild-policy": [{ label: "Settings", href: "#/settings" }, { label: "Rebuild policy" }],
  "psirt-aliases": [{ label: "Settings", href: "#/settings" }, { label: "PSIRT aliases" }],
  guide: [{ label: "Help" }, { label: "User guide" }],
  faq: [{ label: "Help" }, { label: "FAQ" }],
  watches: [{ label: "Overview", href: "#/" }, { label: "Watches" }],
  watch: [{ label: "Overview", href: "#/" }, { label: "Watches", href: "#/watches" }, { label: "Watch" }],
  "psirt-cases": [{ label: "Overview", href: "#/" }, { label: "PSIRT cases" }],
  "psirt-case": [{ label: "Overview", href: "#/" }, { label: "PSIRT cases", href: "#/psirt/cases" }, { label: "Case" }],
};

function crumbsFor(route: Route): Crumb[] {
  if (route.view === "release")
    return [{ label: "Overview", href: "#/" }, { label: "Estate", href: "#/estate" }, { label: route.version ? `Release v${route.version}` : "Release" }];
  if (route.view === "decide")
    return [
      { label: "Overview", href: "#/" },
      { label: "Estate", href: "#/estate" },
      ...(route.releaseId ? [{ label: route.version ? `Release v${route.version}` : "Release", href: releaseHash(route.releaseId, route.version) }] : []),
      { label: "Decide" },
    ];
  if (route.view === "cve") return [{ label: "Overview", href: "#/" }, { label: "What's new", href: "#/new" }, { label: route.cve }];
  if (route.view === "scan")
    return [
      { label: "Overview", href: "#/" },
      { label: "Estate", href: "#/estate" },
      { label: route.version ? `Release v${route.version}` : "Release", href: releaseHash(route.releaseId, route.version) },
      { label: "Scan report" },
    ];
  return CRUMBS[route.view] ?? [];
}

function railFor(route: Route): string {
  if (route.view === "release" || route.view === "decide" || route.view === "scan") return "estate";
  if (route.view === "cve") return "new";
  if (route.view === "risk") return "overview";
  if (route.view === "group") return "estate";
  if (route.view === "watch") return "watches";
  if (route.view === "psirt-case") return "psirt-cases";
  if ((SETTINGS_VIEWS as readonly string[]).includes(route.view)) return "settings";
  return route.view;
}

/** A screen not built here yet: hand the route to the classic GUI (EDR-GUI-02 D11). */
function Classic({ hash }: { hash: string }) {
  useEffect(() => {
    window.location.replace(classicHref(hash));
  }, [hash]);
  return <p className="p-4 text-ink-2">Opening this screen in the old GUI…</p>;
}

export function App() {
  const route = useRoute();
  const [theme, setTheme] = useState<ThemeId>(loadTheme);
  const who = useWhoAmI();
  const admin = useAdminStatus();

  useEffect(() => applyTheme(theme), [theme]);

  const isAdmin = !!who.data?.scopes?.includes("admin");
  const status = admin.data && !("forbidden" in admin.data) ? admin.data : null;
  const authOff = status?.auth_enabled === false;

  return (
    // The page scrolls inside <main>; the rail and the top bar stay on screen, so the Settings
    // gear at the bottom of the rail is always visible (fc, 2026-12-08). <main> is `relative` so
    // an absolutely placed element inside it (every `sr-only` label) is placed in main's scroll
    // box: without it such a label far down a long page made the whole document taller, the
    // browser scrolled the document to it, and the shell slid up over a grey band (2026-12-09).
    <div className="grid h-dvh grid-cols-[72px_1fr] grid-rows-[minmax(0,1fr)] overflow-hidden">
      <Rail active={railFor(route)} />
      <div className="flex min-h-0 min-w-0 flex-col">
        <TopBar
          crumbs={crumbsFor(route)}
          who={who.data}
          theme={theme}
          onTheme={setTheme}
          defaultPassword={isAdmin && !!status?.auth_enabled && !!status?.is_default_password}
        />
        <main className="relative min-h-0 flex-1 overflow-auto px-[22px] py-5" tabIndex={-1}>
          {(SETTINGS_VIEWS as readonly string[]).includes(route.view) && <SettingsNav active={route.view} showAdmin={isAdmin || authOff} />}
          <Suspense fallback={<Loading what="screen" />}>
            {route.view === "settings" && <Settings />}
            {route.view === "guide" && <Guide />}
            {route.view === "faq" && <Faq />}
            {route.view === "overview" && <Overview />}
            {route.view === "estate" && <Estate />}
            {route.view === "risk" && <Risk band={route.band} severity={route.severity} />}
            {route.view === "group" && <GroupRisk product={route.product} by={route.by} group={route.group} severity={route.severity} />}
            {route.view === "decide" && <Decide key={route.findingId} findingId={route.findingId} releaseId={route.releaseId} version={route.version} />}
            {route.view === "release" && <Release key={route.id} id={route.id} version={route.version} />}
            {route.view === "sbom" && <Sbom />}
            {route.view === "compare" && <Compare />}
            {route.view === "new" && <WhatsNew />}
            {route.view === "reports" && <Reports />}
            {route.view === "feeds" && <Feeds />}
            {route.view === "ai-health" && <AIHealth />}
            {route.view === "admin" && <Admin />}
            {route.view === "watches" && <Watches />}
            {route.view === "rebuild-policy" && <RebuildPolicies />}
            {route.view === "psirt-aliases" && <PSIRTAliases />}
            {route.view === "watch" && <WatchView key={route.id} id={route.id} />}
            {route.view === "psirt-cases" && <PSIRTCases />}
            {route.view === "psirt-case" && <PSIRTCaseView key={route.id} id={route.id} />}
            {route.view === "cve" && <Cve key={route.cve} cve={route.cve} />}
            {route.view === "scan" && <Scan key={route.evidenceId} evidenceId={route.evidenceId} releaseId={route.releaseId} version={route.version} />}
            {route.view === "classic" && <Classic hash={route.hash} />}
          </Suspense>
        </main>
      </div>
    </div>
  );
}
