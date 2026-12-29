// EDR-GUI-02 D4: hash routes with today's shapes, so links already sent by the webhook,
// Teams and mail routes keep working once this GUI becomes the default.
import { useSyncExternalStore } from "react";

export type Route =
  | { view: "overview" }
  | { view: "estate" }
  | { view: "risk"; band: string; severity: string }
  | { view: "group"; product: string; by: string; group: string; severity: string }
  | { view: "release"; id: string; version: string }
  | { view: "decide"; findingId: string; releaseId: string; version: string }
  | { view: "sbom" }
  | { view: "compare" }
  | { view: "new" }
  | { view: "cve"; cve: string }
  | { view: "reports" }
  | { view: "feeds" }
  | { view: "ai-health" }
  | { view: "admin" }
  | { view: "watches" }
  | { view: "rebuild-policy" }
  | { view: "psirt-aliases" }
  | { view: "settings" }
  | { view: "guide" }
  | { view: "faq" }
  | { view: "watch"; id: string }
  | { view: "psirt-cases" }
  | { view: "psirt-case"; id: string }
  | { view: "scan"; evidenceId: string; releaseId: string; version: string }
  | { view: "classic"; hash: string };

/** Screens built in this GUI so far. Everything else opens in the classic GUI (D11). */
export function parseHash(hash: string): Route {
  const h = hash.replace(/^#/, "") || "/";
  const path = h.split("?")[0] ?? "/";
  if (path === "/" || path === "") return { view: "overview" };
  if (path === "/estate") return { view: "estate" };
  if (path === "/risk") {
    const q = new URLSearchParams(h.split("?")[1] ?? "");
    return { view: "risk", band: q.get("band") ?? "", severity: q.get("sev") ?? "" };
  }
  if (path === "/group") {
    const q = new URLSearchParams(h.split("?")[1] ?? "");
    return { view: "group", product: q.get("product") ?? "", by: q.get("by") ?? "", group: q.get("g") ?? "", severity: q.get("sev") ?? "" };
  }
  if (path === "/sbom") return { view: "sbom" };
  if (path === "/compare") return { view: "compare" };
  if (path === "/new") return { view: "new" };
  if (path === "/reports") return { view: "reports" };
  if (path === "/feeds") return { view: "feeds" };
  if (path === "/ai-health") return { view: "ai-health" };
  if (path === "/admin") return { view: "admin" };
  if (path === "/watches") return { view: "watches" };
  if (path === "/rebuild-policy") return { view: "rebuild-policy" };
  if (path === "/psirt-aliases") return { view: "psirt-aliases" };
  if (path === "/settings") return { view: "settings" };
  if (path === "/guide") return { view: "guide" };
  if (path === "/faq") return { view: "faq" };
  if (path === "/psirt/cases") return { view: "psirt-cases" };
  const psirtCase = /^\/psirt\/cases\/([^/]+)$/.exec(path);
  if (psirtCase?.[1]) return { view: "psirt-case", id: decodeURIComponent(psirtCase[1]) };
  const watch = /^\/watches\/([^/]+)$/.exec(path);
  if (watch?.[1]) return { view: "watch", id: decodeURIComponent(watch[1]) };
  const cve = /^\/cve\/([^/]+)$/.exec(path);
  if (cve?.[1]) return { view: "cve", cve: decodeURIComponent(cve[1]) };
  const scan = /^\/scan\/([^/]+)$/.exec(path);
  if (scan?.[1]) {
    const q = new URLSearchParams(h.split("?")[1] ?? "");
    return { view: "scan", evidenceId: decodeURIComponent(scan[1]), releaseId: q.get("rel") ?? "", version: q.get("v") ?? "" };
  }
  const dec = /^\/decide\/([^/]+)$/.exec(path);
  if (dec?.[1]) {
    const q = new URLSearchParams(h.split("?")[1] ?? "");
    return { view: "decide", findingId: decodeURIComponent(dec[1]), releaseId: q.get("rel") ?? "", version: q.get("v") ?? "" };
  }
  const rel = /^\/release\/([^/]+)$/.exec(path);
  if (rel?.[1]) {
    const q = new URLSearchParams(h.split("?")[1] ?? "");
    return { view: "release", id: decodeURIComponent(rel[1]), version: q.get("v") ?? "" };
  }
  return { view: "classic", hash: `#${h}` };
}

/** The classic GUI's URL for a hash route that is not built here yet. */
export function classicHref(hash: string): string {
  return `/old/${hash.startsWith("#") ? hash : `#${hash}`}`;
}

function subscribe(cb: () => void) {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
}

export function useHash(): string {
  return useSyncExternalStore(subscribe, () => window.location.hash);
}

export function useRoute(): Route {
  return parseHash(useHash());
}

/** The hash of a release's posture (today's shape, so sent links keep working). */
export function releaseHash(id: string, version?: string): string {
  return `#/release/${encodeURIComponent(id)}${version ? `?v=${encodeURIComponent(version)}` : ""}`;
}

/** Every finding of one exploitability band across the estate (the Overview's chart links here). */
export function riskHash(band: string): string {
  return `#/risk?band=${encodeURIComponent(band)}`;
}

/** Every finding of one severity across the estate (the Overview's severity chart links here). */
export function severityRiskHash(severity: string): string {
  return `#/risk?sev=${encodeURIComponent(severity)}`;
}

/** One project group's findings at one severity (EDR-GUI-02 D17; the Estate group pies link here). */
export function groupHash(product: string, by: string, group: string, severity: string): string {
  return `#/group?${new URLSearchParams({ product, by, g: group, sev: severity }).toString()}`;
}

/** The decision page for one Finding (EDR-GUI-02 D14), remembering the release to return to. */
export function decideHash(findingId: string, releaseId: string, version?: string): string {
  const q = new URLSearchParams({ rel: releaseId, ...(version ? { v: version } : {}) });
  return `#/decide/${encodeURIComponent(findingId)}?${q.toString()}`;
}

/** One scanner report, joined to its release (today's shape: #/scan/<id>?rel=&v=). */
export function scanHash(evidenceId: string, releaseId: string, version?: string): string {
  const q = new URLSearchParams({ rel: releaseId, v: version ?? "" });
  return `#/scan/${encodeURIComponent(evidenceId)}?${q.toString()}`;
}
