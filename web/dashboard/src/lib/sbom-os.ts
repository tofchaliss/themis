// Which operating system an SBOM was made from (owner ask 2026-12-29), read from the stored
// document alone: the operating-system entry scanners write (CycloneDX and SPDX), else the
// `distro=` most packages carry. UBI is Red Hat's container base image and its packages are
// plain Red Hat builds, so it is named only when the document itself says UBI.

export type SbomOs = { name: string; version: string };

const NAMES: Record<string, string> = {
  redhat: "Red Hat Enterprise Linux",
  rhel: "Red Hat Enterprise Linux",
  "red hat enterprise linux": "Red Hat Enterprise Linux",
  rocky: "Rocky Linux",
  rockylinux: "Rocky Linux",
  "rocky linux": "Rocky Linux",
  alma: "AlmaLinux",
  almalinux: "AlmaLinux",
  alpine: "Alpine Linux",
  "alpine linux": "Alpine Linux",
  debian: "Debian",
  ubuntu: "Ubuntu",
  centos: "CentOS",
  fedora: "Fedora",
  oracle: "Oracle Linux",
  ol: "Oracle Linux",
  amazon: "Amazon Linux",
  amzn: "Amazon Linux",
  wolfi: "Wolfi",
  chainguard: "Chainguard",
};
const RED_HAT = "Red Hat Enterprise Linux";
const UBI = "Red Hat UBI";

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" ? (v as Obj) : {});
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.map(obj) : []);
const str = (v: unknown) => (typeof v === "string" ? v.trim() : "");

function named(name: string, version: string): SbomOs {
  return { name: NAMES[name.toLowerCase()] ?? name, version };
}

/** One package's OS: `distro=rocky-8.10`, or Trivy's apk form `distro=3.20.2`, where the name is
 * the purl's namespace. */
function purlDistro(purl: string): { name: string; version: string } | null {
  const m = /^pkg:(?:rpm|apk|deb)\/(?:([^/]+)\/)?[^?#]*\?(?:[^#]*&)?distro=([^&#]+)/.exec(purl);
  if (!m) return null;
  let distro = m[2] ?? "";
  try {
    distro = decodeURIComponent(distro);
  } catch {
    // A malformed escape is kept as written.
  }
  if (/^\d/.test(distro)) return m[1] ? { name: m[1], version: distro } : null;
  const i = distro.indexOf("-");
  return i > 0 ? { name: distro.slice(0, i), version: distro.slice(i + 1) } : { name: distro, version: "" };
}

function mostCommonDistro(purls: string[]): SbomOs | null {
  const seen = new Map<string, { n: number; os: SbomOs }>();
  for (const p of purls) {
    const d = purlDistro(p);
    if (!d) continue;
    const os = named(d.name, d.version);
    const key = `${os.name} ${os.version}`;
    const e = seen.get(key);
    if (e) e.n++;
    else seen.set(key, { n: 1, os });
  }
  return [...seen.values()].sort((a, b) => b.n - a.n)[0]?.os ?? null;
}

/** The scanned image is a UBI image, or carries the label an image built on UBI inherits. */
function saysUbi(doc: Obj): boolean {
  const root = obj(obj(doc.metadata).component);
  const image = (s: string) => /(^|\/)ubi\d+(-[a-z]+)?([:@/]|$)/i.test(s);
  if (image(str(root.name)) || image(str(doc.name))) return true;
  const cdx = [...list(root.properties), ...list(obj(doc.metadata).properties)].map((p) => `${str(p.name)}: ${str(p.value)}`);
  // Trivy's SPDX writes the image's labels as text on the image's package:
  // "Labels:com.redhat.component: ubi9-minimal-container".
  const spdx = [doc, ...list(doc.packages)].flatMap((p) => [
    ...(Array.isArray(p.attributionTexts) ? p.attributionTexts.map(str) : []),
    ...list(p.annotations).map((a) => str(a.comment)),
  ]);
  return [...cdx, ...spdx].some((t) => /(^|:)com\.redhat\.component: *ubi\d+/i.test(t));
}

/** The OS of one SBOM document, or null when it does not say. */
export function sbomOs(document: string): SbomOs | null {
  return osOf(parse(document));
}

const NOT_STATED = "not stated in the SBOM";

/** What the page shows. An SBOM without an OS says why, when the document tells: a BusyBox base
 * (no distribution, so nothing names one) or no OS package at all. */
export function sbomOsLabel(document: string): { text: string; found: boolean } {
  const doc = parse(document);
  const os = osOf(doc);
  if (os) return { text: `${os.name} ${os.version}`.trim(), found: true };
  const purls = purlsOf(doc);
  if (purls.some((p) => /^pkg:(rpm|apk|deb)\//.test(p))) return { text: NOT_STATED, found: false };
  const busybox = purls.map((p) => /^pkg:generic\/(?:[^@?#]+\/)?busybox(?:@([^?#]+))?/.exec(p)).find(Boolean);
  if (busybox) return { text: `BusyBox ${busybox[1] ?? ""}`.trim() + " (no Linux distribution)", found: false };
  return { text: purls.length ? "no OS packages in the SBOM" : NOT_STATED, found: false };
}

/** Another SBOM of the same release may name UBI where this one cannot: Syft's SPDX carries no
 * image labels, Trivy's does. Same Red Hat version only. */
export const couldBeUbi = (text: string) => text.startsWith(RED_HAT);
export const sameButUbi = (text: string, other: string) => other === text.replace(RED_HAT, UBI);

function parse(document: string): Obj {
  try {
    return obj(JSON.parse(document));
  } catch {
    return {};
  }
}

const purlsOf = (doc: Obj): string[] =>
  [
    ...list(doc.components).map((c) => str(c.purl)),
    ...list(doc.packages).flatMap((p) => list(p.externalRefs).map((r) => str(r.referenceLocator))),
  ].filter((p) => p.startsWith("pkg:"));

function osOf(doc: Obj): SbomOs | null {
  const components = list(doc.components);
  const packages = list(doc.packages);
  const cdx = [obj(obj(doc.metadata).component), ...components].find((c) => c.type === "operating-system" && str(c.name));
  const spdx = packages.find((p) => p.primaryPackagePurpose === "OPERATING-SYSTEM" && str(p.name));
  const os = cdx
    ? named(str(cdx.name), str(cdx.version))
    : spdx
      ? named(str(spdx.name), str(spdx.versionInfo))
      : mostCommonDistro(purlsOf(doc));
  if (os?.name === RED_HAT && saysUbi(doc)) return { name: UBI, version: os.version };
  return os;
}
