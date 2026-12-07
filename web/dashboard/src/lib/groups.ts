// Project groups on the Estate page (EDR-GUI-02 D17). A product's projects are listed flat by
// default; the owner can instead fold them into groups, either by the part of the name before
// the first "/" (group-a/project-a → group-a) or by the value of one tag key on the project
// (customer:a → a). A group is a VIEW: nothing is stored, no project changes, and a project that
// does not fit any group stays visible under "no group".

export type GroupBy = { kind: "flat" } | { kind: "name" } | { kind: "tag"; key: string };

export const NO_GROUP = "(no group)";

/** "flat", "name" or "tag:<key>": the form a GroupBy takes in a URL and in local storage. */
export function parseGroupBy(s: string | null | undefined): GroupBy {
  if (s === "name") return { kind: "name" };
  if (s?.startsWith("tag:") && s.length > 4) return { kind: "tag", key: s.slice(4) };
  return { kind: "flat" };
}

export function groupByString(by: GroupBy): string {
  return by.kind === "tag" ? `tag:${by.key}` : by.kind;
}

type Named = { name?: string; tags?: string[] };

/** The group a project falls in, or NO_GROUP. */
export function groupOf(p: Named, by: GroupBy): string {
  if (by.kind === "name") {
    const name = p.name ?? "";
    const i = name.indexOf("/");
    const head = i > 0 ? name.slice(0, i).trim() : "";
    return head || NO_GROUP;
  }
  if (by.kind === "tag") {
    const prefix = `${by.key}:`;
    const values = (p.tags ?? [])
      .filter((t) => t.startsWith(prefix) && t.length > prefix.length)
      .map((t) => t.slice(prefix.length))
      .sort();
    return values[0] ?? NO_GROUP;
  }
  return NO_GROUP;
}

/** The name to show inside a group: by name, the group's prefix is already the heading. */
export function shortName(p: Named, by: GroupBy): string {
  const name = p.name ?? "";
  if (by.kind !== "name") return name;
  const g = groupOf(p, by);
  return g === NO_GROUP ? name : name.slice(name.indexOf("/") + 1);
}

export type Group<T> = { name: string; projects: T[] };

/** The projects folded into groups, groups by name, projects by name, NO_GROUP last. */
export function groupProjects<T extends Named>(projects: T[], by: GroupBy): Group<T>[] {
  const out = new Map<string, T[]>();
  for (const p of projects) {
    const g = groupOf(p, by);
    out.set(g, [...(out.get(g) ?? []), p]);
  }
  return [...out.entries()]
    .map(([name, list]) => ({ name, projects: [...list].sort((a, b) => (a.name ?? "").localeCompare(b.name ?? "")) }))
    .sort((a, b) => (a.name === NO_GROUP ? 1 : b.name === NO_GROUP ? -1 : a.name.localeCompare(b.name)));
}

/** The tag keys ("customer" of "customer:a") the projects carry, for the group-by picker. */
export function tagKeys(projects: Named[]): string[] {
  const keys = new Set<string>();
  for (const p of projects)
    for (const t of p.tags ?? []) {
      const i = t.indexOf(":");
      if (i > 0 && i < t.length - 1) keys.add(t.slice(0, i));
    }
  return [...keys].sort();
}

const STORE = "themis.estate.groupBy";

export function loadGroupBy(): GroupBy {
  try {
    return parseGroupBy(window.localStorage.getItem(STORE));
  } catch {
    return { kind: "flat" };
  }
}

export function saveGroupBy(by: GroupBy) {
  try {
    window.localStorage.setItem(STORE, groupByString(by));
  } catch {
    // A browser that refuses storage just forgets the choice.
  }
}
