import { beforeEach, describe, expect, it } from "vitest";
import { NO_GROUP, groupByString, groupOf, groupProjects, loadGroupBy, parseGroupBy, saveGroupBy, shortName, tagKeys } from "./groups";

const byName = { kind: "name" } as const;
const byTag = { kind: "tag", key: "customer" } as const;

describe("project groups", () => {
  beforeEach(() => window.localStorage.clear());

  it("reads and writes the group-by choice", () => {
    expect(parseGroupBy("name")).toEqual(byName);
    expect(parseGroupBy("tag:customer")).toEqual(byTag);
    expect(parseGroupBy("tag:")).toEqual({ kind: "flat" });
    expect(parseGroupBy(null)).toEqual({ kind: "flat" });
    expect(groupByString(byTag)).toBe("tag:customer");
    expect(groupByString({ kind: "flat" })).toBe("flat");
    expect(loadGroupBy()).toEqual({ kind: "flat" });
    saveGroupBy(byTag);
    expect(loadGroupBy()).toEqual(byTag);
  });

  it("groups by the name before the first slash", () => {
    expect(groupOf({ name: "group-a/project-a" }, byName)).toBe("group-a");
    expect(groupOf({ name: "group-a/sub/project-a" }, byName)).toBe("group-a");
    expect(groupOf({ name: "project-a" }, byName)).toBe(NO_GROUP);
    expect(groupOf({ name: "/project-a" }, byName)).toBe(NO_GROUP);
    expect(groupOf({ name: "project-a" }, { kind: "flat" })).toBe(NO_GROUP);
    expect(shortName({ name: "group-a/sub/project-a" }, byName)).toBe("sub/project-a");
    expect(shortName({ name: "project-a" }, byName)).toBe("project-a");
    expect(shortName({ name: "group-a/project-a" }, byTag)).toBe("group-a/project-a");
  });

  it("groups by a tag key's value", () => {
    expect(groupOf({ tags: ["team:sec", "customer:b", "customer:a"] }, byTag)).toBe("a");
    expect(groupOf({ tags: ["customer:"] }, byTag)).toBe(NO_GROUP);
    expect(groupOf({}, byTag)).toBe(NO_GROUP);
  });

  it("sorts groups and projects, with no group last", () => {
    const groups = groupProjects([{ name: "solo" }, { name: "group-b/x" }, { name: "group-a/z" }, { name: "group-a/y" }], byName);
    expect(groups.map((g) => g.name)).toEqual(["group-a", "group-b", NO_GROUP]);
    expect(groups[0]?.projects.map((p) => p.name)).toEqual(["group-a/y", "group-a/z"]);
    expect(groupProjects([{ name: "a/x" }, { name: "solo" }, { name: "b/x" }], byName).map((g) => g.name)).toEqual(["a", "b", NO_GROUP]);
  });

  it("lists the tag keys the projects carry", () => {
    expect(tagKeys([{ tags: ["team:sec", "customer:a", "loose", ":x", "y:"] }, { tags: ["customer:b"] }, {}])).toEqual(["customer", "team"]);
  });
});
