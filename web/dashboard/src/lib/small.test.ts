import { describe, expect, it } from "vitest";
import { applyTheme, isTheme, loadTheme } from "./theme";
import { classicHref, decideHash, groupHash, parseHash, releaseHash, riskHash, scanHash, severityRiskHash } from "./router";
import { asArray, initials } from "./utils";
import { bandSlices } from "@/components/bands";

describe("theme", () => {
  it("defaults to Enterprise and ignores unknown names", () => {
    expect(loadTheme()).toBe("enterprise");
    localStorage.setItem("themis-theme", "retired");
    expect(loadTheme()).toBe("enterprise");
  });

  it("applies and remembers a shade", () => {
    applyTheme("ops-night");
    expect(document.documentElement.dataset.theme).toBe("ops-night");
    expect(loadTheme()).toBe("ops-night");
    expect(isTheme("midnight")).toBe(true);
    expect(isTheme("dark")).toBe(false);
  });

  it("still applies when storage is blocked", () => {
    const proto = Object.getPrototypeOf(localStorage) as Storage;
    const set = proto.setItem;
    const get = proto.getItem;
    proto.setItem = () => {
      throw new Error("blocked");
    };
    proto.getItem = () => {
      throw new Error("blocked");
    };
    try {
      applyTheme("midnight");
      expect(document.documentElement.dataset.theme).toBe("midnight");
      expect(loadTheme()).toBe("enterprise");
    } finally {
      proto.setItem = set;
      proto.getItem = get;
    }
  });
});

describe("router", () => {
  it("keeps today's hash shapes", () => {
    expect(parseHash("")).toEqual({ view: "overview" });
    expect(parseHash("#/")).toEqual({ view: "overview" });
    expect(parseHash("#/estate")).toEqual({ view: "estate" });
    expect(parseHash("#/risk?band=high%2B")).toEqual({ view: "risk", band: "high+", severity: "" });
    expect(parseHash("#/risk?sev=critical")).toEqual({ view: "risk", band: "", severity: "critical" });
    expect(parseHash("#/risk")).toEqual({ view: "risk", band: "", severity: "" });
    expect(riskHash("high+")).toBe("#/risk?band=high%2B");
    expect(severityRiskHash("critical")).toBe("#/risk?sev=critical");
    expect(groupHash("p1", "tag:customer", "group a", "high")).toBe("#/group?product=p1&by=tag%3Acustomer&g=group+a&sev=high");
    expect(parseHash(groupHash("p1", "tag:customer", "group a", "high"))).toEqual({ view: "group", product: "p1", by: "tag:customer", group: "group a", severity: "high" });
    expect(parseHash("#/group")).toEqual({ view: "group", product: "", by: "", group: "", severity: "" });
    expect(parseHash("#/release/r1?v=1.0")).toEqual({ view: "release", id: "r1", version: "1.0" });
    expect(parseHash("#/release/r%2F1")).toEqual({ view: "release", id: "r/1", version: "" });
    expect(parseHash("#/watches")).toEqual({ view: "watches" });
    expect(parseHash("#/watches/w%201")).toEqual({ view: "watch", id: "w 1" });
    expect(parseHash("#/psirt/cases")).toEqual({ view: "psirt-cases" });
    expect(parseHash("#/psirt/cases/c%201")).toEqual({ view: "psirt-case", id: "c 1" });
    expect(parseHash("#/reports")).toEqual({ view: "reports" });
    expect(parseHash("#/psirt-aliases")).toEqual({ view: "psirt-aliases" });
    expect(parseHash("#/feeds")).toEqual({ view: "feeds" });
    expect(parseHash("#/ai-health")).toEqual({ view: "ai-health" });
    expect(parseHash("#/admin")).toEqual({ view: "admin" });
    expect(parseHash("#/elsewhere")).toEqual({ view: "classic", hash: "#/elsewhere" });
    expect(parseHash("#/decide/f1?rel=r1&v=1.0")).toEqual({ view: "decide", findingId: "f1", releaseId: "r1", version: "1.0" });
    expect(parseHash("#/decide/f1")).toEqual({ view: "decide", findingId: "f1", releaseId: "", version: "" });
    expect(parseHash("#/sbom")).toEqual({ view: "sbom" });
    expect(parseHash("#/compare")).toEqual({ view: "compare" });
    expect(parseHash("#/new")).toEqual({ view: "new" });
    expect(parseHash("#/cve/CVE-2026-1")).toEqual({ view: "cve", cve: "CVE-2026-1" });
    expect(parseHash("#/scan/e1?rel=r1&v=1.0")).toEqual({ view: "scan", evidenceId: "e1", releaseId: "r1", version: "1.0" });
    expect(parseHash("#/scan/e1")).toEqual({ view: "scan", evidenceId: "e1", releaseId: "", version: "" });
    expect(scanHash("e1", "r1", "1.0")).toBe("#/scan/e1?rel=r1&v=1.0");
  });

  it("builds release links", () => {
    expect(releaseHash("r1", "1.0 beta")).toBe("#/release/r1?v=1.0%20beta");
    expect(releaseHash("r1")).toBe("#/release/r1");
    expect(decideHash("f 1", "r1", "1.0")).toBe("#/decide/f%201?rel=r1&v=1.0");
    expect(decideHash("f1", "r1")).toBe("#/decide/f1?rel=r1");
  });

  it("builds classic GUI links", () => {
    expect(classicHref("#/sbom")).toBe("/old/#/sbom");
    expect(classicHref("/feeds")).toBe("/old/#/feeds");
  });
});

describe("utils", () => {
  it("makes initials", () => {
    expect(initials("jane.doe")).toBe("JD");
    expect(initials("operator")).toBe("O");
    expect(initials("")).toBe("·");
  });

  it("reads lists and envelopes", () => {
    expect(asArray([1])).toEqual([1]);
    expect(asArray({ items: [2] })).toEqual([2]);
    expect(asArray({ entries: [3] })).toEqual([3]);
    expect(asArray(null)).toEqual([]);
    expect(asArray({})).toEqual([]);
  });
});

describe("bands", () => {
  it("counts in fixed order and keeps unbanded", () => {
    const s = bandSlices(["high", "critical", "high", undefined, "weird"]);
    expect(s.map((x) => [x.id, x.n])).toEqual([
      ["critical", 1],
      ["high", 2],
      ["unbanded", 2],
    ]);
  });
});
