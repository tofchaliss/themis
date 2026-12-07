import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { GroupRisk } from "./group";
import { mockFetch, renderWithQuery, type Routes } from "@/test/helpers";

const estate: Routes = {
  "GET /api/registry/products/p1": [200, { id: "p1", name: "example-product" }],
  "GET /api/registry/products/p1/projects": [
    200,
    [
      { id: "j1", name: "group-a/project-a", tags: ["customer:one"] },
      { id: "j2", name: "group-a/project-b" },
      { id: "j3", name: "group-b/project-a", tags: ["customer:two"] },
    ],
  ],
  "GET /api/registry/projects/j1/releases": [200, [{ id: "r1", project_id: "j1", version: "1.0.0" }]],
  "GET /api/registry/projects/j2/releases": [200, [{ id: "r2", project_id: "j2", version: "2.0.0" }]],
  "GET /api/registry/projects/j3/releases": [200, [{ id: "r3", project_id: "j3", version: "3.0.0" }]],
  "GET /api/governance/releases/r1/posture": [
    200,
    [
      { finding_id: "f1", cve: "CVE-2026-0001", expert_severity: "high", residual_priority: 2, components: [{ name: "openssl" }] },
      { finding_id: "f2", cve: "CVE-2026-0002", expert_severity: "critical", components: [{ name: "zlib" }] },
    ],
  ],
  "GET /api/governance/releases/r2/posture": [
    200,
    [
      { finding_id: "f3", cve: "CVE-2026-0003", expert_severity: "low", owner_severity: { level: "high", score: 7.5, set_by: "o", reason: "r" }, residual_priority: 9 },
      { finding_id: "f5", cve: "CVE-2026-0005" },
    ],
  ],
  "GET /api/governance/releases/r3/posture": [200, [{ finding_id: "f4", cve: "CVE-2026-0004", expert_severity: "high" }]],
};

describe("GroupRisk", () => {
  it("lists the group's findings at the severity, most urgent first, counting the owner-set severity", async () => {
    mockFetch(estate);
    renderWithQuery(<GroupRisk product="p1" by="name" group="group-a" severity="high" />);
    expect(await screen.findByText("2 high findings")).toBeInTheDocument();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows[0]).toHaveAccessibleName(/CVE-2026-0003, group-a\/project-b v2.0.0/);
    expect(rows[1]).toHaveAccessibleName(/CVE-2026-0001, group-a\/project-a v1.0.0/);
    expect(screen.queryByText("CVE-2026-0004")).not.toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Severity" });
    expect(within(nav).getByRole("link", { name: "critical (1)" })).toHaveAttribute("href", "#/group?product=p1&by=name&g=group-a&sev=critical");
    expect(within(nav).getByRole("link", { name: "not assessed (1)" })).toBeInTheDocument();
  });

  it("groups by a tag and lists the not-assessed ones", async () => {
    mockFetch(estate);
    renderWithQuery(<GroupRisk product="p1" by="tag:customer" group="(no group)" severity="unrated" />);
    expect(await screen.findByText("1 not assessed finding")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-0005")).toBeInTheDocument();
    expect(screen.getByText(/projects tagged customer:\(no group\)/)).toBeInTheDocument();
  });

  it("searches, and says when nothing matches or the severity is empty", async () => {
    mockFetch(estate);
    renderWithQuery(<GroupRisk product="p1" by="name" group="group-a" severity="high" />);
    await screen.findByText("2 high findings");
    const box = screen.getByLabelText("Filter by CVE, package or release");
    fireEvent.change(box, { target: { value: "openssl" } });
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    fireEvent.change(box, { target: { value: "2.0.0" } });
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    fireEvent.change(box, { target: { value: "nothing-here" } });
    expect(screen.getByText("Nothing matches")).toBeInTheDocument();
  });

  it("says when the severity has no findings", async () => {
    mockFetch(estate);
    renderWithQuery(<GroupRisk product="p1" by="name" group="group-b" severity="low" />);
    expect(await screen.findByText("No findings at this severity")).toBeInTheDocument();
  });

  it("names a node that did not answer", async () => {
    mockFetch({ ...estate, "GET /api/registry/products/p1": [502] });
    renderWithQuery(<GroupRisk product="p1" by="name" group="group-a" severity="high" />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});
