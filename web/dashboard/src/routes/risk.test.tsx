import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { Risk } from "./risk";
import { mockFetch, renderWithQuery, type Routes } from "@/test/helpers";

const estate: Routes = {
  "GET /api/registry/products": [200, [{ id: "p1", name: "example-product" }]],
  "GET /api/registry/products/p1/projects": [200, [{ id: "j1", name: "project-a" }]],
  "GET /api/registry/projects/j1/releases": [
    200,
    [
      { id: "r1", project_id: "j1", version: "1.4.0" },
      { id: "r2", project_id: "j1", version: "1.3.0" },
    ],
  ],
  "GET /api/governance/releases/r1/posture": [
    200,
    [
      { finding_id: "f1", cve: "CVE-2026-0001", band: "critical", expert_severity: "critical", residual_priority: 5, components: [{ name: "openssl" }] },
      { finding_id: "f2", cve: "CVE-2026-0002", band: "high", expert_severity: "medium", owner_severity: { level: "critical" }, components: [{ name: "zlib" }] },
      { finding_id: "f4", cve: "CVE-2026-0004", components: [{ name: "bash" }] },
    ],
  ],
  "GET /api/governance/releases/r2/posture": [200, [{ finding_id: "f3", cve: "CVE-2026-0001", band: "critical", residual_priority: 9, components: [{ name: "openssl" }] }]],
};

describe("Risk", () => {
  it("lists every finding of the band across releases, most urgent first", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="critical" />);
    expect(await screen.findByText("2 critical findings")).toBeInTheDocument();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveAccessibleName("CVE-2026-0001, project-a v1.3.0, openssl");
    expect(rows[1]).toHaveAccessibleName("CVE-2026-0001, project-a v1.4.0, openssl");
    expect(within(rows[0]!).getByRole("link", { name: "project-a v1.3.0" })).toHaveAttribute("href", "#/release/r2?v=1.3.0");
    expect(screen.queryByText("CVE-2026-0002")).not.toBeInTheDocument();
  });

  it("offers the other bands with the chart's counts", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="high" />);
    expect(await screen.findByText("1 high finding")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Band" });
    expect(within(nav).getByRole("link", { name: "critical (2)" })).toHaveAttribute("href", "#/risk?band=critical");
    expect(within(nav).getByRole("link", { name: "high (1)" })).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByRole("link", { name: "unbanded (1)" })).toHaveAttribute("href", "#/risk?band=unbanded");
  });

  it("lists the findings with no band", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="unbanded" />);
    expect(await screen.findByText("1 unbanded finding")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-0004")).toBeInTheDocument();
  });

  it("narrows by CVE, package or release, and says when nothing matches", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="critical" />);
    await screen.findByText("2 critical findings");
    const box = screen.getByLabelText("Filter by CVE, package or release");
    fireEvent.change(box, { target: { value: "1.3.0" } });
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(1);
    fireEvent.change(box, { target: { value: "openssl" } });
    expect(screen.getAllByRole("row").slice(1)).toHaveLength(2);
    fireEvent.change(box, { target: { value: "nothing-here" } });
    expect(screen.getByText("Nothing matches")).toBeInTheDocument();
  });

  it("opens the read-only drawer from a row", async () => {
    mockFetch({ ...estate, "GET /api/governance/findings/f3/assessment": [200, { knowledge: { summary: "A flaw in the handshake." }, finding: {} }] });
    renderWithQuery(<Risk band="critical" />);
    await screen.findByText("2 critical findings");
    const row = screen.getAllByRole("row")[1]!;
    fireEvent.keyDown(row, { key: "a" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    fireEvent.keyDown(row, { key: "Enter" });
    expect(await screen.findByText("A flaw in the handshake.")).toBeInTheDocument();
  });

  it("says so for a band with nothing in it", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="" />);
    expect(await screen.findByText("No findings in this band")).toBeInTheDocument();
    expect(screen.getByText("0 ? findings")).toBeInTheDocument();
  });

  it("does not guess the name of a release it cannot place", async () => {
    mockFetch({
      "GET /api/registry/products": [200, [{ id: "p1" }]],
      "GET /api/registry/products/p1/projects": [200, [{ id: "j1" }]],
      "GET /api/registry/projects/j1/releases": [200, [{ id: "r1" }]],
      "GET /api/governance/releases/r1/posture": [200, [{ finding_id: "f1", cve: "CVE-2026-0001", band: "high", release_id: "gone" }]],
    });
    renderWithQuery(<Risk band="high" />);
    expect(await screen.findByRole("link", { name: "unknown release" })).toBeInTheDocument();
  });

  it("lists the findings of one severity, the owner-set one counting first", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="" severity="critical" />);
    expect(await screen.findByText("2 critical findings")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Estate severity" })).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-0002")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Severity" });
    expect(within(nav).getByRole("link", { name: "critical (2)" })).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByRole("link", { name: "not assessed (2)" })).toHaveAttribute("href", "#/risk?sev=unrated");
  });

  it("lists the findings with no severity as not assessed", async () => {
    mockFetch({ ...estate });
    renderWithQuery(<Risk band="" severity="unrated" />);
    expect(await screen.findByText("2 not assessed findings")).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-0004")).toBeInTheDocument();
  });

  it("names the node that did not answer", async () => {
    mockFetch({ "GET /api/registry/products": [502] });
    renderWithQuery(<Risk band="critical" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("The registry node did not answer");
  });
});
