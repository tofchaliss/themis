import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import {
  CaseCell,
  Counters,
  hasEngineVerdict,
  indexIssues,
  NO_FINDING,
  positionChoices,
  positionsOf,
  positionSummary,
  TriageCell,
  triageSlices,
  UNDECIDED,
} from "./psirt-overview";
import { mockFetch, renderWithQuery } from "@/test/helpers";
import type { PSIRTOverview, PSIRTOverviewIssue } from "@/lib/psirt-cases";
import type { PSIRTAlert } from "@/lib/queries";

const issue = (cve: string, more: Partial<PSIRTOverviewIssue> = {}): PSIRTOverviewIssue => ({
  cve,
  triage: { cve, state: "awaiting_triage" },
  findings: [],
  ...more,
});
const finding = (id: string, position?: string) => ({ finding_id: id, release_id: "rel-a", stage: "identified", position });
const alert = (cve: string, more: Record<string, unknown> = {}) => ({ cve, matches: [], carded: false, ...more }) as unknown as PSIRTAlert;

const mixed = issue("CVE-2026-1", { findings: [finding("f1"), finding("f2", "not_affected"), finding("f3")] });
const bare = issue("CVE-2026-2");
const overview: PSIRTOverview = {
  issues: [mixed, bare],
  counters: { open_cases: 3, issues_with_open_case: 2, in_remediation_coordination: 1 },
};

describe("the two applicability families", () => {
  it("reads the engine verdict from the matches, and a match that states none is not judged", () => {
    const a = alert("CVE-2026-1", { matches: [{ version_status: "not_affected" }, {}] });
    expect(hasEngineVerdict(a, "not_affected")).toBe(true);
    expect(hasEngineVerdict(a, "unknown")).toBe(true);
    expect(hasEngineVerdict(a, "affected")).toBe(false);
    expect(hasEngineVerdict(alert("CVE-2026-2"), "unknown")).toBe(false);
  });

  it("reads the Position from the Findings, and never calls a missing answer undecided", () => {
    expect(positionsOf(undefined)).toEqual([]);
    expect(positionsOf(bare)).toEqual([NO_FINDING]);
    expect(positionsOf(mixed)).toEqual(["not_affected", UNDECIDED]);
    expect(positionSummary(undefined)).toBe("");
    expect(positionSummary(bare)).toBe("");
    expect(positionSummary(mixed)).toBe("1 not affected, 2 undecided");
    expect(positionChoices(indexIssues(overview))).toEqual([NO_FINDING, "not_affected", UNDECIDED]);
    expect(indexIssues(null).size).toBe(0);
  });
});

describe("Counters", () => {
  const rows = [alert("CVE-2026-1", { known_exploited: true }), alert("CVE-2026-2", { known_exploited: false }), alert("CVE-2026-3")];
  const count = (label: string) => screen.getByText(label).nextElementSibling as HTMLElement;

  it("splits the tied CVEs by triage state in one pie whose slices add up to the total", () => {
    renderWithQuery(<Counters rows={rows} index={indexIssues(overview)} overview={overview} floorWord="critical" />);
    expect(screen.getByRole("img", { name: /^3 critical CVEs tied to our products, by triage state: awaiting triage 2, triage not known 1$/ })).toBeInTheDocument();
    expect(count("Known exploited")).toHaveTextContent("1");
    expect(count("Cases in remediation coordination")).toHaveTextContent("1");
    expect(count("Open cases")).toHaveTextContent("3");
    expect(count("Issues with an open case")).toHaveTextContent("2");
    expect(screen.queryByText("not counted yet")).toBeNull();
  });

  it("says not available when Governance was not read, and never shows a 0 for it", () => {
    renderWithQuery(<Counters rows={rows} index={indexIssues(null)} overview={null} floorWord="critical" />);
    expect(screen.getByRole("img", { name: /triage not known 3$/ })).toBeInTheDocument();
    expect(count("Open cases")).toHaveTextContent("not available");
    expect(count("Issues with an open case")).toHaveTextContent("not available");
    expect(count("Cases in remediation coordination")).toHaveTextContent("not available");
    expect(count("Known exploited")).toHaveTextContent("1");
  });

  it("draws no pie for an empty list", () => {
    renderWithQuery(<Counters rows={[]} index={indexIssues(overview)} overview={overview} floorWord="critical" />);
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.getByText("No critical CVE is tied to our products.")).toBeInTheDocument();
  });

  it("keeps every triage state its own slice", () => {
    const index = indexIssues({
      issues: [issue("CVE-2026-1", { triage: { cve: "CVE-2026-1", state: "triaged" } }), issue("CVE-2026-2", { triage: { cve: "CVE-2026-2", state: "under_investigation" } })],
      counters: overview.counters,
    });
    expect(triageSlices(rows, index).map((s) => [s.id, s.n])).toEqual([
      ["under_investigation", 1],
      ["triaged", 1],
      ["unknown", 1],
    ]);
  });
});

describe("TriageCell", () => {
  it("shows the state to a reader and nothing it did not read", () => {
    const { unmount } = renderWithQuery(<TriageCell cve="CVE-2026-1" issue={undefined} canEdit />);
    expect(screen.getByText("not read")).toBeInTheDocument();
    unmount();
    renderWithQuery(<TriageCell cve="CVE-2026-1" issue={issue("CVE-2026-1", { triage: { cve: "CVE-2026-1", state: "under_investigation" } })} canEdit={false} />);
    expect(screen.getByText("under investigation")).toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("lets an admin set the state, and shows a refusal as it came", async () => {
    let refuse = false;
    const calls = mockFetch({
      "PUT /api/governance/psirt/triage/CVE-2026-1": () =>
        refuse ? [403, { title: "forbidden", detail: "the admin scope is needed" }] : [200, { cve: "CVE-2026-1", state: "triaged" }],
    });
    renderWithQuery(<TriageCell cve="CVE-2026-1" issue={issue("CVE-2026-1")} canEdit />);
    const select = screen.getByLabelText("Triage of CVE-2026-1");
    expect(select).toHaveValue("awaiting_triage");
    fireEvent.change(select, { target: { value: "triaged" } });
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ state: "triaged" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    refuse = true;
    fireEvent.change(select, { target: { value: "under_investigation" } });
    expect(await screen.findByRole("alert")).toHaveTextContent("the admin scope is needed");
  });
});

describe("CaseCell", () => {
  it("links the case, says no case to a reader, and shows nothing it did not read", () => {
    const { container, unmount } = renderWithQuery(<CaseCell cve="CVE-2026-1" issue={undefined} canEdit />);
    expect(container).toBeEmptyDOMElement();
    unmount();
    const withCase = issue("CVE-2026-1", { case: { id: "case-1", state: "remediation_coordination" } });
    const second = renderWithQuery(<CaseCell cve="CVE-2026-1" issue={withCase} canEdit />);
    expect(screen.getByRole("link", { name: "Case of CVE-2026-1" })).toHaveAttribute("href", "#/psirt/cases/case-1");
    expect(screen.getByText("remediation coordination")).toBeInTheDocument();
    second.unmount();
    renderWithQuery(<CaseCell cve="CVE-2026-1" issue={bare} canEdit={false} />);
    expect(screen.getByText("no case")).toBeInTheDocument();
  });

  it("lets an admin open a case from the row, and shows a refusal as it came", async () => {
    let refuse = true;
    const calls = mockFetch({
      "POST /api/governance/psirt/cases": () =>
        refuse ? [400, { title: "invalid", detail: "a CVE tied to nothing needs a note" }] : [201, { case: { id: "case-9" }, sources: {} }],
    });
    renderWithQuery(<CaseCell cve="CVE-2026-2" issue={bare} canEdit />);
    const button = screen.getByRole("button", { name: "Open a case for CVE-2026-2" });
    fireEvent.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent("a CVE tied to nothing needs a note");
    refuse = false;
    fireEvent.click(button);
    await waitFor(() => expect(window.location.hash).toBe("#/psirt/cases/case-9"));
    expect(calls.filter((c) => c.method === "POST").every((c) => (c.body as { cve: string }).cve === "CVE-2026-2")).toBe(true);
    window.location.hash = "";
  });
});
