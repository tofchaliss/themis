import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { enrichmentNote, filterNote, indexGaps, PSIRTCard, sourceName, sourcesBehind, vendorAdvisories } from "./psirt-card";
import { mockFetch, renderWithQuery } from "@/test/helpers";

const URLD = "GET /api/knowledge/psirt/alerts?days=30&min_severity=critical";

const hit = {
  cve: "CVE-2026-1001",
  published: "2026-11-23T10:00:00Z",
  modified: "2026-11-23T18:00:00Z",
  summary: "heap overflow in the parser",
  original_score: 9.8,
  original_severity: "critical",
  score_source: "nvd",
  cwes: ["CWE-787"],
  issue_type: "Memory safety",
  matches: [
    {
      product_id: "p1",
      product_name: "example-product",
      component: "libexample",
      matched_on: "libexample",
    },
    {
      product_id: "p2",
      product_name: "other-product",
      component: "libexample-devel",
      matched_on: "themis",
    },
  ],
  carded: true,
};
const otherHit = {
  cve: "CVE-2026-1003",
  published: "2026-11-22T10:00:00Z",
  original_score: 7.5,
  original_severity: "high",
  score_source: "cveorg",
  matches: [
    {
      product_id: "p2",
      product_name: "other-product",
      component: "libother",
      matched_on: "libother",
    },
  ],
  carded: false,
};
const worldOnly = {
  cve: "CVE-2026-1002",
  published: "2026-11-22T10:00:00Z",
  original_score: 8.1,
  original_severity: "high",
  score_source: "cveorg",
  matches: [],
  carded: false,
};

const healthy = {
  feeds: [
    { source: "nvd", status: "healthy" },
    { source: "osv/alpine", status: "informational" },
  ],
};
const behind = {
  feeds: [
    { source: "nvd", status: "stale" },
    { source: "redhat", status: "degraded" },
    { source: "epss", status: "healthy" },
  ],
};

describe("sourcesBehind", () => {
  it("counts stale and degraded sources, never informational ones", () => {
    expect(sourcesBehind(behind)).toEqual(["nvd", "redhat"]);
    expect(sourcesBehind(healthy)).toEqual([]);
    expect(sourcesBehind(null)).toEqual([]);
    expect(sourcesBehind({ feeds: [{ status: "stale" }] })).toEqual(["unnamed source"]);
  });
});

describe("enrichmentNote", () => {
  const page = (enrichment?: unknown) => ({ alerts: [], estate_unavailable: false, issue_type_table: "1", enrichment }) as never;

  it("says nothing on an older node, with an empty queue, or with no data", () => {
    expect(enrichmentNote(null)).toBeNull();
    expect(enrichmentNote(page())).toBeNull();
    expect(enrichmentNote(page({ source: "cveorg", pending: 0, failing: 0, last_success_at: "2026-12-03T11:00:00Z" }))).toBeNull();
  });

  it("counts the waiting records and the failed lookups", () => {
    expect(enrichmentNote(page({ source: "cveorg", pending: 1, failing: 0 }))).toEqual({
      text: "1 record waits for the cve.org check. A waiting record shows as NVD gave it; one without a score is not listed until it is checked.",
      warn: false,
    });
    const some = enrichmentNote(page({ source: "cveorg", pending: 12, failing: 2 }));
    expect(some?.warn).toBe(false);
    expect(some?.text).toMatch(/^12 records wait for the cve.org check\..* 2 lookups failed and will be tried again\.$/);
    expect(enrichmentNote(page({ source: "cveorg", pending: 5, failing: 1 }))?.text).toMatch(/1 lookup failed/);
  });

  it("warns when the checks themselves fail, with the reason", () => {
    const down = enrichmentNote(page({ source: "cveorg", pending: 40, failing: 5, last_error: "5 lookups failed in a row" }));
    expect(down?.warn).toBe(true);
    expect(down?.text).toMatch(/^The cve.org check is failing \(5 lookups failed in a row\); it is tried again by itself\. 40 records wait/);
    expect(enrichmentNote(page({ source: "cveorg", pending: 0, failing: 0, last_error: "refused" }))).toEqual({
      text: "The cve.org check is failing (refused); it is tried again by itself.",
      warn: true,
    });
  });

  it("names a source by what people call it", () => {
    expect(sourceName("cveorg")).toBe("cve.org");
    expect(sourceName("nvd")).toBe("nvd");
    expect(sourceName("redhat")).toBe("Red Hat");
  });
});

describe("indexGaps", () => {
  const now = Date.parse("2026-12-03T12:00:00Z");
  const ok = { source: "nvd", status: "ok" as const, covered_from: "2026-11-03T00:00:00Z", covered_up_to: "2026-12-03T11:00:00Z" };
  const page = (fed: boolean | undefined, coverage?: unknown[]) =>
    ({ alerts: [], estate_unavailable: false, issue_type_table: "1", fed, coverage }) as never;

  it("says nothing for a fed, current index, and nothing for an older node", () => {
    expect(indexGaps(page(true, [ok]), 7, now)).toEqual([]);
    expect(indexGaps(page(undefined), 7, now)).toEqual([]);
    expect(indexGaps(null, 7, now)).toEqual([]);
  });

  it("names a node that is not fed, an empty index, and each source that is behind, failing or not started", () => {
    expect(indexGaps(page(false, []), 7, now)[0]).toMatch(/not fed on this node/);
    expect(indexGaps(page(true, []), 7, now)).toEqual(["The PSIRT index holds nothing yet: the first run has not stored anything."]);
    const gaps = indexGaps(
      page(true, [
        { source: "nvd", status: "behind", covered_from: "2026-11-03T00:00:00Z", covered_up_to: "2026-12-01T00:00:00Z" },
        { source: "vendor-a", status: "failing", last_error: "status 503", covered_from: "2026-11-03T00:00:00Z", covered_up_to: "2026-12-01T00:00:00Z" },
        { source: "vendor-b", status: "failing" },
        { source: "vendor-c", status: "not_started" },
      ]),
      7,
      now,
    );
    expect(gaps).toHaveLength(4);
    expect(gaps[0]).toMatch(/^nvd is behind\. Stored up to .*newer CVEs are not listed yet\.$/);
    expect(gaps[1]).toMatch(/^vendor-a: the last run failed \(status 503\)\. Stored up to/);
    expect(gaps[2]).toBe("vendor-b: the last run failed. Nothing is stored yet.");
    expect(gaps[3]).toBe("vendor-c: nothing is stored yet, the first run is still reading.");
  });

  it("says when the window starts before the stored range", () => {
    const gaps = indexGaps(page(true, [ok]), 60, now);
    expect(gaps).toHaveLength(1);
    expect(gaps[0]).toMatch(/^nvd: CVEs published before .* are not stored, so the start of this window is not covered\.$/);
  });
});

describe("PSIRTCard", () => {
  it("says the index is stored and what it covers, and never shows a gap as no match", async () => {
    const coveredFrom = new Date(Date.now() - 40 * 86_400_000).toISOString();
    const coveredUpTo = new Date(Date.now() - 60_000).toISOString();
    mockFetch({
      [URLD]: [
        200,
        {
          alerts: [],
          estate_unavailable: false,
         
          issue_type_table: "1",
          fed: true,
          coverage: [{ source: "nvd", status: "ok", covered_from: coveredFrom, covered_up_to: coveredUpTo }],
        },
      ],
    });
    const { unmount } = renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText("stored index")).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "PSIRT index" })).toHaveTextContent(/^nvd: stored from .* to .*\.$/);
    expect(screen.getByText(/No critical CVE in the last 30 days names one of our components/)).toBeInTheDocument();
    unmount();

    mockFetch({
      [URLD]: [200, { alerts: [], estate_unavailable: false, issue_type_table: "1", fed: false, coverage: [] }],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText("No issue listed, but the PSIRT index is not complete")).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "PSIRT index" })).toHaveTextContent("The PSIRT index is not fed on this node");
  });

  it("lists the product hits with original score, issue type and component, and the world on its own tab", async () => {
    mockFetch({
      [URLD]: [
        200,
        {
          alerts: [hit, worldOnly, otherHit],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText("CVE-2026-1001")).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2026-1001");
    expect(screen.getByText("Memory safety")).toBeInTheDocument();
    expect(screen.getByText("CWE-787")).toBeInTheDocument();
    expect(screen.getByText("libexample")).toBeInTheDocument();
    expect(screen.getByText("Themis")).toBeInTheDocument();
    expect(screen.getByText(/^updated /)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "in Themis" })).toHaveAttribute("href", "#/cve/CVE-2026-1001");
    expect(screen.getByText("Sources: all current.")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2026-1002")).not.toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Our products (2)" })).toBeInTheDocument();

    // The product picker narrows the rows and the components shown.
    fireEvent.change(screen.getByLabelText("Product"), {
      target: { value: "p1" },
    });
    expect(screen.queryByText("CVE-2026-1003")).not.toBeInTheDocument();
    expect(screen.queryByText("libexample-devel")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "world" } });
    const row = screen.getByText("CVE-2026-1002").closest("tr") as HTMLElement;
    expect(within(row).getByText("not known")).toBeInTheDocument();
    expect(within(row).getByText("not yet")).toBeInTheDocument();
    expect(within(row).getByText("not stated")).toBeInTheDocument();
    expect(screen.queryByLabelText("Product")).not.toBeInTheDocument();
  });

  it("shows a vendor's severity word beside the vendor, never as a score, and says when a CVE is only named", async () => {
    const namedOnly = {
      cve: "CVE-2026-1007",
      published: "2026-11-23T09:00:00Z",
      original_score: 0,
      original_severity: "",
      score_source: "",
      vendor_severity: "important",
      vendor_severity_source: "redhat",
      named_only: true,
      sources: [
        { source: "redhat", source_id: "ADV-2026:0002", status: "published" },
        { source: "redhat", source_id: "ADV-2026:0001", status: "published" },
      ],
      matches: [],
      carded: false,
    };
    const scored = { ...worldOnly, vendor_severity: "moderate", vendor_severity_source: "redhat", sources: [{ source: "cveorg", source_id: "CVE-2026-1002", status: "published" }] };
    const unknownWord = { ...namedOnly, cve: "CVE-2026-1008", vendor_severity: "urgent", vendor_severity_source: undefined, named_only: false, sources: undefined };
    mockFetch({ [URLD]: [200, { alerts: [namedOnly, scored, unknownWord], estate_unavailable: false, issue_type_table: "1" }] });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    await screen.findByRole("option", { name: "All world (3)" });
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "world" } });

    // No score yet: the word stands where the score would, with the vendor and its advisories.
    const row = screen.getByText("CVE-2026-1007").closest("tr") as HTMLElement;
    expect(within(row).getByText("important")).toBeInTheDocument();
    expect(within(row).getByText("Red Hat advisory, no score yet")).toBeInTheDocument();
    expect(within(row).getByTitle(/Red Hat rated its advisory important \(ADV-2026:0002, ADV-2026:0001\)\. This is the rating of the whole advisory/)).toBeInTheDocument();
    expect(within(row).getByText("named only")).toBeInTheDocument();
    expect(within(row).queryByText("not scored yet")).not.toBeInTheDocument();

    // A real score stays the score; the word is a small line under it.
    const scoredRow = screen.getByText("CVE-2026-1002").closest("tr") as HTMLElement;
    expect(within(scoredRow).getByText("Red Hat: moderate")).toBeInTheDocument();
    expect(within(scoredRow).queryByText("named only")).not.toBeInTheDocument();

    // A word outside the known ones is shown as it is, in no severity colour.
    const odd = screen.getByText("CVE-2026-1008").closest("tr") as HTMLElement;
    expect(within(odd).getByText("urgent")).toBeInTheDocument();
    expect(vendorAdvisories(unknownWord as never)).toEqual([]);
    expect(vendorAdvisories(scored as never)).toEqual([]);
  });

  it("asks again for another window and floor", async () => {
    const calls = mockFetch({
      [URLD]: [
        200,
        {
          alerts: [],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=high": [
        200,
        {
          alerts: [],
          estate_unavailable: false,
          issue_type_table: "1",
        },
      ],
      "GET /api/knowledge/psirt/alerts?days=1&min_severity=high": [
        200,
        {
          alerts: [],
          estate_unavailable: false,
          issue_type_table: "1",
        },
      ],
      "GET /api/knowledge/psirt/alerts?days=1&min_severity=critical": [
        200,
        {
          alerts: [],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText(/No critical CVE in the last 30 days names one of our components/)).toBeInTheDocument();
    expect(screen.getByText("All world lists 0 CVEs from the same window.")).toBeInTheDocument();
    // Every filter is a drop-down, and the card opens on Critical and 30 days.
    expect(screen.getByLabelText("Severity")).toHaveValue("critical");
    expect(screen.getByLabelText("Published within")).toHaveValue("30");
    expect(screen.getByLabelText("Show")).toHaveValue("products");
    expect(screen.queryByRole("button", { name: /days?$/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("Severity"), {
      target: { value: "high" },
    });
    expect(await screen.findByText(/No critical or high CVE in the last 30 days/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Published within"), { target: { value: "1" } });
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "world" } });
    expect(await screen.findByText("No critical or high CVE published in the last day")).toBeInTheDocument();
    expect(calls.map((c) => c.url)).toContain("/api/knowledge/psirt/alerts?days=1&min_severity=high");
  });

  it("never reads all clear when sources are behind", async () => {
    mockFetch({
      [URLD]: [
        200,
        {
          alerts: [],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
    });
    renderWithQuery(<PSIRTCard feeds={behind} feedsError={false} />);
    expect(await screen.findByText("No new issues, but 2 sources are behind")).toBeInTheDocument();
    expect(screen.getByText("2 sources are behind: nvd, redhat.")).toBeInTheDocument();
  });

  it("names one source behind, and an unreadable source health", async () => {
    mockFetch({
      [URLD]: [
        200,
        {
          alerts: [worldOnly],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
    });
    const { unmount } = renderWithQuery(<PSIRTCard feeds={{ feeds: [{ source: "nvd", status: "stale" }] }} feedsError={false} />);
    expect(await screen.findByText("No new issues, but 1 source is behind")).toBeInTheDocument();
    expect(screen.getByText("1 source is behind: nvd.")).toBeInTheDocument();
    unmount();
    renderWithQuery(<PSIRTCard feeds={undefined} feedsError />);
    expect(await screen.findByText("No new issues, but some sources are behind")).toBeInTheDocument();
    expect(screen.getByText(/Source health could not be read/)).toBeInTheDocument();
  });

  it("says the inventory was not read instead of no product hit", async () => {
    mockFetch({
      [URLD]: [
        200,
        {
          alerts: [worldOnly],
          estate_unavailable: true,
          issue_type_table: "1",
          enrichment: { source: "cveorg", pending: 3, failing: 0 },
        },
      ],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText("Products could not be checked")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("The product inventory could not be read");
    expect(screen.getByRole("status", { name: "CVE.org checks" })).toHaveTextContent("3 records wait for the cve.org check");
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "world" } });
    expect(screen.getByText("inventory not read")).toBeInTheDocument();
  });

  it("says so on a node without the alert read, and names a failed one", async () => {
    mockFetch({});
    const { unmount } = renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByText("The alert is not available")).toBeInTheDocument();
    unmount();
    mockFetch({
      [URLD]: [502, { title: "bad gateway", detail: "nvd unreachable" }],
    });
    renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });

  // EDR-PSIRT-02 D8, step I6: the card as the Overview.
  const page = (alerts: unknown[]) => ({ alerts, estate_unavailable: false, issue_type_table: "1" });
  const judged = {
    ...hit,
    known_exploited: true,
    matches: [
      { ...hit.matches[0], version_status: "affected" },
      { ...hit.matches[1], version_status: "not_affected" },
    ],
  };
  const candidate = { ...otherHit, incomplete: true };
  const GOV = "GET /api/governance/psirt/overview?cves=CVE-2026-1001,CVE-2026-1003";
  const held = {
    issues: [
      {
        cve: "CVE-2026-1001",
        triage: { cve: "CVE-2026-1001", state: "under_investigation" },
        case: { id: "case-1", state: "investigation" },
        findings: [
          { finding_id: "f1", release_id: "rel-a", stage: "identified" },
          { finding_id: "f2", release_id: "rel-b", stage: "position_established", position: "not_affected" },
        ],
      },
      { cve: "CVE-2026-1003", triage: { cve: "CVE-2026-1003", state: "awaiting_triage" }, findings: [] },
    ],
    counters: { open_cases: 1, issues_with_open_case: 1, in_remediation_coordination: 0 },
  };
  const readerWho = { auth: true, key_name: "viewer", scopes: ["read"], can_write: false };
  const adminWho = { auth: true, key_name: "operator", scopes: ["admin"], can_write: true };
  const tile = (label: string) => within(screen.getByLabelText("PSIRT counters")).getByText(label).nextElementSibling as HTMLElement;

  it("shows the counters, and the triage state, case and Positions of the rows tied to our products", async () => {
    mockFetch({ [URLD]: [200, page([judged, worldOnly, candidate])], [GOV]: [200, held], "GET /whoami": [200, readerWho] });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    const link = await screen.findByRole("link", { name: "Case of CVE-2026-1001" });
    expect(link).toHaveAttribute("href", "#/psirt/cases/case-1");
    expect(screen.getByRole("img", { name: "2 critical CVEs tied to our products, by triage state: awaiting triage 1, under investigation 1" })).toBeInTheDocument();
    expect(tile("Known exploited")).toHaveTextContent("1");
    expect(tile("Open cases")).toHaveTextContent("1");
    // The long note on two open defects is gone (fc, GUI clean-up 2026-12-08; tracked in the backlog).
    expect(screen.queryByRole("note")).toBeNull();
    expect(screen.queryByText(/KN-CLAIM-1/)).toBeNull();

    const first = screen.getByText("CVE-2026-1001").closest("tr") as HTMLElement;
    expect(within(first).getByText("known exploited")).toBeInTheDocument();
    expect(within(first).getByText("under investigation")).toBeInTheDocument();
    expect(within(first).getByText("1 not affected, 1 undecided")).toBeInTheDocument();
    const second = screen.getByText("CVE-2026-1003").closest("tr") as HTMLElement;
    expect(within(second).getByText("incomplete")).toBeInTheDocument();
    expect(within(second).getByText("awaiting triage")).toBeInTheDocument();
    expect(within(second).getByText("no case")).toBeInTheDocument();

    // A row tied to nothing of ours has no triage state read for it.
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "world" } });
    expect(within(screen.getByText("CVE-2026-1002").closest("tr") as HTMLElement).getByText("not tied")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "awaiting" } });
    expect(screen.queryByText("CVE-2026-1001")).not.toBeInTheDocument();
    expect(screen.getByText("CVE-2026-1003")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "exploited" } });
    expect(screen.getByText("CVE-2026-1001")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2026-1003")).not.toBeInTheDocument();
  });

  it("keeps the engine's verdict and the Position apart, and says which one is filtering", async () => {
    mockFetch({ [URLD]: [200, page([judged, worldOnly, candidate])], [GOV]: [200, held] });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    await screen.findByRole("link", { name: "Case of CVE-2026-1001" });

    // The engine cleared one component of the first CVE; the second was never judged.
    fireEvent.change(screen.getByLabelText("Engine verdict"), { target: { value: "not_affected" } });
    expect(screen.getByRole("status", { name: "Filter" })).toHaveTextContent("the engine's answer, not a decision");
    expect(screen.getByText("CVE-2026-1001")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2026-1003")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Engine verdict"), { target: { value: "unknown" } });
    expect(screen.getByText("CVE-2026-1003")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2026-1001")).not.toBeInTheDocument();

    // With both set nothing is left, and the card says why.
    fireEvent.change(screen.getByLabelText("Position"), { target: { value: "not_affected" } });
    expect(screen.getByText("No row passes the filter")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Engine verdict"), { target: { value: "" } });
    expect(screen.getByRole("status", { name: "Filter" })).toHaveTextContent("what a person or a policy decided");
    expect(screen.getByText("CVE-2026-1001")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Position"), { target: { value: "no_finding" } });
    expect(screen.getByText("CVE-2026-1003")).toBeInTheDocument();
    expect(screen.queryByText("CVE-2026-1001")).not.toBeInTheDocument();

    expect(filterNote("", "")).toBe("");
    expect(filterNote("", "undecided")).toBe("Showing rows with a Finding nobody has decided.");
    expect(filterNote("affected", "no_finding")).toMatch(/calls affected\..*not the same as not affected\.$/);
  });

  it("asks Knowledge another question for what is unscored, updated or newly associated", async () => {
    const unscoredRow = { ...worldOnly, cve: "CVE-2026-1009", original_score: 0, original_severity: "", score_source: "" };
    const calls = mockFetch({
      [URLD]: [200, page([])],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=unscored": [200, page([unscoredRow])],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=critical&window=updated": [200, page([])],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=critical&window=associated": [200, page([])],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    await screen.findByText(/No critical CVE in the last 30 days names one of our components/);
    expect(screen.getByLabelText("Published within")).toHaveValue("30");
    expect(tile("Open cases")).toHaveTextContent("not available");
    expect(screen.getByLabelText("Position")).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "awaiting" } });
    expect(screen.getByText("Nothing awaits investigation")).toBeInTheDocument();
    expect(screen.getByText(/Governance was not read/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "exploited" } });
    expect(screen.getByText("No critical CVE of the last 30 days is known exploited")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "unscored" } });
    const row = (await screen.findByText("CVE-2026-1009")).closest("tr") as HTMLElement;
    expect(within(row).getByText("not scored yet")).toBeInTheDocument();
    expect(screen.getByLabelText("Severity")).toBeDisabled();
    expect(screen.getByRole("option", { name: "All world" })).toBeInTheDocument();
    expect(within(screen.getByLabelText("PSIRT counters")).getByText("No unscored or incomplete CVE is tied to our products.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "updated" } });
    expect(await screen.findByText("No critical CVE was updated by a source in the last 30 days")).toBeInTheDocument();
    expect(screen.getByLabelText("Updated within")).toHaveValue("30");
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "associated" } });
    expect(await screen.findByText("No critical CVE was newly tied to our components in the last 30 days")).toBeInTheDocument();
    expect(screen.getByLabelText("Associated within")).toHaveValue("30");
    expect(calls.map((c) => c.url)).toContain("/api/knowledge/psirt/alerts?days=30&min_severity=critical&window=associated");
  });

  it("says an empty unscored list, and that Governance could not be read", async () => {
    mockFetch({
      [URLD]: [200, page([judged])],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=unscored": [200, page([])],
      "GET /api/governance/psirt/overview?cves=CVE-2026-1001": [500, { title: "error", detail: "db down" }],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByRole("status", { name: "Governance" })).toHaveTextContent("could not be read from Governance");
    expect(screen.queryByText("Triage · case")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "awaiting" } });
    expect(screen.getByText("Nothing awaits investigation")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "unscored" } });
    expect(await screen.findByText("No unscored or incomplete CVE in the last 30 days")).toBeInTheDocument();
  });

  it("gives an admin the triage control and the button that opens a case", async () => {
    mockFetch({ [URLD]: [200, page([judged, candidate])], [GOV]: [200, held], "GET /whoami": [200, adminWho] });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByLabelText("Triage of CVE-2026-1003")).toHaveValue("awaiting_triage");
    expect(screen.getByRole("button", { name: "Open a case for CVE-2026-1003" })).toBeInTheDocument();
    expect(screen.getByLabelText("Triage of CVE-2026-1001")).toHaveValue("under_investigation");
  });
});
