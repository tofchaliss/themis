import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { enrichmentNote, indexGaps, PSIRTCard, sourceName, sourcesBehind } from "./psirt-card";
import { mockFetch, renderWithQuery } from "@/test/helpers";

const URL7 = "GET /api/knowledge/psirt/alerts?days=7&min_severity=high";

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
      [URL7]: [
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
    expect(screen.getByText(/No critical or high CVE in the last 7 days names one of our components/)).toBeInTheDocument();
    unmount();

    mockFetch({
      [URL7]: [200, { alerts: [], estate_unavailable: false, issue_type_table: "1", fed: false, coverage: [] }],
    });
    renderWithQuery(<PSIRTCard feeds={healthy} feedsError={false} />);
    expect(await screen.findByText("No issue listed, but the PSIRT index is not complete")).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "PSIRT index" })).toHaveTextContent("The PSIRT index is not fed on this node");
  });

  it("lists the product hits with original score, issue type and component, and the world on its own tab", async () => {
    mockFetch({
      [URL7]: [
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
    expect(screen.getByRole("button", { name: "Our products (2)" })).toBeInTheDocument();

    // The product picker narrows the rows and the components shown.
    fireEvent.change(screen.getByLabelText("Product"), {
      target: { value: "p1" },
    });
    expect(screen.queryByText("CVE-2026-1003")).not.toBeInTheDocument();
    expect(screen.queryByText("libexample-devel")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "All world (3)" }));
    const row = screen.getByText("CVE-2026-1002").closest("tr") as HTMLElement;
    expect(within(row).getByText("not known")).toBeInTheDocument();
    expect(within(row).getByText("not yet")).toBeInTheDocument();
    expect(within(row).getByText("not stated")).toBeInTheDocument();
    expect(screen.queryByLabelText("Product")).not.toBeInTheDocument();
  });

  it("asks again for another window and floor", async () => {
    const calls = mockFetch({
      [URL7]: [
        200,
        {
          alerts: [],
          estate_unavailable: false,
         
          issue_type_table: "1",
        },
      ],
      "GET /api/knowledge/psirt/alerts?days=30&min_severity=critical": [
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
    expect(await screen.findByText(/No critical or high CVE in the last 7 days names one of our components/)).toBeInTheDocument();
    expect(screen.getByText("All world lists 0 CVEs from the same window.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Severity"), {
      target: { value: "critical" },
    });
    fireEvent.click(screen.getByRole("button", { name: "30 days" }));
    expect(await screen.findByText(/No critical CVE in the last 30 days/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "1 day" }));
    fireEvent.click(screen.getByRole("button", { name: /All world/ }));
    expect(await screen.findByText("No critical CVE published in the last day")).toBeInTheDocument();
    expect(calls.map((c) => c.url)).toContain("/api/knowledge/psirt/alerts?days=30&min_severity=critical");
  });

  it("never reads all clear when sources are behind", async () => {
    mockFetch({
      [URL7]: [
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
      [URL7]: [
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
      [URL7]: [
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
    fireEvent.click(screen.getByRole("button", { name: /All world/ }));
    expect(screen.getByText("inventory not read")).toBeInTheDocument();
  });

  it("says so on a node without the alert read, and names a failed one", async () => {
    mockFetch({});
    const { unmount } = renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByText("The alert is not available")).toBeInTheDocument();
    unmount();
    mockFetch({
      [URL7]: [502, { title: "bad gateway", detail: "nvd unreachable" }],
    });
    renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});
