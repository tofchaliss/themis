import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { AliasForm, engineSays, kindOf, matchingGaps, MatchList, sourcePair, whyTied, type Match } from "./psirt-matches";
import { PSIRTCard } from "./psirt-card";
import { mockFetch, renderWithQuery } from "@/test/helpers";

const match = (over: Partial<Match>): Match => ({
  product_id: "p1",
  product_name: "example-product",
  component: "libexample",
  matched_on: "libexample",
  rung: 4,
  kind: "name",
  component_identity: "rpm/distro/libexample",
  source_vendor: "acme",
  source_name: "libexample",
  release_ids: ["r1"],
  ...over,
});
const alert = (matches: Match[]) => ({
  cve: "CVE-2026-1001",
  published: "2026-12-03T10:00:00Z",
  original_score: 9.8,
  original_severity: "critical",
  score_source: "nvd",
  carded: false,
  matches,
  sources: [],
});

describe("kindOf and sourcePair", () => {
  it("reads an older node's match as the engine's or a name", () => {
    expect(kindOf({ product_id: "p", product_name: "p", component: "c", matched_on: "themis" } as Match)).toBe("match");
    expect(kindOf({ product_id: "p", product_name: "p", component: "c", matched_on: "c" } as Match)).toBe("name");
    expect(kindOf(match({ kind: "alias" }))).toBe("alias");
  });

  it("shows the source pair with its vendor when it has one", () => {
    expect(sourcePair(match({}))).toBe("acme:libexample");
    expect(sourcePair(match({ source_vendor: "" }))).toBe("libexample");
    expect(sourcePair(match({ source_vendor: undefined, source_name: undefined }))).toBe("");
  });
});

describe("MatchList", () => {
  const all = [
    match({ component: "zlib", matched_on: "themis", rung: 1, kind: "match", source_name: undefined, source_vendor: undefined }),
    match({ component: "left-pad", matched_on: "npm/left-pad", rung: 2, kind: "identity", source_name: undefined, source_vendor: undefined }),
    match({ component: "httpd", matched_on: "acme:http-server", rung: 3, kind: "alias", source_name: "http-server" }),
    match({ release_ids: ["r1", "r2"] }),
    match({ product_id: "p2", product_name: "", component: "libother", source_name: undefined }),
  ];

  it("labels every match with its strength and says what was compared", () => {
    render(<MatchList a={alert(all) as never} product="" estateUnavailable={false} />);
    const rows = screen.getAllByRole("listitem");
    expect(rows.map((r) => within(r).getByText(/Themis|Same package|Confirmed name|Name only/).textContent)).toEqual([
      "Themis",
      "Same package",
      "Confirmed name",
      "Name only",
      "Name only",
    ]);
    expect(rows[0]).toHaveAttribute("title", expect.stringContaining("version-aware"));
    expect(rows[1]).toHaveAttribute("title", expect.stringContaining("the same package (npm/left-pad)"));
    expect(rows[2]).toHaveAttribute("title", expect.stringContaining('confirmed that "acme:http-server" means this component'));
    expect(rows[3]).toHaveAttribute("title", expect.stringContaining("the version was not compared"));
    expect(rows[3]).toHaveTextContent("2 releases");
    expect(rows[4]).toHaveTextContent("p2");
    // Nobody may state an alias here: no button at all.
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("offers Confirm and Not ours only where a name is what matched", () => {
    const onAlias = vi.fn();
    render(<MatchList a={alert(all) as never} product="p1" estateUnavailable={false} onAlias={onAlias} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(4);
    // The engine's match and the package identity rest on no name; a confirmed name can only be taken back.
    expect(screen.getAllByRole("button", { name: /^Confirm that/ })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: /is not our/ })).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Confirm that acme:libexample means libexample" }));
    expect(onAlias).toHaveBeenLastCalledWith({ match: all[3], state: "confirmed" });
    fireEvent.click(screen.getByRole("button", { name: "acme:http-server is not our httpd" }));
    expect(onAlias).toHaveBeenLastCalledWith({ match: all[2], state: "rejected" });
  });

  it("says why a row has no match", () => {
    const { rerender } = render(<MatchList a={alert([]) as never} product="" estateUnavailable={false} />);
    expect(screen.getByText("not known")).toBeInTheDocument();
    rerender(<MatchList a={alert([]) as never} product="" estateUnavailable />);
    expect(screen.getByText("inventory not read")).toBeInTheDocument();
  });
});

describe("the engine's answer about a match", () => {
  const same = { component: "left-pad", matched_on: "npm/left-pad", rung: 2, kind: "identity" as const, source_name: undefined, source_vendor: undefined };

  it("says what the engine answered and why, or what the match waits for", () => {
    expect(engineSays(match({ ...same, version_status: "affected", reason_code: "in_range" }))).toBe(
      "The engine says affected: the version is inside the affected range.",
    );
    expect(engineSays(match({ ...same, version_status: "not_affected", reason_code: "out_of_range" }))).toBe(
      "The engine says not affected: the version is outside the affected range.",
    );
    expect(engineSays(match({ ...same, version_status: "cannot_tell", reason_code: "no_range" }))).toBe(
      "The engine says cannot tell: the record states no version range.",
    );
    // A code this page does not know yet still states the answer.
    expect(engineSays(match({ ...same, version_status: "affected", reason_code: "later" as never }))).toBe("The engine says affected.");
    expect(engineSays(match({ ...same, version_status: "affected" }))).toBe("The engine says affected.");
    expect(engineSays(match({ ...same, version_status: "unknown", pending: "card_not_found" }))).toBe(
      "Not checked yet: no source has the CVE record yet; it is asked again later.",
    );
    // A name-only match nobody asked about, an unknown reason, and an older node say nothing.
    expect(engineSays(match({ version_status: "unknown", pending: "person" }))).toBe("");
    expect(engineSays(match({ version_status: "unknown", pending: "later" as never }))).toBe("");
    expect(engineSays(match({}))).toBe("");
  });

  it("no longer says the version was not compared once the engine answered", () => {
    expect(whyTied(match({ ...same, version_status: "affected", reason_code: "below_vendor_fix" }))).toBe(
      "the source names the same package (npm/left-pad). The engine says affected: the version is below the vendor's fix.",
    );
    expect(whyTied(match({ ...same, version_status: "unknown", pending: "inventory" }))).toBe(
      "the source names the same package (npm/left-pad); the version was not compared, so it may be present. Not checked yet: the release's SBOM is not read into Themis yet.",
    );
    expect(whyTied(match({ version_status: "unknown", pending: "person" }))).toBe(
      'the names are alike ("libexample") and nothing more; the version was not compared, so it may be present',
    );
    expect(whyTied(match({ component: "zlib", matched_on: "themis", rung: 1, kind: "match", version_status: "affected", reason_code: "in_range" }))).toMatch(
      /version-aware\)\. The engine says affected: the version is inside the affected range\.$/,
    );
    expect(whyTied(match({ component: "zlib", matched_on: "themis", rung: 1, kind: "match" }))).toMatch(/version-aware\)$/);
  });

  it("shows the answer beside the strength, and one row per answer", () => {
    const rows = [
      match({ ...same, version_status: "affected", reason_code: "in_range", release_ids: ["r1"] }),
      match({ ...same, version_status: "not_affected", reason_code: "out_of_range", release_ids: ["r2"] }),
      match({ ...same, version_status: "cannot_tell", reason_code: "version_unreadable", release_ids: ["r3"] }),
      match({ ...same, version_status: "unknown", pending: "card", release_ids: ["r4"] }),
      match({ ...same, version_status: "unknown", pending: "later" as never, release_ids: ["r5"] }),
    ];
    render(<MatchList a={alert(rows) as never} product="" estateUnavailable={false} />);
    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(5);
    expect(within(items[0]!).getByText("Affected")).toBeInTheDocument();
    expect(within(items[1]!).getByText("Not affected")).toBeInTheDocument();
    expect(within(items[2]!).getByText("Cannot tell")).toBeInTheDocument();
    expect(items[3]).toHaveTextContent("the CVE record is not fetched yet");
    expect(within(items[3]!).queryByText(/Affected|Not affected|Cannot tell/)).toBeNull();
    expect(items[4]).toHaveTextContent(/Same package$/);
  });

  it("lets an admin ask the engine to check a name-only match", async () => {
    const calls = mockFetch({ "POST /api/knowledge/psirt/checks": [200, { matches: 1, fetched: 1, affected: 1, not_affected: 0, cannot_tell: 0, waiting: 0 }] });
    const rows = [
      match({ version_status: "unknown", pending: "person" }),
      match({ component: "libasked", version_status: "unknown", pending: "card", check_requested: true }),
      match({ ...same, version_status: "unknown", pending: "card" }),
      match({ component: "libnoid", component_identity: undefined, version_status: "unknown", pending: "person" }),
    ];
    const { unmount } = renderWithQuery(<MatchList a={alert(rows) as never} product="" estateUnavailable={false} />);
    // Not an admin: no button.
    expect(screen.queryByRole("button")).toBeNull();
    unmount();

    renderWithQuery(<MatchList a={alert(rows) as never} product="" estateUnavailable={false} canCheck />);
    // Only the name-only match nobody asked about yet, and only where the component is known.
    const buttons = screen.getAllByRole("button");
    expect(buttons).toHaveLength(1);
    expect(buttons[0]).toHaveAccessibleName("Check libexample against CVE-2026-1001");
    fireEvent.click(buttons[0]!);
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ cve: "CVE-2026-1001", component_identity: "rpm/distro/libexample" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Check libexample against CVE-2026-1001" })).toBeEnabled());
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows a refused check on the row", async () => {
    mockFetch({ "POST /api/knowledge/psirt/checks": [409, { title: "this process does not assess", detail: "the verdict fence holds this process out" }] });
    renderWithQuery(<MatchList a={alert([match({ version_status: "unknown", pending: "person" })]) as never} product="" estateUnavailable={false} canCheck />);
    fireEvent.click(screen.getByRole("button", { name: /^Check / }));
    expect(await screen.findByRole("alert")).toHaveTextContent("the verdict fence holds this process out");
  });
});

describe("AliasForm", () => {
  it("states a confirmation with its reason and closes", async () => {
    const calls = mockFetch({ "POST /api/knowledge/psirt/aliases": [201, { alias: {}, matches_updated: true }] });
    const onClose = vi.fn();
    renderWithQuery(<AliasForm ask={{ match: match({}), state: "confirmed" }} onClose={onClose} />);
    expect(screen.getByRole("heading", { name: "Confirm the name" })).toBeInTheDocument();
    expect(screen.getByText("acme:libexample")).toBeInTheDocument();
    expect(screen.getByText("rpm/distro/libexample")).toBeInTheDocument();
    const save = screen.getByRole("button", { name: "Confirm" });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason (required)"), { target: { value: " the same code " } });
    fireEvent.click(save);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      source_vendor: "acme",
      source_name: "libexample",
      component_identity: "rpm/distro/libexample",
      state: "confirmed",
      reason: "the same code",
    });
  });

  it("states a rejection, and shows a refusal without closing", async () => {
    mockFetch({ "POST /api/knowledge/psirt/aliases": [403, { title: "Forbidden", detail: "requires scope admin" }] });
    const onClose = vi.fn();
    renderWithQuery(<AliasForm ask={{ match: match({ source_vendor: undefined }), state: "rejected" }} onClose={onClose} />);
    expect(screen.getByRole("heading", { name: "Not our component" })).toBeInTheDocument();
    expect(screen.getByText(/A match the Themis engine makes itself stays/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Reason (required)"), { target: { value: "another product" } });
    fireEvent.click(screen.getByRole("button", { name: "Not ours" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("requires scope admin");
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onClose).toHaveBeenCalled();
  });
});

describe("matchingGaps", () => {
  const page = (matching?: unknown) => ({ alerts: [], estate_unavailable: false, issue_type_table: "1", matching }) as never;

  it("says nothing on an older node and when every release was checked", () => {
    expect(matchingGaps(null)).toEqual([]);
    expect(matchingGaps(page())).toEqual([]);
    expect(matchingGaps(page({ last_success_at: "2026-12-04T06:00:00Z", releases: 6, checked: 6, not_checked: [] }))).toEqual([]);
  });

  it("names the releases that were not checked, by product and reason", () => {
    const gaps = matchingGaps(
      page({
        last_success_at: "2026-12-04T06:00:00Z",
        releases: 6,
        checked: 3,
        not_checked: [
          { release_id: "r1", product_id: "p1", product_name: "example-product", reason: "no_sbom" },
          { release_id: "r2", product_id: "p1", product_name: "example-product", reason: "no_sbom" },
          { release_id: "r3", product_id: "p2", product_name: "", reason: "inventory_unreadable" },
        ],
      }),
    );
    expect(gaps).toEqual([
      "3 of 6 releases were not checked for matches, which is not the same as no match. example-product: no SBOM (2); p2: inventory could not be read (1).",
    ]);
    expect(
      matchingGaps(page({ last_success_at: "2026-12-04T06:00:00Z", releases: 1, checked: 0, not_checked: [{ release_id: "r1", product_id: "p1", product_name: "P", reason: "later" }] }))[0],
    ).toMatch(/^1 of 1 release was not checked.* P: later \(1\)\.$/);
  });

  it("says when the matching failed or has not run yet", () => {
    expect(matchingGaps(page({ last_error: "registry down", last_success_at: "2026-12-04T06:00:00Z", releases: 2, checked: 2, not_checked: [] }))[0]).toMatch(
      /^The last matching run failed \(registry down\)\. The matches shown are from /,
    );
    expect(matchingGaps(page({ last_error: "registry down", releases: 0, checked: 0, not_checked: [] }))).toEqual([
      "The matching has not run since this node started (registry down). The matches shown are what an earlier run stored.",
    ]);
    expect(matchingGaps(page({ releases: 0, checked: 0 }))).toEqual([
      "The first matching run since this node started is not complete yet. The matches shown are what an earlier run stored.",
    ]);
  });
});

describe("PSIRTCard with stored matches", () => {
  const URL7 = "GET /api/knowledge/psirt/alerts?days=30&min_severity=critical";
  const page = {
    alerts: [alert([match({})])],
    estate_unavailable: false,
    issue_type_table: "1",
    matching: {
      last_success_at: "2026-12-04T06:00:00Z",
      releases: 2,
      checked: 1,
      not_checked: [{ release_id: "r2", product_id: "p1", product_name: "example-product", reason: "no_sbom" }],
    },
  };

  it("lets an admin confirm a name from the row, and says which releases were not checked", async () => {
    const calls = mockFetch({
      [URL7]: [200, page],
      "GET /whoami": [200, { user: "op", scopes: ["admin"], can_write: true }],
      "POST /api/knowledge/psirt/aliases": [201, { alias: {}, matches_updated: true }],
    });
    renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByText("Name only")).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "PSIRT matching" })).toHaveTextContent("1 of 2 releases were not checked for matches");
    fireEvent.click(await screen.findByRole("button", { name: "Confirm that acme:libexample means libexample" }));
    fireEvent.change(screen.getByLabelText("Reason (required)"), { target: { value: "the same code" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Confirm the name" })).toBeNull());
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
    // The list is read again after the statement.
    await waitFor(() => expect(calls.filter((c) => c.url.includes("/psirt/alerts")).length).toBeGreaterThan(1));
  });

  it("shows no alias button to an operator who is not an admin", async () => {
    mockFetch({
      [URL7]: [200, page],
      "GET /whoami": [200, { user: "op", scopes: ["product:p1"], can_write: true }],
    });
    renderWithQuery(<PSIRTCard feeds={null} feedsError={false} />);
    expect(await screen.findByText("Name only")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("button", { name: /^Confirm that/ })).toBeNull());
    expect(screen.queryByRole("button", { name: /is not our/ })).toBeNull();
  });
});
