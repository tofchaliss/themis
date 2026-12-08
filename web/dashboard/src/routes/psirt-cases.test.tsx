import { afterEach, describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { PSIRTCases } from "./psirt-cases";
import { PSIRTCaseView } from "./psirt-case";
import { exposuresOf, groupHistory, type PSIRTCase, type PSIRTCaseEvent, type PSIRTWorkstream } from "@/lib/psirt-cases";
import { mockFetch, renderWithQuery, type Routes } from "@/test/helpers";

const at = "2026-12-04T09:00:00Z";
const adminUser: Routes = { "GET /whoami": [200, { user: "jane", scopes: ["admin"], can_write: true }] };
const reader: Routes = { "GET /whoami": [200, { user: "sam", scopes: ["read"], can_write: false }] };

const summary = (id: string, cve: string, state: string, extra: object = {}) => ({
  id,
  issue: { kind: "cve", key: cve },
  state,
  owner: "",
  opened_how: "person",
  opened_at: at,
  updated_at: at,
  workstreams: 2,
  workstreams_not_done: 1,
  exposures: 3,
  findings: 1,
  ...extra,
});

const ruleOff = { in_force: { version: 0, enabled: false, on_severity: false, on_known_exploited: false }, history: [] };
const ruleOn = {
  in_force: { version: 2, enabled: true, on_severity: false, on_known_exploited: true, set_by: "key:k1", set_at: at, note: "start" },
  history: [
    { version: 2, enabled: true, on_severity: false, on_known_exploited: true, set_by: "key:k1", set_at: at, note: "start" },
    { version: 1, enabled: false, on_severity: false, on_known_exploited: false, set_by: "key:k1", set_at: at },
  ],
};

afterEach(() => {
  window.location.hash = "";
});

describe("PSIRT cases", () => {
  it("lists the cases, open ones by default, and filters by state", async () => {
    mockFetch({
      ...reader,
      "GET /api/governance/psirt/cases": [
        200,
        [
          summary("c1", "CVE-2026-0001", "intake"),
          summary("c2", "CVE-2026-0002", "closed", { owner: "lee", closed_reason: "all_not_affected", closed_at: at, opened_how: "rule" }),
        ],
      ],
      "GET /api/governance/psirt/case-rule": [200, ruleOff],
      "GET /api/governance/psirt/case-signals?limit=50": [200, []],
    });
    renderWithQuery(<PSIRTCases />);
    expect(await screen.findByRole("link", { name: "CVE-2026-0001" })).toHaveAttribute("href", "#/psirt/cases/c1");
    expect(screen.getByText("1 open, 1 closed")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "CVE-2026-0002" })).not.toBeInTheDocument();
    expect(screen.getByText("nobody yet")).toBeInTheDocument();
    expect(screen.getByText("(1 not done)")).toBeInTheDocument();
    // A reader sees the rule and cannot open a case or set the rule.
    expect(await screen.findByText(/Nobody has set it yet, so it is off/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open case" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save the rule" })).not.toBeInTheDocument();
    expect(await screen.findByText("Nothing recorded yet")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "closed" } });
    expect(screen.getByRole("link", { name: "CVE-2026-0002" })).toBeInTheDocument();
    expect(screen.getByText(/all not affected,/)).toBeInTheDocument();
    expect(screen.getByText("by a rule")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "assessment" } });
    expect(screen.getByText("No case in this state")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show"), { target: { value: "all" } });
    expect(screen.getAllByRole("link", { name: /CVE-2026-000/ })).toHaveLength(2);
  });

  it("says when there is no case, when the node is older, and when it did not answer", async () => {
    mockFetch({ ...adminUser, "GET /api/governance/psirt/cases": [200, []], "GET /api/governance/psirt/case-rule": [404] });
    const a = renderWithQuery(<PSIRTCases />);
    expect(await screen.findByText("No case yet")).toBeInTheDocument();
    expect(await screen.findByText("Open the first one below.")).toBeInTheDocument();
    expect(screen.queryByText("The case rule")).not.toBeInTheDocument();
    a.unmount();

    mockFetch({ ...adminUser, "GET /api/governance/psirt/cases": [404] });
    const b = renderWithQuery(<PSIRTCases />);
    expect(await screen.findByText("PSIRT cases are not available")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open case" })).not.toBeInTheDocument();
    b.unmount();

    mockFetch({ ...reader, "GET /api/governance/psirt/cases": [502], "GET /api/governance/psirt/case-rule": [500, { detail: "the rule could not be read" }] });
    renderWithQuery(<PSIRTCases />);
    expect(await screen.findByText(/governance node did not answer/i)).toBeInTheDocument();
    expect(await screen.findByText(/the rule could not be read/)).toBeInTheDocument();
  });

  it("opens a case, and points at the existing one when the CVE has a case", async () => {
    const calls = mockFetch({
      ...adminUser,
      "GET /api/governance/psirt/cases": [200, []],
      "GET /api/governance/psirt/case-rule": [200, ruleOff],
      "GET /api/governance/psirt/case-signals?limit=50": [200, []],
      "POST /api/governance/psirt/cases": (b) =>
        (b as { cve: string }).cve === "CVE-2026-0009"
          ? [201, { case: { id: "c9" }, sources: { candidates_read: true, unplaced_findings: [] } }]
          : [409, { title: "exists", detail: "the CVE already has a case", case_id: "c1", state: "intake" }],
    });
    renderWithQuery(<PSIRTCases />);
    const cve = await screen.findByLabelText("CVE");
    fireEvent.change(cve, { target: { value: " CVE-2026-0001 " } });
    fireEvent.change(screen.getByLabelText("What prompted it"), { target: { value: "a customer asked" } });
    fireEvent.click(screen.getByRole("button", { name: "Open case" }));
    expect(await screen.findByText(/the CVE already has a case/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the existing case" })).toHaveAttribute("href", "#/psirt/cases/c1");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ cve: "CVE-2026-0001", owner: "", note: "a customer asked" });

    fireEvent.change(cve, { target: { value: "CVE-2026-0009" } });
    fireEvent.click(screen.getByRole("button", { name: "Open case" }));
    await waitFor(() => expect(window.location.hash).toBe("#/psirt/cases/c9"));
  });

  it("shows the rule, lets an admin set it, and shows a refusal", async () => {
    let saved: unknown = null;
    mockFetch({
      ...adminUser,
      "GET /api/governance/psirt/cases": [200, []],
      "GET /api/governance/psirt/case-rule": [200, ruleOn],
      "GET /api/governance/psirt/case-signals?limit=50": [200, []],
      "PUT /api/governance/psirt/case-rule": (b) => {
        saved = b;
        return (b as { on_severity: boolean; on_known_exploited: boolean; enabled: boolean }).enabled &&
          !(b as { on_severity: boolean }).on_severity &&
          !(b as { on_known_exploited: boolean }).on_known_exploited
          ? [400, { detail: "a rule that is on names at least one trigger" }]
          : [200, ruleOn];
      },
    });
    renderWithQuery(<PSIRTCases />);
    const form = await screen.findByRole("form", { name: "Case rule" });
    expect(screen.getByText(/Setting 2, by key:k1/)).toBeInTheDocument();
    const history = screen.getByRole("list", { name: "Rule history" });
    expect(within(history).getByText(/on: known exploited · key:k1/)).toBeInTheDocument();
    expect(within(history).getByText(/off · key:k1/)).toBeInTheDocument();

    const [enabled, severity, exploited] = within(form).getAllByRole("checkbox") as HTMLInputElement[];
    expect(enabled?.checked && exploited?.checked && !severity?.checked).toBe(true);
    fireEvent.click(exploited as HTMLInputElement);
    fireEvent.click(within(form).getByRole("button", { name: "Save the rule" }));
    expect(await within(form).findByText(/names at least one trigger/)).toBeInTheDocument();

    fireEvent.click(severity as HTMLInputElement);
    fireEvent.change(within(form).getByLabelText("Note"), { target: { value: " also high " } });
    fireEvent.click(within(form).getByRole("button", { name: "Save the rule" }));
    await waitFor(() => expect(saved).toEqual({ enabled: true, on_severity: true, on_known_exploited: false, note: "also high" }));
  });

  it("lists what happened and what came of it", async () => {
    mockFetch({
      ...reader,
      "GET /api/governance/psirt/cases": [200, []],
      "GET /api/governance/psirt/case-rule": [200, ruleOn],
      "GET /api/governance/psirt/case-signals?limit=50": [
        200,
        [
          { id: 3, cve: "CVE-2026-0003", kind: "match", finding_id: "f3", noted_at: at, settled: false },
          { id: 2, cve: "CVE-2026-0002", kind: "known_exploited", from: "false", to: "true", noted_at: at, settled: true, settled_at: at, outcome: "opened", reason: "known_exploited: known exploited", case_id: "c2" },
          { id: 1, cve: "CVE-2026-0001", kind: "severity", from: "medium", to: "", noted_at: at, settled: true, settled_at: at, outcome: "none", reason: "the severity did not rise to High or Critical" },
        ],
      ],
    });
    renderWithQuery(<PSIRTCases />);
    expect(await screen.findByText("new match")).toBeInTheDocument();
    expect(screen.getByText("waiting")).toBeInTheDocument();
    expect(screen.getByText("opened")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "case" })).toHaveAttribute("href", "#/psirt/cases/c2");
    expect(screen.getByText("false → true")).toBeInTheDocument();
    expect(screen.getByText("medium → nothing")).toBeInTheDocument();
    expect(screen.getByText("nothing")).toBeInTheDocument();
    expect(screen.getByText("the severity did not rise to High or Critical")).toBeInTheDocument();
  });

  it("names a failed read of the signals", async () => {
    mockFetch({
      ...reader,
      "GET /api/governance/psirt/cases": [200, []],
      "GET /api/governance/psirt/case-rule": [200, ruleOff],
      "GET /api/governance/psirt/case-signals?limit=50": [500, { detail: "the signals could not be read" }],
    });
    renderWithQuery(<PSIRTCases />);
    expect(await screen.findByText(/the signals could not be read/)).toBeInTheDocument();
  });
});

const ev = (seq: number, kind: string, extra: Partial<PSIRTCaseEvent> = {}): PSIRTCaseEvent => ({ seq, at, actor: "key:k1", kind, ...extra });

const exposure = (release: string, key: string, evidence: string, extra: object = {}) => ({
  release_id: release,
  component_key: key,
  component_name: key.replace(/^.*\//, ""),
  evidence,
  version_status: "unknown",
  in_force: true,
  added_at: at,
  ...extra,
});

const openCase = (extra: object = {}): PSIRTCase =>
  ({
    id: "c1",
    issue: { kind: "cve", key: "CVE-2026-0001" },
    state: "intake",
    owner: "",
    version: 3,
    opening: { how: "person", by: "key:k1", at, on: "match", note: "from the queue" },
    workstreams: [
      {
        product_id: "p1",
        product_name: "first",
        owner: "",
        state: "open",
        ticket: "",
        added_at: at,
        exposures: [
          exposure("rel-b", "name:lib", "name"),
          exposure("rel-a", "pkg:generic/lib@1.0", "match", { component_purl: "pkg:generic/lib@1.0", version_status: "affected", finding_id: "f1" }),
          exposure("rel-a", "pkg:generic/gone@1", "identity", { in_force: false, ended_at: at, version_status: "cannot_tell" }),
        ],
      },
      { product_id: "p2", product_name: "", owner: "pat", state: "done", ticket: "T-7", added_at: at, exposures: [] },
    ],
    dispositions: [],
    history: [
      ev(1, "opened", { note: "from the queue" }),
      ev(2, "workstream_added", { product_id: "p1" }),
      ev(3, "exposure_added", { product_id: "p1" }),
      ev(4, "finding_linked", { product_id: "p1" }),
      ev(5, "exposure_added", { product_id: "p1" }),
      { seq: 6, at: "2026-12-04T10:00:00Z", actor: "jane", kind: "workstream_owner_set", product_id: "p2", from: "", to: "pat" },
    ],
    ...extra,
  }) as PSIRTCase;

describe("PSIRT case history and exposures", () => {
  it("counts what one act did to many exposures, newest act first", () => {
    const groups = groupHistory(openCase().history, new Map([["p2", "second"]]));
    expect(groups).toHaveLength(2);
    expect(groups[0]).toEqual({ at: "2026-12-04T10:00:00Z", actor: "jane", lines: [{ text: "workstream owner set (second) nothing → pat", count: 1 }] });
    expect(groups[1]?.lines).toEqual([
      { text: "opened: from the queue", count: 1 },
      { text: "workstream added", count: 1 },
      { text: "exposure added", count: 2 },
      { text: "finding linked", count: 1 },
    ]);
    expect(groupHistory([ev(1, "state_moved", { product_id: "px", from: "intake", to: "" })])[0]?.lines[0]?.text).toBe("state moved (px) intake → nothing");
  });

  it("lists the engine's matches first and hides ended ties until asked", () => {
    const w = openCase().workstreams[0] as PSIRTWorkstream;
    expect(exposuresOf(w, false).map((e) => e.component_key)).toEqual(["pkg:generic/lib@1.0", "name:lib"]);
    expect(exposuresOf(w, true).map((e) => e.component_key)).toEqual(["pkg:generic/lib@1.0", "pkg:generic/gone@1", "name:lib"]);
  });
});

const registry: Routes = {
  "GET /api/registry/releases/rel-a": [200, { id: "rel-a", project_id: "j1", version: "1.0" }],
  "GET /api/registry/projects/j1": [200, { id: "j1", name: "alpha" }],
  "GET /api/registry/releases/rel-b": [404],
};

describe("PSIRT case", () => {
  it("shows one case whole to a reader, with no write control", async () => {
    mockFetch({ ...reader, ...registry, "GET /api/governance/psirt/cases/c1": [200, openCase()] });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    expect(await screen.findByRole("link", { name: "CVE-2026-0001" })).toHaveAttribute("href", "#/cve/CVE-2026-0001");
    expect(screen.getByText("Case owner: nobody yet.")).toBeInTheDocument();
    expect(screen.getByText(/by key:k1, on an engine match\./)).toHaveTextContent("Note: from the queue");
    expect(await screen.findByRole("link", { name: "alpha 1.0" })).toHaveAttribute("href", "#/release/rel-a?v=1.0");
    expect(screen.getByText("Themis match")).toBeInTheDocument();
    expect(screen.getByText("name alike")).toBeInTheDocument();
    expect(screen.getByText("affected")).toBeInTheDocument();
    expect(screen.getByText("not judged")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Finding of CVE-2026-0001 on rel-a" })).toHaveAttribute("href", "#/decide/f1?rel=rel-a");
    expect(screen.getByText("none")).toBeInTheDocument();
    // The second product has no name and nothing tied: its id, and a plain statement.
    expect(screen.getByText("p2")).toBeInTheDocument();
    expect(screen.getByText("Nothing ties this product to the CVE now.")).toBeInTheDocument();
    expect(screen.getByText(/Owner: pat · Ticket: T-7/)).toBeInTheDocument();
    // An ended tie is one click away.
    fireEvent.click(screen.getByRole("button", { name: "Show 1 ended" }));
    expect(screen.getByText("same package")).toBeInTheDocument();
    expect(screen.getByText("cannot tell")).toBeInTheDocument();
    expect(screen.getByText(/^ended /)).toBeInTheDocument();
    // The history is grouped.
    const history = screen.getByRole("list", { name: "Case history" });
    expect(within(history).getByText("2 × exposure added")).toBeInTheDocument();
    expect(within(history).getByText("workstream owner set (p2) nothing → pat")).toBeInTheDocument();
    for (const name of ["Set owner", "Move", "Refresh", "Close…", "Save", "Reopen"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it("shows a case a rule opened, and a closed one with its accounts", async () => {
    mockFetch({
      ...reader,
      "GET /api/governance/psirt/cases/c1": [
        200,
        openCase({
          state: "closed",
          owner: "lee",
          opening: { how: "rule", by: "system:psirt-case", at, on: "candidate", rule: "case-rule v2", trigger: "known_exploited", value: "known exploited", read_from: "the exploit signals" },
          closure: { reason: "duplicate", evidence: "Same issue.", duplicate_of: "c0", by: "lee", at },
          workstreams: [{ product_id: "p1", product_name: "first", owner: "", state: "open", ticket: "", added_at: at, exposures: [exposure("rel-a", "k", "alias", { in_force: false, ended_at: at })] }],
          dispositions: [
            { product_id: "p1", version: 2, code: "work_in_tickets", state_at_close: "open", reason: "moved to the other case", evidence_refs: ["T-1", "T-2"], recorded_by: "lee", recorded_at: at, current: true },
            { product_id: "px", version: 1, state_at_close: "assessed", reason: "first try", evidence_refs: [], recorded_by: "lee", recorded_at: at, superseded_at: at, current: false },
          ],
        }),
      ],
    });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    expect(await screen.findByText(/by the rule \(case-rule v2\), on candidates only\./)).toHaveTextContent(
      "Trigger: known exploited, value known exploited, read from the exploit signals.",
    );
    expect(screen.getByText(/Closed .* by lee: duplicate\. Same issue\./)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "The case that stays" })).toHaveAttribute("href", "#/psirt/cases/c0");
    expect(screen.getByText("Every tie of this product has ended.")).toBeInTheDocument();
    expect(screen.getByText(/moved to the other case/)).toHaveTextContent("first, version 2 (open at the close), work in tickets: moved");
    expect(screen.getByText(/moved to the other case/)).toHaveTextContent("Rests on: T-1, T-2.");
    expect(screen.getByText(/first try/)).toHaveTextContent("px, version 1 (assessed at the close): first try lee");
    expect(screen.getByText(/first try/)).toHaveTextContent("(superseded)");
  });

  it("says when another open case is about the same issue", async () => {
    mockFetch({ ...reader, "GET /api/governance/psirt/cases/c1": [200, openCase({ open_duplicates: [{ id: "c2", issue_id: "i2", state: "intake" }] })] });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    const note = await screen.findByRole("note");
    expect(note).toHaveTextContent("Another open case is about the same issue: c2. An admin consolidates the two");
    expect(within(note).getByRole("link", { name: "c2" })).toHaveAttribute("href", "#/psirt/cases/c2");
  });

  it("says when a case opened on nothing has no product, when there is no such case, and when the node is down", async () => {
    mockFetch({ ...reader, "GET /api/governance/psirt/cases/c1": [200, openCase({ workstreams: [], opening: { how: "person", by: "sam", at, on: "nothing" } })] });
    const a = renderWithQuery(<PSIRTCaseView id="c1" />);
    expect(await screen.findByText("No product is tied to this CVE")).toBeInTheDocument();
    expect(screen.getByText(/by sam, on nothing it was tied to\./)).toBeInTheDocument();
    a.unmount();

    mockFetch({ ...reader, "GET /api/governance/psirt/cases/nope": [404] });
    const b = renderWithQuery(<PSIRTCaseView id="nope" />);
    expect(await screen.findByText("No such case")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to the cases" })).toHaveAttribute("href", "#/psirt/cases");
    b.unmount();

    mockFetch({ ...reader, "GET /api/governance/psirt/cases/c1": [502] });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    expect(await screen.findByText(/governance node did not answer/i)).toBeInTheDocument();
  });

  it("lets an admin set the owner, move the state, refresh and work a workstream", async () => {
    const calls = mockFetch({
      ...adminUser,
      ...registry,
      "GET /api/governance/psirt/cases/c1": [200, openCase()],
      "POST /api/governance/psirt/cases/c1/owner": [200, openCase({ owner: "lee" })],
      "POST /api/governance/psirt/cases/c1/state": [409, { detail: "the case is closed" }],
      "POST /api/governance/psirt/cases/c1/refresh": [
        200,
        { case: openCase(), sources: { candidates_read: false, candidates_error: "knowledge is down", unplaced_findings: ["f8", "f9"] } },
      ],
      "POST /api/governance/psirt/cases/c1/workstreams/p1": [200, openCase()],
    });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    const sent = (path: string) => calls.filter((c) => c.method === "POST" && c.url.endsWith(path)).map((c) => c.body);

    fireEvent.change(await screen.findByLabelText("Case owner"), { target: { value: " lee " } });
    fireEvent.click(screen.getByRole("button", { name: "Set owner" }));
    await waitFor(() => expect(sent("/owner")).toEqual([{ owner: "lee" }]));
    expect(await screen.findByText("Saved.")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("State"), { target: { value: "assessment" } });
    fireEvent.click(screen.getByRole("button", { name: "Move" }));
    expect(await screen.findByText("the case is closed")).toBeInTheDocument();
    expect(sent("/state")).toEqual([{ state: "assessment" }]);

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    const notes = await screen.findByRole("status", { name: "What could not be read" });
    expect(notes).toHaveTextContent("Knowledge's candidates could not be read (knowledge is down).");
    expect(notes).toHaveTextContent("2 Finding(s) sit on a release whose product Themis could not name, so no workstream took them: f8, f9.");

    const ws = screen.getByRole("form", { name: "Workstream of first" });
    fireEvent.change(within(ws).getByLabelText("Product owner"), { target: { value: "pat" } });
    fireEvent.change(within(ws).getByLabelText("Progress"), { target: { value: "remediation_linked" } });
    fireEvent.change(within(ws).getByLabelText("Ticket"), { target: { value: "T-9" } });
    fireEvent.click(within(ws).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent("/workstreams/p1")).toEqual([{ owner: "pat", state: "remediation_linked", ticket: "T-9" }]));
  });

  it("shows everything that stands in the way of a close, then closes with the accounts", async () => {
    let refuse = true;
    const calls = mockFetch({
      ...adminUser,
      ...registry,
      "GET /api/governance/psirt/cases/c1": [200, openCase({ owner: "lee" })],
      "POST /api/governance/psirt/cases/c1/close": () =>
        refuse
          ? [409, { title: "refused", detail: "the case cannot be closed", no_owner: true, undecided_findings: ["f1"], products_without_ticket: ["p1"], workstreams_unaccounted: ["p1"] }]
          : [200, { case: openCase({ state: "closed" }), sources: { candidates_read: true, unplaced_findings: [] } }],
    });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Close…" }));
    const form = screen.getByRole("form", { name: "Close the case" });
    // Only the workstream that is not done asks for an account.
    expect(within(form).getByLabelText("Account for first")).toBeInTheDocument();
    expect(within(form).queryByLabelText("Account for p2")).not.toBeInTheDocument();
    fireEvent.change(within(form).getByLabelText(/Evidence/), { target: { value: " all ruled out " } });
    fireEvent.click(within(form).getByRole("button", { name: "Close the case" }));
    const alert = await within(form).findByRole("alert");
    expect(alert).toHaveTextContent("The case has no owner.");
    expect(alert).toHaveTextContent("1 linked Finding(s) have no decision.");
    expect(alert).toHaveTextContent("1 product(s) have a Finding decided affected and no ticket linked.");
    expect(alert).toHaveTextContent("1 workstream(s) are not done and have no account in this close.");
    expect(calls.find((c) => c.url.endsWith("/close"))?.body).toEqual({ reason: "no_exposure_confirmed", evidence: "all ruled out", dispositions: [] });

    refuse = false;
    fireEvent.change(within(form).getByLabelText("Reason"), { target: { value: "duplicate" } });
    fireEvent.change(within(form).getByLabelText(/The case that stays/), { target: { value: " c0 " } });
    fireEvent.change(within(form).getByLabelText("Code for first"), { target: { value: "work_in_tickets" } });
    fireEvent.change(within(form).getByLabelText("Account for first"), { target: { value: " handled there " } });
    fireEvent.change(within(form).getByLabelText("What the account for first rests on"), { target: { value: "T-1, T-2" } });
    fireEvent.click(within(form).getByRole("button", { name: "Close the case" }));
    await waitFor(() => expect(screen.queryByRole("form", { name: "Close the case" })).not.toBeInTheDocument());
    expect(calls.filter((c) => c.url.endsWith("/close"))[1]?.body).toEqual({
      reason: "duplicate",
      evidence: "all ruled out",
      duplicate_of: "c0",
      dispositions: [{ product_id: "p1", code: "work_in_tickets", reason: "handled there", evidence_refs: ["T-1", "T-2"] }],
    });
  });

  it("shows another refusal of a close as it came, and lets the admin step back", async () => {
    mockFetch({
      ...adminUser,
      ...registry,
      "GET /api/governance/psirt/cases/c1": [200, openCase()],
      "POST /api/governance/psirt/cases/c1/close": [400, { detail: "a close needs its evidence" }],
    });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Close…" }));
    fireEvent.change(screen.getByLabelText(/Evidence/), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Close the case" }));
    expect(await screen.findByText("a close needs its evidence")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Close…" })).toBeInTheDocument();
  });

  it("lets an admin reopen a closed case with the reason", async () => {
    const calls = mockFetch({
      ...adminUser,
      "GET /api/governance/psirt/cases/c1": [200, openCase({ state: "closed", workstreams: [], closure: { reason: "all_not_affected", evidence: "ruled out", by: "lee", at } })],
      "POST /api/governance/psirt/cases/c1/reopen": [200, { case: openCase(), sources: { candidates_read: true, unplaced_findings: [] } }],
    });
    renderWithQuery(<PSIRTCaseView id="c1" />);
    const form = await screen.findByRole("form", { name: "Reopen the case" });
    expect(screen.queryByRole("button", { name: "Close…" })).not.toBeInTheDocument();
    fireEvent.change(within(form).getByRole("textbox"), { target: { value: " a new report " } });
    fireEvent.click(within(form).getByRole("button", { name: "Reopen" }));
    await waitFor(() => expect(calls.find((c) => c.url.endsWith("/reopen"))?.body).toEqual({ reason: "a new report" }));
    expect(screen.queryByRole("status", { name: "What could not be read" })).not.toBeInTheDocument();
  });
});
