import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { coolDownSeconds, draftOf, hoursOf, policyPath, PolicyTable, RebuildPolicyEditor, type PolicyRecord, type RebuildPolicyKind } from "./rebuild-policy";
import { RebuildPolicies } from "@/routes/rebuild-policy";
import { mockFetch, renderWithQuery, type Reply } from "@/test/helpers";

const at = "2026-11-30T05:00:00Z";
const rec = (over: Partial<PolicyRecord> = {}): PolicyRecord => ({
  scope_kind: "installation",
  scope_id: "",
  version: 4,
  fix_required: true,
  severity_floor: "high",
  count_known_exploited: true,
  skip_decided: true,
  carrier_only: true,
  cool_down_seconds: 86400,
  mode: "ask",
  updated_at: at,
  updated_by: "operator",
  ...over,
});
const defaults = rec({ version: 0, updated_at: undefined, updated_by: undefined });
const gov = "/api/governance";
const editor = (kind: RebuildPolicyKind, id: string, canWrite = true) => (
  <RebuildPolicyEditor kind={kind} id={id} name="alpha" actor="alice" canWrite={canWrite} />
);

afterEach(() => vi.restoreAllMocks());

describe("small parts", () => {
  it("turns hours into seconds and refuses what is not a time", () => {
    expect(coolDownSeconds("24")).toEqual({ seconds: 86400 });
    expect(coolDownSeconds("0.5")).toEqual({ seconds: 1800 });
    expect(coolDownSeconds("0")).toEqual({ seconds: 0 });
    for (const bad of ["", " ", "-1", "soon", "8761"]) expect(coolDownSeconds(bad)).toHaveProperty("error");
    expect(hoursOf(5400)).toBe("1.5");
    expect(draftOf(rec({ cool_down_seconds: 3600, mode: "off" }))).toMatchObject({ cool_down_hours: "1", mode: "off" });
  });

  it("builds the path of each level", () => {
    expect(policyPath("installation", "")).toBe("/rebuild-policy");
    expect(policyPath("product", "p 1")).toBe("/products/p%201/rebuild-policy");
    expect(policyPath("release", "r1")).toBe("/releases/r1/rebuild-policy");
  });

  it("lists records with a name for a known id and a short id otherwise", () => {
    renderWithQuery(
      <PolicyTable
        caption="All levels"
        names={{ p1: "alpha" }}
        rows={[defaults, rec({ scope_kind: "product", scope_id: "p1", version: 2 }), rec({ scope_kind: "release", scope_id: "0123456789abcdef", version: 1, removed: true })]}
      />,
    );
    expect(screen.getByText("defaults")).toBeInTheDocument();
    expect(screen.getByText("alpha")).toBeInTheDocument();
    expect(screen.getByText("01234567")).toBeInTheDocument();
    expect(screen.getByText("removed")).toBeInTheDocument();
  });
});

describe("RebuildPolicyEditor", () => {
  it("shows the installation policy with its history and offers no removal", async () => {
    mockFetch({ [`GET ${gov}/rebuild-policy`]: [200, rec()], [`GET ${gov}/rebuild-policy/history`]: [200, [rec(), rec({ version: 3, mode: "off" })]] });
    renderWithQuery(editor("installation", ""));
    expect(await screen.findByText(/Version 4, saved by operator/)).toBeInTheDocument();
    expect(screen.getByLabelText("Mode")).toHaveValue("ask");
    expect(screen.getByLabelText("Severity floor")).toHaveValue("high");
    expect(screen.getByLabelText("Cool-down (hours)")).toHaveValue("24");
    expect(screen.getByLabelText(/Fix required/)).toBeChecked();
    expect(await screen.findByText("History")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove policy" })).toBeNull();
    expect(screen.getByText(/needs an admin key\./)).toBeInTheDocument();
  });

  it("says that the defaults are in force when nothing is stored", async () => {
    mockFetch({ [`GET ${gov}/rebuild-policy`]: [200, defaults], [`GET ${gov}/rebuild-policy/history`]: [200, []] });
    renderWithQuery(editor("installation", ""));
    expect(await screen.findByText("Nothing is stored yet: the shipped defaults are in force.")).toBeInTheDocument();
    expect(screen.queryByText("History")).toBeNull();
  });

  it("saves every field with the signed-in user", async () => {
    let stored: Reply = [404];
    const calls = mockFetch({
      [`GET ${gov}/products/p1/rebuild-policy`]: () => stored,
      [`GET ${gov}/products/p1/rebuild-policy/history`]: [200, []],
      [`PUT ${gov}/products/p1/rebuild-policy`]: () => {
        stored = [200, rec({ scope_kind: "product", scope_id: "p1", version: 1, mode: "off" })];
        return stored;
      },
    });
    renderWithQuery(editor("product", "p1"));
    expect(await screen.findByText(/No policy is stored on this product\. It takes the installation policy\./)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove policy" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "off" } });
    fireEvent.change(screen.getByLabelText("Severity floor"), { target: { value: "critical" } });
    fireEvent.change(screen.getByLabelText("Cool-down (hours)"), { target: { value: "48" } });
    for (const name of [/Fix required/, /Count known exploited/, /Skip decided/, /Carrier only/]) fireEvent.click(screen.getByLabelText(name));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("saved"));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      mode: "off",
      fix_required: false,
      severity_floor: "critical",
      count_known_exploited: false,
      skip_decided: false,
      carrier_only: false,
      cool_down_seconds: 172800,
      updated_by: "alice",
    });
    expect(await screen.findByText(/Stored here: version 1/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove policy" })).toBeEnabled();
  });

  it("refuses a bad cool-down without calling Governance, and shows Governance's own refusal", async () => {
    const calls = mockFetch({
      [`GET ${gov}/rebuild-policy`]: [200, rec()],
      [`GET ${gov}/rebuild-policy/history`]: [200, []],
      [`PUT ${gov}/rebuild-policy`]: [403, { detail: "admin scope is required" }],
    });
    renderWithQuery(editor("installation", ""));
    fireEvent.change(await screen.findByLabelText("Cool-down (hours)"), { target: { value: "soon" } });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText("not saved: the cool-down must be between 0 and 8760 hours")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    fireEvent.change(screen.getByLabelText("Cool-down (hours)"), { target: { value: "1" } });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText("not saved: admin scope is required")).toBeInTheDocument();
  });

  it("asks before it saves mode auto", async () => {
    const calls = mockFetch({
      [`GET ${gov}/rebuild-policy`]: [200, rec()],
      [`GET ${gov}/rebuild-policy/history`]: [200, []],
      [`PUT ${gov}/rebuild-policy`]: [200, rec({ mode: "auto", version: 5 })],
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    renderWithQuery(editor("installation", ""));
    fireEvent.change(await screen.findByLabelText("Mode"), { target: { value: "auto" } });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(confirm).toHaveBeenCalledOnce();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
    confirm.mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({ mode: "auto", updated_by: "alice" }));
  });

  it("shows what is in force for a release and removes its policy on a yes", async () => {
    const own = rec({ scope_kind: "release", scope_id: "r1", version: 2, mode: "ask" });
    let stored: Reply = [200, own];
    const inForce = {
      release_id: "r1",
      product_id: "p1",
      policy: own,
      installation_mode: "ask",
      mode_ceiling: "ask",
      mode_set_by: "installation",
      tags_applied: true,
      tag: { mode: "ask", tag: "rebuild:ask", level: "release" },
      effective_mode: "ask",
      effective_mode_set_by: "installation",
    };
    const calls = mockFetch({
      [`GET ${gov}/releases/r1/rebuild-policy`]: () => stored,
      [`GET ${gov}/releases/r1/rebuild-policy/history`]: [200, [own]],
      [`GET ${gov}/releases/r1/rebuild-policy/in-force`]: [200, inForce],
      [`DELETE ${gov}/releases/r1/rebuild-policy?updated_by=alice`]: () => {
        stored = [404];
        return [200, { ...own, removed: true }];
      },
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    renderWithQuery(editor("release", "r1"));
    expect(await screen.findByTestId("in-force")).toHaveTextContent(
      "In force for this release: the release policy, version 2. The policies allow at most ask (set by the installation policy). With the tags (tag rebuild:ask on the release) the mode is ask.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove policy" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    confirm.mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "Remove policy" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("removed"));
    expect(await screen.findByText(/No policy is stored on this release\./)).toBeInTheDocument();
  });

  it("says when a release has no rebuild tag, when the tags were not read, and when the read failed", async () => {
    const base = { release_id: "r1", product_id: "p1", policy: rec(), installation_mode: "auto", mode_ceiling: "ask", mode_set_by: "policy" };
    let answer: Reply = [200, { ...base, tags_applied: true, tag: { mode: "off" }, effective_mode: "off", effective_mode_set_by: "tag" }];
    mockFetch({
      [`GET ${gov}/releases/r1/rebuild-policy`]: [404],
      [`GET ${gov}/releases/r1/rebuild-policy/history`]: [200, []],
      [`GET ${gov}/releases/r1/rebuild-policy/in-force`]: () => answer,
      [`DELETE ${gov}/releases/r1/rebuild-policy?updated_by=alice`]: [404, { detail: "no policy is stored" }],
    });
    const first = renderWithQuery(editor("release", "r1"));
    expect(await screen.findByTestId("in-force")).toHaveTextContent("set by the policy in force). With the tags (no rebuild tag) the mode is off: a release with no rebuild tag takes no part.");
    first.unmount();
    answer = [200, { ...base, tags_applied: false }];
    const second = renderWithQuery(editor("release", "r1"));
    expect(await screen.findByTestId("in-force")).toHaveTextContent("The tags could not be read.");
    second.unmount();
    answer = [503, { detail: "the product could not be read" }];
    renderWithQuery(editor("release", "r1"));
    expect(await screen.findByText(/The policy in force could not be read: .*the product could not be read/)).toBeInTheDocument();
  });

  it("shows a failed removal, a failed read, and a read-only key", async () => {
    const own = rec({ scope_kind: "product", scope_id: "p1", version: 1 });
    mockFetch({
      [`GET ${gov}/products/p1/rebuild-policy`]: [200, own],
      [`GET ${gov}/products/p1/rebuild-policy/history`]: [200, [own]],
      [`DELETE ${gov}/products/p1/rebuild-policy?updated_by=alice`]: [403, { detail: "this key cannot change the product" }],
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const first = renderWithQuery(editor("product", "p1"));
    fireEvent.click(await screen.findByRole("button", { name: "Remove policy" }));
    expect(await screen.findByText("not removed: this key cannot change the product")).toBeInTheDocument();
    first.unmount();
    const second = renderWithQuery(editor("product", "p1", false));
    expect(await screen.findByRole("button", { name: "Save policy" })).toBeDisabled();
    second.unmount();
    mockFetch({ [`GET ${gov}/products/p1/rebuild-policy`]: [500, { detail: "database is down" }] });
    renderWithQuery(editor("product", "p1"));
    expect(await screen.findByText(/database is down/)).toBeInTheDocument();
  });
});

describe("RebuildPolicies page", () => {
  it("lists every policy in force with product names, and holds the installation form", async () => {
    mockFetch({
      "GET /whoami": [200, { user: "alice", can_write: true }],
      "GET /api/registry/products": [200, [{ id: "p1", name: "alpha" }]],
      [`GET ${gov}/rebuild-policies`]: [200, [rec(), rec({ scope_kind: "product", scope_id: "p1", version: 2, mode: "off" })]],
      [`GET ${gov}/rebuild-policy`]: [200, rec()],
      [`GET ${gov}/rebuild-policy/history`]: [200, []],
    });
    renderWithQuery(<RebuildPolicies />);
    expect(await screen.findByText("All levels")).toBeInTheDocument();
    expect(await screen.findByText("alpha")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Estate" })).toHaveAttribute("href", "#/estate");
    expect(await screen.findByText("Rebuild policy — installation")).toBeInTheDocument();
  });

  it("shows a failed list", async () => {
    mockFetch({ "GET /whoami": [200, { user: "alice", can_write: true }], [`GET ${gov}/rebuild-policies`]: [500, { detail: "database is down" }] });
    renderWithQuery(<RebuildPolicies />);
    expect(await screen.findByText(/database is down/)).toBeInTheDocument();
  });
});
