import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { groupAliases, opposites, PSIRTAliases } from "./psirt-aliases";
import type { PSIRTAlias } from "@/lib/queries";
import { mockFetch, renderWithQuery, type Routes } from "@/test/helpers";

const admin: Routes = { "GET /whoami": [200, { user: "alice", scopes: ["admin"], can_write: true }] };
const reader: Routes = { "GET /whoami": [200, { user: "bob", scopes: ["read"], can_write: false }] };
const LIST = "GET /api/knowledge/psirt/aliases?history=true";

const st = (id: number, name: string, state: PSIRTAlias["state"], at: string, ended?: Partial<PSIRTAlias>): PSIRTAlias => ({
  id,
  source_vendor: "acme",
  source_name: name,
  component_identity: `name:${name}`,
  state,
  actor_id: "key:k1 operator:alice",
  set_at: at,
  reason: `reason ${id}`,
  ...ended,
});

const rows = [
  st(1, "libfoo", "confirmed", "2026-12-01T09:00:00Z", { ended_at: "2026-12-02T09:00:00Z", ended_by: "key:k2", end_cause: "superseded" }),
  st(2, "libfoo", "rejected", "2026-12-02T09:00:00Z"),
  st(3, "libbar", "proposed", "2026-12-03T09:00:00Z"),
];

describe("groupAliases / opposites", () => {
  it("keeps one row per pair with its statement in force, newest first, and every statement as history", () => {
    const pairs = groupAliases(rows);
    expect(pairs.map((p) => p.current.id)).toEqual([3, 2]);
    expect(pairs[1]?.history.map((h) => h.id)).toEqual([2, 1]);
    expect(groupAliases([st(9, "x", "confirmed", "2026-12-01T00:00:00Z", { ended_at: "2026-12-02T00:00:00Z" })])).toEqual([]);
  });
  it("states the opposite", () => {
    expect(opposites("confirmed")).toEqual(["rejected"]);
    expect(opposites("rejected")).toEqual(["confirmed"]);
    expect(opposites("proposed")).toEqual(["confirmed", "rejected"]);
  });
});

describe("PSIRT aliases page", () => {
  it("is for admins only", async () => {
    const calls = mockFetch({ ...reader, [LIST]: [200, rows] });
    renderWithQuery(<PSIRTAliases />);
    expect(await screen.findByText(/only an admin may state one/)).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes("/psirt/aliases"))).toBe(false);
  });

  it("lists the pairs in force with who, when and why, shows a pair's history and takes back a wrong 'Not ours'", async () => {
    const calls = mockFetch({
      ...admin,
      [LIST]: [200, rows],
      "POST /api/knowledge/psirt/aliases": [201, { alias: st(4, "libfoo", "confirmed", "2026-12-08T09:00:00Z"), matches_updated: true }],
    });
    renderWithQuery(<PSIRTAliases />);
    const list = await screen.findByRole("list", { name: "Aliases in force" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    const foo = items[1]!;
    expect(within(foo).getByText("Not ours")).toBeInTheDocument();
    expect(within(foo).getByText(/key:k1 operator:alice, .*“reason 2”/)).toBeInTheDocument();

    fireEvent.click(within(foo).getByRole("button", { name: "History (2)" }));
    const hist = within(foo).getByRole("list", { name: "History of this pair" });
    expect(within(hist).getByText(/ended .* by key:k2 \(superseded\)/)).toBeInTheDocument();
    expect(within(hist).getByText(/in force/)).toBeInTheDocument();

    fireEvent.click(within(foo).getByRole("button", { name: "State the opposite" }));
    expect(within(foo).getByText(/New statement:/)).toHaveTextContent("New statement: Confirmed: ours");
    const record = within(foo).getByRole("button", { name: "Record" });
    expect(record).toBeDisabled();
    fireEvent.change(within(foo).getByLabelText("Why (required)"), { target: { value: "it is our libfoo after all" } });
    fireEvent.click(record);
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      source_vendor: "acme",
      source_name: "libfoo",
      component_identity: "name:libfoo",
      state: "confirmed",
      reason: "it is our libfoo after all",
    });
  });

  it("picks the state for a proposal, filters, cancels and shows a refused write", async () => {
    mockFetch({ ...admin, [LIST]: [200, rows], "POST /api/knowledge/psirt/aliases": [400, { title: "invalid alias", detail: "bad pair" }] });
    renderWithQuery(<PSIRTAliases />);
    const list = await screen.findByRole("list", { name: "Aliases in force" });
    const bar = within(list).getAllByRole("listitem")[0]!;
    fireEvent.click(within(bar).getByRole("button", { name: "State the opposite" }));
    fireEvent.change(within(bar).getByLabelText("New statement"), { target: { value: "rejected" } });
    fireEvent.change(within(bar).getByLabelText("Why (required)"), { target: { value: "another bar" } });
    fireEvent.click(within(bar).getByRole("button", { name: "Record" }));
    expect(await within(bar).findByRole("alert")).toHaveTextContent("bad pair");
    fireEvent.click(within(bar).getByRole("button", { name: "Cancel" }));
    expect(within(bar).queryByRole("button", { name: "Record" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Find a name"), { target: { value: "libbar" } });
    expect(within(screen.getByRole("list", { name: "Aliases in force" })).getAllByRole("listitem")).toHaveLength(1);
    fireEvent.change(screen.getByLabelText("Find a name"), { target: { value: "nothing" } });
    expect(screen.getByText("No alias matches")).toBeInTheDocument();
  });

  it("says when there is no alias, no list, or an error", async () => {
    mockFetch({ ...admin, [LIST]: [200, []] });
    const a = renderWithQuery(<PSIRTAliases />);
    expect(await screen.findByText("No alias yet")).toBeInTheDocument();
    a.unmount();
    mockFetch({ ...admin, [LIST]: [404] });
    const b = renderWithQuery(<PSIRTAliases />);
    expect(await screen.findByText("No alias list")).toBeInTheDocument();
    b.unmount();
    mockFetch({ ...admin, [LIST]: [500, { title: "boom" }] });
    renderWithQuery(<PSIRTAliases />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});
