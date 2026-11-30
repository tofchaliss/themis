import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { BuildConnectionEditor, connectionOf, draftOf, EMPTY_DRAFT, type Connection, type ConnectionDraft, type JobDraft, type ParamDraft } from "./build-connection";
import { mockFetch, renderWithQuery, type Reply } from "@/test/helpers";

const at = "2026-11-30T12:00:00Z";
const connection: Connection = {
  server_url: "https://ci.example",
  jobs: { "team/build-image": { parameters: { BRANCH: { rule: "branch", required: true }, MODE: { rule: "enum", values: ["full", "quick"] }, NOTE: { rule: "text", max_len: 80 } } } },
};
const saved = { product_id: "p1", revision: 1, removed: false, actor: "operator", recorded_at: at, sha256: "0123456789abcdef", connection };
const removed = { product_id: "p1", revision: 2, removed: true, actor: "operator", recorded_at: at };
const base = "/api/registry/products/p1/build-connection";
const editor = (canWrite = true) => <BuildConnectionEditor id="p1" name="example-product" actor="alice" canWrite={canWrite} />;

afterEach(() => vi.restoreAllMocks());

describe("connectionOf", () => {
  const job: JobDraft = {
    name: " team/build-image ",
    params: [
      { name: "BRANCH", rule: "branch", required: true, max_len: "", values: "" },
      { name: "MODE", rule: "enum", required: false, max_len: "", values: "full, quick, " },
      { name: "NOTE", rule: "text", required: false, max_len: "80", values: "ignored" },
    ],
  };
  const good: ConnectionDraft = { server_url: " https://ci.example ", jobs: [job] };
  const x: ParamDraft = { name: "X", rule: "text", required: false, max_len: "", values: "" };

  it("builds what is sent, and reads it back into the same form", () => {
    expect(connectionOf(good)).toEqual({ connection });
    expect(connectionOf(draftOf(connection))).toEqual({ connection });
  });

  it("names the first thing that is wrong", () => {
    const withParam = (p: Partial<ParamDraft>): ConnectionDraft => ({ server_url: "https://ci.example", jobs: [{ name: "a", params: [{ ...x, ...p }] }] });
    const bad: [ConnectionDraft, RegExp][] = [
      [{ ...good, server_url: " " }, /address of the build server is empty/],
      [{ ...good, jobs: [] }, /at least one job/],
      [EMPTY_DRAFT, /address/],
      [{ ...good, jobs: [{ name: "", params: [] }] }, /a job has no name/],
      [{ ...good, jobs: [job, job] }, /listed twice/],
      [withParam({ name: " " }), /a parameter has no name/],
      [{ server_url: "https://ci.example", jobs: [{ name: "a", params: [x, x] }] }, /parameter X is listed twice/],
      [withParam({ max_len: "abc" }), /whole number from 1 to 1024/],
      [withParam({ max_len: "2000" }), /whole number from 1 to 1024/],
      [withParam({ rule: "enum", values: " , " }), /needs its values/],
    ];
    for (const [draft, want] of bad) {
      const got = connectionOf(draft);
      expect("error" in got && got.error).toMatch(want);
    }
  });
});

describe("BuildConnectionEditor", () => {
  it("shows the stored connection as a form, its history, and the no-secrets rule", async () => {
    mockFetch({ [`GET ${base}`]: [200, { current: saved, history: [saved] }] });
    renderWithQuery(editor());
    expect(await screen.findByText(/Stored: revision 1, saved by operator/)).toBeInTheDocument();
    expect(screen.getByLabelText("Build server address")).toHaveValue("https://ci.example");
    expect(screen.getByLabelText("Job name")).toHaveValue("team/build-image");
    expect(screen.getByLabelText("Job 1 parameter 1 name")).toHaveValue("BRANCH");
    expect(screen.getByLabelText("Job 1 parameter 1 required")).toBeChecked();
    expect(screen.getByLabelText("Job 1 parameter 2 values")).toHaveValue("full, quick");
    expect(screen.getByLabelText("Job 1 parameter 3 values")).toBeDisabled();
    expect(screen.getByLabelText("Job 1 parameter 3 longest length")).toHaveValue("80");
    expect(screen.getByText("No secrets here.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove connection" })).toBeEnabled();
  });

  it("builds a connection from an empty form and saves it with the signed-in user", async () => {
    let stored: Reply = [200, { history: [] }];
    const calls = mockFetch({
      [`GET ${base}`]: () => stored,
      [`PUT ${base}`]: () => {
        stored = [200, { current: saved, history: [saved] }];
        return [200, saved];
      },
    });
    renderWithQuery(editor());
    expect(await screen.findByText(/No build connection is stored for this product/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove connection" })).toBeNull();

    // An empty form is refused here, without a call.
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    expect(await screen.findByText("not saved: the address of the build server is empty")).toBeInTheDocument();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);

    fireEvent.change(screen.getByLabelText("Build server address"), { target: { value: "https://ci.example" } });
    fireEvent.change(screen.getByLabelText("Job name"), { target: { value: "team/build-image" } });
    expect(screen.getByText("This job takes no parameter from a build profile.")).toBeInTheDocument();
    for (let i = 0; i < 4; i++) fireEvent.click(screen.getByRole("button", { name: "Add parameter to job 1" }));
    fireEvent.change(screen.getByLabelText("Job 1 parameter 1 name"), { target: { value: "BRANCH" } });
    fireEvent.change(screen.getByLabelText("Job 1 parameter 1 rule"), { target: { value: "branch" } });
    fireEvent.click(screen.getByLabelText("Job 1 parameter 1 required"));
    fireEvent.change(screen.getByLabelText("Job 1 parameter 2 name"), { target: { value: "MODE" } });
    fireEvent.change(screen.getByLabelText("Job 1 parameter 2 rule"), { target: { value: "enum" } });
    fireEvent.change(screen.getByLabelText("Job 1 parameter 2 values"), { target: { value: "full, quick" } });
    fireEvent.change(screen.getByLabelText("Job 1 parameter 3 name"), { target: { value: "NOTE" } });
    fireEvent.change(screen.getByLabelText("Job 1 parameter 3 longest length"), { target: { value: "80" } });
    fireEvent.click(screen.getByRole("button", { name: "Remove parameter 4 of job 1" }));
    // A second job is added and taken away again.
    fireEvent.click(screen.getByRole("button", { name: "Add job" }));
    expect(screen.getAllByLabelText("Job name")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Remove job 2" }));

    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("saved"));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ connection, actor: "alice" });
    expect(await screen.findByText(/Stored: revision 1/)).toBeInTheDocument();
  });

  it("warns about a plain http address, and still saves it", async () => {
    const calls = mockFetch({ [`GET ${base}`]: [200, { current: saved, history: [saved] }], [`PUT ${base}`]: [200, saved] });
    renderWithQuery(editor());
    const input = await screen.findByLabelText("Build server address");
    expect(screen.queryByRole("alert")).toBeNull();
    fireEvent.change(input, { target: { value: "http://ci.example:8080" } });
    expect(screen.getByRole("alert")).toHaveTextContent(/plain http/);
    fireEvent.click(screen.getByRole("button", { name: "Save connection" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect((calls.find((c) => c.method === "PUT")?.body as { connection: Connection }).connection.server_url).toBe("http://ci.example:8080");
  });

  it("shows the Registry's refusal as it came", async () => {
    mockFetch({ [`GET ${base}`]: [200, { current: saved, history: [saved] }], [`PUT ${base}`]: [400, { detail: "server_url must be https" }] });
    renderWithQuery(editor());
    fireEvent.click(await screen.findByRole("button", { name: "Save connection" }));
    expect(await screen.findByText("not saved: server_url must be https")).toBeInTheDocument();
  });

  it("removes only after a yes, with the actor in the query", async () => {
    let stored: Reply = [200, { current: saved, history: [saved] }];
    const calls = mockFetch({
      [`GET ${base}`]: () => stored,
      [`DELETE ${base}?actor=alice`]: () => {
        stored = [200, { history: [removed, saved] }];
        return [200, removed];
      },
    });
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    renderWithQuery(editor());
    fireEvent.click(await screen.findByRole("button", { name: "Remove connection" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    ask.mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "Remove connection" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("removed"));
    expect(await screen.findByText(/No build connection is stored for this product/)).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(3);
  });

  it("says when a removal is refused", async () => {
    mockFetch({ [`GET ${base}`]: [200, { current: saved, history: [saved] }], [`DELETE ${base}?actor=alice`]: [403, { detail: "not your product" }] });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderWithQuery(editor());
    fireEvent.click(await screen.findByRole("button", { name: "Remove connection" }));
    expect(await screen.findByText("not removed: not your product")).toBeInTheDocument();
  });

  it("disables writing for a read-only key, and says when the Registry is too old", async () => {
    mockFetch({ [`GET ${base}`]: [200, { current: saved, history: [saved] }] });
    const { unmount } = renderWithQuery(editor(false));
    expect(await screen.findByRole("button", { name: "Save connection" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Remove connection" })).toBeDisabled();
    expect(screen.getByLabelText("Build server address")).toBeDisabled();
    unmount();
    mockFetch({ [`GET ${base}`]: [404, {}] });
    renderWithQuery(editor());
    expect(await screen.findByText(/no build connections yet/)).toBeInTheDocument();
  });

  it("shows a read failure", async () => {
    mockFetch({ [`GET ${base}`]: [500, { detail: "boom" }] });
    renderWithQuery(editor());
    expect(await screen.findByText(/boom/)).toBeInTheDocument();
  });
});
