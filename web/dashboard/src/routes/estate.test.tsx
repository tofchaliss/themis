import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { Estate } from "./estate";
import { mockFetch, renderWithQuery } from "@/test/helpers";

const estate = {
  "GET /whoami": [200, { user: "operator", can_write: true }] as [
    number,
    unknown,
  ],
  "GET /api/registry/products": [
    200,
    [{ id: "p1-aaaaaaaa", name: "example-product", tags: ["team:sec"] }],
  ] as [number, unknown],
  "GET /api/registry/products/p1-aaaaaaaa/projects": [
    200,
    [{ id: "j1-bbbbbbbb", name: "project-a" }],
  ] as [number, unknown],
  "GET /api/registry/projects/j1-bbbbbbbb/releases": [
    200,
    [{ id: "r1-cccccccc", version: "1.4.0", tags: [] }],
  ] as [number, unknown],
  "GET /api/registry/products/p1-aaaaaaaa/tags": [
    200,
    { tags: ["team:sec"], effective: ["team:sec"] },
  ] as [number, unknown],
  "GET /api/registry/projects/j1-bbbbbbbb/tags": [
    200,
    { tags: [], effective: ["team:sec"] },
  ] as [number, unknown],
  "GET /api/registry/releases/r1-cccccccc/tags": [
    200,
    { tags: [], effective: ["team:sec"] },
  ] as [number, unknown],
};

describe("Estate", () => {
  beforeEach(() => window.localStorage.clear());

  it("walks products → projects → releases and links the posture", async () => {
    mockFetch(estate);
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    const rel = await screen.findByRole("link", { name: /v1\.4\.0/ });
    expect(rel).toHaveAttribute("href", "#/release/r1-cccccccc?v=1.4.0");
    expect(screen.getByText(/Tags — project project-a/)).toBeInTheDocument();
    expect(await screen.findByText(/team:sec\)/)).toBeInTheDocument();
  });

  it("says what to click and keeps the ids out of sight", async () => {
    mockFetch(estate);
    renderWithQuery(<Estate />);
    expect(screen.getByText("Click a product to see its projects.")).toBeInTheDocument();
    const product = await screen.findByRole("button", { name: /example-product/ });
    expect(product).toHaveAttribute("title", expect.stringMatching(/^Open · id /));
    fireEvent.click(product);
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    await screen.findByRole("link", { name: /v1\.4\.0/ });
    expect(screen.getByText("Settings")).toBeInTheDocument();
    expect(screen.queryByText("r1-ccccc")).not.toBeInTheDocument();
  });

  it("saves tags through the Registry and shows the answer", async () => {
    const calls = mockFetch({
      ...estate,
      "PUT /api/registry/releases/r1-cccccccc/tags": (b) => [
        200,
        {
          tags: (b as { tags: string[] }).tags,
          effective: ["env:prod", "team:sec"],
        },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.click(
      await screen.findByRole("button", {
        name: "tags, build profile, rebuild policy…",
      }),
    );
    const input = await screen.findByLabelText("Tags");
    fireEvent.change(input, { target: { value: "env:prod, " } });
    fireEvent.click(screen.getByRole("button", { name: "Save tags" }));
    expect(await screen.findByText("saved")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      tags: ["env:prod"],
    });
  });

  it("shows the Registry's refusal", async () => {
    mockFetch({
      ...estate,
      "PUT /api/registry/products/p1-aaaaaaaa/tags": [
        400,
        { detail: "tag must be lower-case" },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    await screen.findByDisplayValue("team:sec");
    fireEvent.click(screen.getByRole("button", { name: "Save tags" }));
    expect(
      await screen.findByText("not saved: tag must be lower-case"),
    ).toBeInTheDocument();
  });

  it("disables saving for a read-only key", async () => {
    mockFetch({
      ...estate,
      "GET /whoami": [
        200,
        { user: "viewer", can_write: false, scopes: ["read"] },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Save tags" })).toBeDisabled(),
    );
  });

  it("renames a project for an admin and shows the new name", async () => {
    const calls = mockFetch({
      ...estate,
      "GET /whoami": [
        200,
        { user: "operator", can_write: true, scopes: ["admin"] },
      ],
      "PATCH /api/registry/projects/j1-bbbbbbbb": (b) => [
        200,
        {
          id: "j1-bbbbbbbb",
          product_id: "p1-aaaaaaaa",
          name: (b as { name: string }).name.trim(),
        },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    const input = await screen.findByLabelText("New project name");
    const btn = screen.getByRole("button", { name: "Rename" });
    expect(btn).toBeDisabled();
    fireEvent.change(input, { target: { value: " project-b " } });
    fireEvent.click(btn);
    expect(
      screen.getByRole("group", { name: "Confirm rename" }),
    ).toHaveTextContent("project-a will be renamed to project-b.");
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Yes, rename" }));
    expect(await screen.findByText("renamed")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      name: "project-b",
    });
    expect(
      await screen.findByText(/Rename project project-b/),
    ).toBeInTheDocument();
  });

  it("shows the Registry's rename refusal", async () => {
    mockFetch({
      ...estate,
      "PATCH /api/registry/projects/j1-bbbbbbbb": [
        409,
        { detail: "another project of this product already has this name" },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.change(await screen.findByLabelText("New project name"), {
      target: { value: "project-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, rename" }));
    expect(
      await screen.findByText(/not renamed: another project/),
    ).toBeInTheDocument();
  });

  const merge = {
    ...estate,
    "GET /whoami": [
      200,
      { user: "operator", can_write: true, scopes: ["admin"] },
    ] as [number, unknown],
    "GET /api/registry/products/p1-aaaaaaaa/projects": [
      200,
      [
        { id: "j1-bbbbbbbb", name: "project-a" },
        { id: "j2-dddddddd", name: "Project-B" },
      ],
    ] as [number, unknown],
    "PATCH /api/registry/projects/j1-bbbbbbbb": [
      409,
      { detail: "another project of this product already has this name" },
    ] as [number, unknown],
  };
  const plan = (dry: boolean, clashes: string[] = []) => ({
    source: { id: "j1-bbbbbbbb", product_id: "p1-aaaaaaaa", name: "project-a" },
    target: { id: "j2-dddddddd", product_id: "p1-aaaaaaaa", name: "Project-B" },
    moved: [{ id: "r1-cccccccc", version: "1.4.0" }],
    clashes,
    dropped_tags: ["team:x"],
    dropped_requirements: false,
    dropped_build_profile: true,
    actor: "operator",
    at: "2026-12-07T09:00:00Z",
    dry_run: dry,
  });

  it("offers a merge when the new name is taken, previews it, and merges on confirm", async () => {
    const calls = mockFetch({
      ...merge,
      "POST /api/registry/projects/j1-bbbbbbbb/merge": (b) => [
        200,
        plan((b as { dry_run: boolean }).dry_run),
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.change(await screen.findByLabelText("New project name"), {
      target: { value: "project-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, rename" }));
    expect(
      await screen.findByText(/Releases that move: v1\.4\.0/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/its own tags \(team:x\), its own build profile/),
    ).toBeInTheDocument();
    const posts = () => calls.filter((c) => c.method === "POST");
    expect(posts()).toHaveLength(1);
    expect(posts()[0]?.body).toEqual({
      into: "j2-dddddddd",
      actor_id: "operator",
      dry_run: true,
    });
    fireEvent.click(
      screen.getByRole("button", { name: "Merge into Project-B" }),
    );
    expect(
      await screen.findByText(/Rename project Project-B/),
    ).toBeInTheDocument();
    expect(posts()[1]?.body).toEqual({
      into: "j2-dddddddd",
      actor_id: "operator",
      dry_run: false,
    });
  });

  it("names the new version of a clashing release and still offers the merge", async () => {
    mockFetch({
      ...merge,
      "POST /api/registry/projects/j1-bbbbbbbb/merge": [
        200,
        {
          ...plan(true, ["1.4.0"]),
          moved: [{ id: "r1-cccccccc", version: "1.4.0", new_version: "1.4.0-merged" }],
        },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.change(await screen.findByLabelText("New project name"), {
      target: { value: "project-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, rename" }));
    expect(await screen.findByRole("note")).toHaveTextContent(
      "Both projects have v1.4.0",
    );
    expect(screen.getByText(/v1\.4\.0 \(as v1\.4\.0-merged\)/)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Merge into Project-B" }),
    ).toBeEnabled();
  });

  it("shows a refused merge", async () => {
    mockFetch({
      ...merge,
      "POST /api/registry/projects/j1-bbbbbbbb/merge": (b) =>
        (b as { dry_run: boolean }).dry_run
          ? [200, plan(true)]
          : [
              409,
              {
                detail:
                  "both projects have a release of the same version: 1.4.0",
              },
            ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.change(await screen.findByLabelText("New project name"), {
      target: { value: "project-b" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, rename" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Merge into Project-B" }),
    );
    expect(
      await screen.findByText(/not merged: both projects/),
    ).toBeInTheDocument();
  });

  it("shows the current name, asks before renaming, and can be cancelled", async () => {
    const calls = mockFetch({
      ...estate,
      "GET /whoami": [
        200,
        { user: "operator", can_write: true, scopes: ["admin"] },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    const input = await screen.findByLabelText("New project name");
    expect(screen.getByText(/Current name:/)).toHaveTextContent(
      "Current name: project-a",
    );
    expect(input).toHaveValue("");
    expect(await screen.findByText("Type the new name above.")).toBeInTheDocument();
    fireEvent.change(input, { target: { value: "project-a" } });
    expect(screen.getByText("That is already its name.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rename" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "project-c" } });
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("group", { name: "Confirm rename" })).toBeNull();
    // Typing again also drops a pending question.
    fireEvent.click(screen.getByRole("button", { name: "Rename" }));
    fireEvent.change(input, { target: { value: "project-d" } });
    expect(screen.queryByRole("group", { name: "Confirm rename" })).toBeNull();
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
  });

  it("disables renaming for a key that is not admin", async () => {
    mockFetch({
      ...estate,
      "GET /whoami": [
        200,
        { user: "ci", can_write: true, scopes: ["product:p1-aaaaaaaa"] },
      ],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    fireEvent.change(await screen.findByLabelText("New project name"), {
      target: { value: "project-b" },
    });
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Rename" })).toBeDisabled(),
    );
    expect(screen.getByText("Renaming needs an admin key.")).toBeInTheDocument();
  });

  it("filters by tag and explains an empty result", async () => {
    mockFetch({
      ...estate,
      "GET /api/registry/products?tag=env%3Aprod": [200, []],
    });
    renderWithQuery(<Estate />);
    await screen.findByRole("button", { name: /example-product/ });
    fireEvent.change(screen.getByLabelText("Filter by tag"), {
      target: { value: " ENV:prod " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    expect(
      await screen.findByText("No product carries env:prod"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(
      await screen.findByRole("button", { name: /example-product/ }),
    ).toBeInTheDocument();
  });

  it("explains an empty estate and empty children", async () => {
    mockFetch({ ...estate, "GET /api/registry/products": [200, []] });
    renderWithQuery(<Estate />);
    expect(await screen.findByText("No products yet")).toBeInTheDocument();
  });

  it("names a node that did not answer", async () => {
    mockFetch({ ...estate, "GET /api/registry/products": [502] });
    renderWithQuery(<Estate />);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "registry node did not answer",
    );
  });

  it("explains empty projects and releases", async () => {
    mockFetch({
      ...estate,
      "GET /api/registry/products/p1-aaaaaaaa/projects": [
        200,
        [{ id: "j1-bbbbbbbb", name: "project-a" }],
      ],
      "GET /api/registry/projects/j1-bbbbbbbb/releases": [200, []],
    });
    renderWithQuery(<Estate />);
    fireEvent.click(
      await screen.findByRole("button", { name: /example-product/ }),
    );
    fireEvent.click(await screen.findByRole("button", { name: /project-a/ }));
    expect(await screen.findByText("No releases")).toBeInTheDocument();
  });
  const grouped = {
    ...estate,
    "GET /api/registry/products/p1-aaaaaaaa/projects": [
      200,
      [
        { id: "j1-bbbbbbbb", name: "group-a/project-a", tags: ["customer:one"] },
        { id: "j2-bbbbbbbb", name: "group-a/project-b" },
        { id: "j3-bbbbbbbb", name: "solo" },
      ],
    ] as [number, unknown],
    "GET /api/registry/projects/j1-bbbbbbbb/releases": [200, [{ id: "r1-cccccccc", project_id: "j1-bbbbbbbb", version: "1.4.0" }]] as [number, unknown],
    "GET /api/registry/projects/j2-bbbbbbbb/releases": [200, []] as [number, unknown],
    "GET /api/registry/projects/j3-bbbbbbbb/releases": [200, []] as [number, unknown],
    "GET /api/governance/releases/r1-cccccccc/posture": [
      200,
      [
        { finding_id: "f1", cve: "CVE-2026-0001", expert_severity: "high" },
        { finding_id: "f2", cve: "CVE-2026-0002", expert_severity: "critical" },
      ],
    ] as [number, unknown],
  };

  it("folds projects into groups by name, with a severity pie per group", async () => {
    mockFetch(grouped);
    renderWithQuery(<Estate />);
    fireEvent.click(await screen.findByRole("button", { name: /example-product/ }));
    await screen.findByRole("button", { name: /group-a\/project-a/ });
    fireEvent.change(screen.getByLabelText("Show projects"), { target: { value: "name" } });
    const head = screen.getByRole("button", { name: /group-a\s*2 projects/ });
    expect(head).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("button", { name: /project-a/ })).not.toBeInTheDocument();
    fireEvent.click(head);
    fireEvent.click(screen.getByRole("button", { name: /^project-a/ }));
    expect(screen.getByText(/Tags — project group-a\/project-a/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /\(no group\)\s*1 project/ })).toBeInTheDocument();
    const pie = await screen.findByRole("region", { name: "Group group-a" });
    expect(await within(pie).findByRole("link", { name: /critical/ })).toHaveAttribute("href", "#/group?product=p1-aaaaaaaa&by=name&g=group-a&sev=critical");
    expect(within(screen.getByRole("region", { name: "Group (no group)" })).getByText("No findings.")).toBeInTheDocument();
    expect(window.localStorage.getItem("themis.estate.groupBy")).toBe("name");
    fireEvent.click(screen.getByRole("button", { name: /group-a\s*2 projects/ }));
    expect(screen.queryByRole("button", { name: /^project-a/ })).not.toBeInTheDocument();
  });

  it("groups by a tag key the projects carry, and goes back to one list", async () => {
    window.localStorage.setItem("themis.estate.groupBy", "tag:customer");
    mockFetch(grouped);
    renderWithQuery(<Estate />);
    fireEvent.click(await screen.findByRole("button", { name: /example-product/ }));
    expect(await screen.findByRole("button", { name: /one\s*1 project/ })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "grouped by tag customer:" })).toBeInTheDocument();
    expect(screen.getByText(/grouped by their customer: tag/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Show projects"), { target: { value: "flat" } });
    expect(screen.getByRole("button", { name: /group-a\/project-b/ })).toBeInTheDocument();
    expect(screen.queryByText(/Severity by group/)).not.toBeInTheDocument();
  });
});
