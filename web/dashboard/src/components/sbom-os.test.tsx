import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SbomOsLine } from "./sbom-os";
import { mockFetch, renderWithQuery, type Reply } from "@/test/helpers";

const list = "GET /api/evidence/evidence?release=r1";
const doc = (id: string) => `GET /api/evidence/evidence/${id}/document`;
const sbom = (components: unknown[]): Reply => [200, { kind: "sbom", document: JSON.stringify({ components }) }];

describe("SbomOsLine", () => {
  it("names the OS of the newest SBOM in force, not a withdrawn or older one", async () => {
    const calls = mockFetch({
      [list]: [
        200,
        [
          { id: "old", kind: "sbom", filed_at: "2026-11-01T00:00:00Z" },
          { id: "now", kind: "sbom", filed_at: "2026-11-02T00:00:00Z" },
          { id: "wrong", kind: "sbom", filed_at: "2026-11-03T00:00:00Z", withdrawn_at: "2026-11-04T00:00:00Z" },
          { id: "scan", kind: "scanner-report", filed_at: "2026-11-05T00:00:00Z" },
        ],
      ],
      [doc("now")]: sbom([{ type: "operating-system", name: "rocky", version: "8.10" }]),
    });
    renderWithQuery(<SbomOsLine releaseId="r1" />);
    expect(await screen.findByText("Rocky Linux 8.10")).toBeInTheDocument();
    expect(calls.filter((c) => c.url.endsWith("/document"))).toHaveLength(1);
  });

  it("says so when the SBOM names no OS, and when the document cannot be read", async () => {
    mockFetch({ [list]: [200, [{ id: "a", kind: "sbom" }]], [doc("a")]: sbom([]) });
    const first = renderWithQuery(<SbomOsLine releaseId="r1" />);
    expect(await screen.findByText("not stated in the SBOM")).toBeInTheDocument();
    first.unmount();
    mockFetch({ [list]: [200, [{ id: "a", kind: "sbom" }]] });
    renderWithQuery(<SbomOsLine releaseId="r1" />);
    expect(await screen.findByText("could not be read")).toBeInTheDocument();
  });

  it("shows nothing for a release without an SBOM", async () => {
    const calls = mockFetch({ [list]: [200, []] });
    renderWithQuery(<SbomOsLine releaseId="r1" />);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(screen.queryByText(/SBOM made from/)).toBeNull();
  });
});
