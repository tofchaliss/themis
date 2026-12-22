import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { buildLine, Settings, SettingsNav } from "./settings";
import { Faq, FAQ, Guide } from "./help";
import { mockFetch, renderWithQuery } from "@/test/helpers";

describe("Settings", () => {
  it("states the running build of the dashboard node", async () => {
    mockFetch({
      "GET /whoami": [200, { user: "operator", can_write: true, build: { version: "v0.5.1", commit: "a577127abcde", time: "2026-12-07T10:00:00Z", dirty: true } }],
    });
    renderWithQuery(<Settings />);
    expect(await screen.findByText(/^v0\.5\.1 · commit a577127abcde \(local changes\) · committed 2026-12-07/)).toBeInTheDocument();
  });

  it("says when an older node states no build", () => {
    expect(buildLine(undefined)).toBe("not stated by this dashboard node");
    expect(buildLine({ version: "(devel)" })).toBe("(devel)");
  });

  it("shows Admin only to an admin", () => {
    const { unmount } = renderWithQuery(<SettingsNav active="feeds" showAdmin={false} />);
    expect(screen.getByRole("link", { name: "Feeds" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "General" })).toHaveAttribute("href", "#/settings");
    expect(screen.queryByRole("link", { name: "Admin" })).toBeNull();
    unmount();
    renderWithQuery(<SettingsNav active="admin" showAdmin />);
    expect(screen.getByRole("link", { name: "Admin" })).toHaveAttribute("aria-current", "page");
  });
});

describe("Help", () => {
  it("lists every FAQ entry, and the guide card opens the guide in a new tab", () => {
    const { unmount } = renderWithQuery(<Faq />);
    for (const f of FAQ) expect(screen.getByText(f.q)).toBeInTheDocument();
    unmount();
    renderWithQuery(<Guide />);
    const guide = screen.getByRole("link", { name: "Open the user guide" });
    expect(guide).toHaveAttribute("href", "/next/guide.html");
    expect(guide).toHaveAttribute("target", "_blank");
    expect(screen.getByRole("link", { name: "FAQ" })).toHaveAttribute("href", "#/faq");
  });
});
