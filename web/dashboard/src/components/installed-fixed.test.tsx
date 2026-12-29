import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { FixCell, InstalledCell } from "@/components/finding-bits";
import type { Component, PostureEntry } from "@/lib/queries";

const comps = [
  { name: "openssl-libs", version: "1:3.0.7-24.el9", claim_class: "scope" },
  { name: "openssl", version: "1:3.0.7-27.el9", claim_class: "carrier" },
] as Component[];

describe("installed beside fixed (owner ask 2026-12-29)", () => {
  it("shows the shown package's installed version, and counts other versions", () => {
    render(<InstalledCell components={comps} />);
    expect(screen.getByText("1:3.0.7-27.el9")).toBeTruthy();
    expect(screen.getByText("+1")).toBeTruthy();
  });

  it("puts the fix of the shown package first", () => {
    const entry = {
      components: comps,
      fixes: [
        { package: "openssl-libs", version: "1:3.0.7-30.el9" },
        { package: "openssl", version: "1:3.0.7-29.el9" },
      ],
    } as PostureEntry;
    render(<FixCell entry={entry} />);
    expect(screen.getByText("1:3.0.7-29.el9")).toBeTruthy();
  });

  it("shows a dash with no installed version", () => {
    render(<InstalledCell components={[]} />);
    expect(screen.getByText("—")).toBeTruthy();
  });
});
