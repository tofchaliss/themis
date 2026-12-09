import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { StanceBadge, allCarriersCleared } from "@/components/finding-bits";
import type { PostureEntry } from "@/lib/queries";

describe("StanceBadge", () => {
  it("shows an undecided Finding cleared on every carrier as cleared, not open", () => {
    render(<StanceBadge decided={false} cleared />);
    expect(screen.getByText("cleared, vendor fix")).toBeTruthy();
    expect(screen.queryByText("open")).toBeNull();
  });

  it("keeps open when not cleared, and a person's decision wins over the machine's clear", () => {
    const { rerender } = render(<StanceBadge decided={false} />);
    expect(screen.getByText("open")).toBeTruthy();
    rerender(<StanceBadge decided stance="accepted_risk" cleared />);
    expect(screen.getByText("accepted risk")).toBeTruthy();
  });
});

describe("allCarriersCleared", () => {
  const entry = (components: PostureEntry["components"]) =>
    ({ components }) as PostureEntry;
  it("needs at least one carrier, and every carrier cleared", () => {
    expect(
      allCarriersCleared(
        entry([
          {
            purl: "a",
            verdict_state: "cleared_vendor_fix",
            claim_class: "carrier",
          },
        ]),
      ),
    ).toBe(true);
    expect(
      allCarriersCleared(
        entry([
          {
            purl: "a",
            verdict_state: "cleared_vendor_fix",
            claim_class: "carrier",
          },
          { purl: "b", verdict_state: "open", claim_class: "carrier" },
        ]),
      ),
    ).toBe(false);
    expect(
      allCarriersCleared(
        entry([{ purl: "s", verdict_state: "open", claim_class: "scope" }]),
      ),
    ).toBe(false);
  });
});
