import { describe, expect, it } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { AIHealth } from "./ai-health";
import { mockFetch, renderWithQuery } from "@/test/helpers";

const base = { days: 7, max_p95_seconds: 30, max_error_percent: 2, calls: 0, failed: 0, cut: 0, prompts: [], decisions: [], findings_unread: 0, warnings: [] };
const prompt = { capability: "recommend_position", prompt_version: "0123456789abcdef", model: "model-a", calls: 10, answered: 8, declined: 1, failed: 1, cut: 1, typical_seconds: 12.34, p95_seconds: 41, average_tokens: 6200.4, last_used: new Date().toISOString() };

describe("AI health", () => {
  it("shows the numbers per prompt version and names every passed limit", async () => {
    mockFetch({
      "GET /api/intelligence/monitoring?days=7": [200, {
        ...base, calls: 11, failed: 1, cut: 1, recommend_p95_seconds: 41, findings_unread: 2,
        prompts: [prompt, { capability: "new_task", prompt_version: "", model: "", calls: 1, answered: 0, declined: 0, failed: 0, cut: 0, last_used: prompt.last_used }],
        decisions: [{ prompt_version: "0123456789abcdef", proposed: 5, accepted: 3, rejected: 1, waiting: 1, confidence_accepted: 0.9 }],
        warnings: [{ code: "slow", message: "Recommendations are slow." }, { code: "failures", message: "1 of 11 calls failed." }],
      }],
    });
    renderWithQuery(<AIHealth />);
    const alert = await screen.findByRole("alert");
    expect(within(alert).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["Recommendations are slow.", "1 of 11 calls failed."]);
    const [calls, decided] = screen.getAllByRole("table") as [HTMLElement, HTMLElement];
    const row = within(calls).getByText("Recommend a decision").closest("tr") as HTMLElement;
    for (const cell of ["01234567", "model-a", "12.3 s", "41.0 s", "6,200"]) expect(within(row).getByText(cell)).toBeInTheDocument();
    expect(within(calls).getByText("new_task").closest("tr")).toHaveTextContent("no prompt sent");
    expect(within(decided).getByText("75%")).toBeInTheDocument();
    expect(within(decided).getByText("0.90")).toBeInTheDocument();
    expect(screen.getByText(/decisions on 2 finding\(s\) could not be read/)).toBeInTheDocument();
    expect(screen.getByTitle("3 of 4 decided proposals")).toBeInTheDocument();
  });

  it("says when all is good, when nothing was asked, and follows the period", async () => {
    mockFetch({
      "GET /api/intelligence/monitoring?days=7": [200, { ...base, calls: 10, prompts: [{ ...prompt, failed: 0 }] }],
      "GET /api/intelligence/monitoring?days=1": [200, base],
    });
    renderWithQuery(<AIHealth />);
    expect(await screen.findByText(/All good/)).toBeInTheDocument();
    expect(screen.getByText("No AI proposal in this period")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Period"), { target: { value: "1" } });
    expect(await screen.findByText("No AI calls in this period")).toBeInTheDocument();
    expect(screen.queryByText(/All good/)).toBeNull();
  });

  it("names an older node and a node that does not answer", async () => {
    mockFetch({});
    const a = renderWithQuery(<AIHealth />);
    expect(await screen.findByText("AI monitoring is not available")).toBeInTheDocument();
    a.unmount();
    mockFetch({ "GET /api/intelligence/monitoring?days=7": [502] });
    renderWithQuery(<AIHealth />);
    expect(await screen.findByText(/intelligence node did not answer/i)).toBeInTheDocument();
  });
});
