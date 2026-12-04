// The matches of a PSIRT alert row and how strong each one is (EDR-PSIRT-02 D4, step I3).
//
// A match is a tie between a CVE and a component of one of our products, on one of four
// strengths. Only "Themis" is the engine's own, version-aware match. The other three say "may
// be present": no version was compared, so none of them says "affected".
//
// An admin can say that a source's name means our component ("Confirm"), or that it does not
// ("Not ours"). That is a statement about the two NAMES, not about one CVE (D6): it holds for
// every CVE that uses the name, in every product. It is never an issue correlation.
import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Badge, type BadgeProps } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet } from "@/components/ui/sheet";
import { when } from "@/components/when";
import { apiPost } from "@/lib/api";
import type { PSIRTAlert, PSIRTAlerts } from "@/lib/queries";
import { asArray } from "@/lib/utils";

export type Match = PSIRTAlert["matches"][number];
type Kind = NonNullable<Match["kind"]>;

/** What an admin is about to state about one match's pair of names. */
export type AliasAsk = { match: Match; state: "confirmed" | "rejected" };

/** The strength of a match. A Knowledge node from before step I3 states no kind: its matches
 * are the engine's ("themis") or a name. */
export function kindOf(m: Match): Kind {
  return m.kind ?? (m.matched_on === "themis" ? "match" : "name");
}

const STRENGTH: Record<Kind, { label: string; tone: BadgeProps["tone"]; why: (m: Match) => string }> = {
  match: {
    label: "Themis",
    tone: "good",
    why: () => "already filed by the Themis engine against a release of this product (exact, version-aware)",
  },
  identity: {
    label: "Same package",
    tone: "accent",
    why: (m) => `the source names the same package (${m.matched_on}); the version was not compared, so it may be present`,
  },
  alias: {
    label: "Confirmed name",
    tone: "info",
    why: (m) => `a person confirmed that "${m.matched_on}" means this component; the version was not compared, so it may be present`,
  },
  name: {
    label: "Name only",
    tone: "neutral",
    why: (m) => `the names are alike ("${m.matched_on}") and nothing more; the version was not compared, so it may be present`,
  },
};

/** The source's side of the pair, as it is shown: "vendor:name" or the bare name. */
export const sourcePair = (m: Match) => (m.source_vendor ? `${m.source_vendor}:${m.source_name}` : (m.source_name ?? ""));

export function MatchList({
  a,
  product,
  estateUnavailable,
  onAlias,
}: {
  a: PSIRTAlert;
  product: string;
  estateUnavailable: boolean;
  onAlias?: (ask: AliasAsk) => void;
}) {
  const matches = asArray<Match>(a.matches).filter((m) => !product || m.product_id === product);
  if (!matches.length) {
    return <span className="text-xs text-muted">{estateUnavailable ? "inventory not read" : "not known"}</span>;
  }
  return (
    <ul className="flex flex-col gap-1">
      {matches.map((m) => {
        const kind = kindOf(m);
        const s = STRENGTH[kind];
        // A statement needs both names; the engine's match and a package identity rest on none.
        const pair = onAlias && m.source_name && m.component_identity && (kind === "name" || kind === "alias");
        const releases = asArray<string>(m.release_ids).length;
        return (
          <li key={`${m.product_id}/${m.component}/${kind}`} title={s.why(m)}>
            <span className="font-medium">{m.product_name || m.product_id}</span> · <span className="font-mono text-xs">{m.component}</span>
            <Badge tone={s.tone} className="ml-1">
              {s.label}
            </Badge>
            {releases > 1 && <span className="ml-1 text-[11px] text-muted">{releases} releases</span>}
            {pair && (
              <span className="ml-1 inline-flex gap-1 align-middle">
                {kind === "name" && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => onAlias({ match: m, state: "confirmed" })}
                    aria-label={`Confirm that ${sourcePair(m)} means ${m.component}`}
                  >
                    Confirm
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => onAlias({ match: m, state: "rejected" })}
                  aria-label={`${sourcePair(m)} is not our ${m.component}`}
                >
                  Not ours
                </Button>
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

type AliasInput = { source_vendor?: string; source_name: string; component_identity: string; state: string; reason: string };

/** The form behind "Confirm" and "Not ours": it shows the two names, says what the statement
 * does, and asks for the reason, which the node requires and keeps. */
export function AliasForm({ ask, onClose }: { ask: AliasAsk; onClose: () => void }) {
  const { match: m, state } = ask;
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: (input: AliasInput) => apiPost<{ matches_updated: boolean }>("knowledge", "/psirt/aliases", input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["psirt-alerts"] });
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate({
      source_vendor: m.source_vendor ?? "",
      source_name: m.source_name ?? "",
      component_identity: m.component_identity ?? "",
      state,
      reason: reason.trim(),
    });
  };
  const confirm = state === "confirmed";

  return (
    <Sheet open onClose={onClose} labelledBy="alias-form-title">
      <form onSubmit={submit} className="flex h-full flex-col gap-3 overflow-y-auto p-5">
        <h2 id="alias-form-title" className="text-base font-semibold">
          {confirm ? "Confirm the name" : "Not our component"}
        </h2>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[13px]">
          <dt className="text-ink-2">Source name</dt>
          <dd className="font-mono text-xs">{sourcePair(m)}</dd>
          <dt className="text-ink-2">Our component</dt>
          <dd className="font-mono text-xs">{m.component_identity}</dd>
        </dl>
        <p className="text-[13px]">
          {confirm
            ? "You say that this source name means this component. Every CVE that uses the name then shows the component as Confirmed name, in every product."
            : "You say that this source name does not mean this component. No CVE is tied to the component by this name any more, in any product. A match the Themis engine makes itself stays."}
        </p>
        <p className="text-xs text-ink-2">
          This is about the two names, not about one CVE, and it compares no version. It can be changed later with a new statement; every statement
          is kept with who made it and why.
        </p>
        <label className="flex flex-col gap-1 text-xs font-medium text-ink-2">
          Reason (required)
          <Input value={reason} onChange={(e) => setReason(e.target.value)} required maxLength={500} />
        </label>
        {save.error && (
          <div role="alert" className="rounded-lg border border-crit/50 bg-crit/10 px-3 py-1.5 text-xs">
            {save.error.message}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={save.isPending || !reason.trim()}>
            {confirm ? "Confirm" : "Not ours"}
          </Button>
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Sheet>
  );
}

const REASON: Record<string, string> = {
  no_sbom: "no SBOM",
  inventory_unreadable: "inventory could not be read",
};

/** What the background matching could not do, one line per fact; empty when every release was
 * checked, and on a node that states no matching. A release that was not checked is never
 * "nothing found" (D4). */
export function matchingGaps(data: PSIRTAlerts | null | undefined): string[] {
  const m = data?.matching;
  if (!m) return [];
  const out: string[] = [];
  if (m.last_error && m.last_success_at) {
    out.push(`The last matching run failed (${m.last_error}). The matches shown are from ${when(m.last_success_at)}.`);
  } else if (m.last_error) {
    out.push(`The matching has not run since this node started (${m.last_error}). The matches shown are what an earlier run stored.`);
  } else if (!m.last_success_at) {
    out.push("The first matching run since this node started is not complete yet. The matches shown are what an earlier run stored.");
  }
  const groups = new Map<string, number>();
  for (const n of asArray<NonNullable<typeof m.not_checked>[number]>(m.not_checked)) {
    const key = `${n.product_name || n.product_id}: ${REASON[n.reason] ?? n.reason}`;
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  if (groups.size) {
    const parts = [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([key, n]) => `${key} (${n})`);
    const total = [...groups.values()].reduce((a, b) => a + b, 0);
    out.push(
      `${total} of ${m.releases} ${m.releases === 1 ? "release was" : "releases were"} not checked for matches, which is not the same as no match. ${parts.join("; ")}.`,
    );
  }
  return out;
}
