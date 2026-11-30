// The build connection of a Product (EDR-REBUILD-01 D47): which build server builds its images,
// which jobs on it the Product may start, and which parameters each job takes. A person sets it
// here; the build connector reads it from Themis and applies it. One Product has one build
// server. No secret is typed here: the user and the token of the build server stay with the
// connector. Every rule is the Registry's, and its refusal is shown as it came.
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/native-select";
import { ErrorPanel } from "@/components/states";
import { when } from "@/components/when";
import { apiDelete, apiGet, apiPut, ApiError } from "@/lib/api";
import type { components as Registry } from "@/types/api/registry";

type History = Registry["schemas"]["BuildConnectionHistory"];
export type Connection = Registry["schemas"]["BuildConnection"];
type Rule = Registry["schemas"]["BuildConnectionParameter"]["rule"];

export const RULE_TEXT: Record<Rule, string> = {
  branch: "branch: a git branch name",
  image_tag: "image_tag: an image tag",
  registry_path: "registry_path: a registry address and path",
  enum: "enum: one of the listed values",
  bool: "bool: true or false",
  int: "int: a whole number",
  text: "text: letters, digits and simple punctuation",
};
const RULES = Object.keys(RULE_TEXT) as Rule[];

/** What a person edits. Numbers and lists are typed as text. */
export type ParamDraft = { name: string; rule: Rule; required: boolean; max_len: string; values: string };
export type JobDraft = { name: string; params: ParamDraft[] };
export type ConnectionDraft = { server_url: string; jobs: JobDraft[] };

const emptyParam = (): ParamDraft => ({ name: "", rule: "text", required: false, max_len: "", values: "" });
const emptyJob = (): JobDraft => ({ name: "", params: [] });
export const EMPTY_DRAFT: ConnectionDraft = { server_url: "", jobs: [emptyJob()] };

export function draftOf(c: Connection): ConnectionDraft {
  return {
    server_url: c.server_url,
    jobs: Object.entries(c.jobs).map(([name, job]) => ({
      name,
      params: Object.entries(job.parameters).map(([pname, p]) => ({
        name: pname,
        rule: p.rule,
        required: p.required === true,
        max_len: p.max_len ? String(p.max_len) : "",
        values: (p.values ?? []).join(", "),
      })),
    })),
  };
}

/** The connection to send, or the first thing that is wrong with the form. */
export function connectionOf(d: ConnectionDraft): { connection: Connection } | { error: string } {
  const server_url = d.server_url.trim();
  if (server_url === "") return { error: "the address of the build server is empty" };
  if (d.jobs.length === 0) return { error: "add at least one job" };
  const jobs: Connection["jobs"] = {};
  for (const j of d.jobs) {
    const name = j.name.trim();
    if (name === "") return { error: "a job has no name" };
    if (name in jobs) return { error: `the job ${name} is listed twice` };
    const parameters: Connection["jobs"][string]["parameters"] = {};
    for (const p of j.params) {
      const pname = p.name.trim();
      if (pname === "") return { error: `job ${name}: a parameter has no name` };
      if (pname in parameters) return { error: `job ${name}: the parameter ${pname} is listed twice` };
      const param: Connection["jobs"][string]["parameters"][string] = { rule: p.rule };
      if (p.required) param.required = true;
      if (p.max_len.trim() !== "") {
        const n = Number(p.max_len);
        if (!Number.isInteger(n) || n < 1 || n > 1024) return { error: `job ${name}, parameter ${pname}: the longest length is a whole number from 1 to 1024` };
        param.max_len = n;
      }
      const values = p.values
        .split(",")
        .map((v) => v.trim())
        .filter((v) => v !== "");
      if (p.rule === "enum") {
        if (values.length === 0) return { error: `job ${name}, parameter ${pname}: the rule enum needs its values` };
        param.values = values;
      }
      parameters[pname] = param;
    }
    jobs[name] = { parameters };
  }
  return { connection: { server_url, jobs } };
}

const failure = (e: unknown) => (e instanceof ApiError ? e.message : "request failed");

export function BuildConnectionEditor({ id, name, actor, canWrite }: { id: string; name: string; actor: string; canWrite: boolean }) {
  const qc = useQueryClient();
  const path = `/products/${encodeURIComponent(id)}/build-connection`;
  const key = ["build-connection", id];
  const stored = useQuery({ queryKey: key, queryFn: () => apiGet<History>("registry", path) });
  const current = stored.data?.current;
  const [edited, setEdited] = useState<ConnectionDraft | null>(null);
  const [note, setNote] = useState("");
  const draft = edited ?? (current?.connection ? draftOf(current.connection) : EMPTY_DRAFT);
  const done = (said: string) => {
    setEdited(null);
    setNote(said);
    void qc.invalidateQueries({ queryKey: key });
  };
  const save = useMutation({
    mutationFn: (connection: Connection) => apiPut("registry", path, { connection, actor }),
    onSuccess: () => done("saved; the connector takes it within about a minute"),
    onError: (e) => setNote(`not saved: ${failure(e)}`),
  });
  const remove = useMutation({
    mutationFn: () => apiDelete("registry", `${path}?actor=${encodeURIComponent(actor)}`),
    onSuccess: () => done("removed"),
    onError: (e) => setNote(`not removed: ${failure(e)}`),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const made = connectionOf(draft);
    if ("error" in made) {
      setNote(`not saved: ${made.error}`);
      return;
    }
    save.mutate(made.connection);
  };
  const onRemove = () => {
    if (!window.confirm("Remove the build connection of this product? No build can then be started for it. The history is kept.")) return;
    remove.mutate();
  };
  const setJob = (i: number, change: (j: JobDraft) => JobDraft) => setEdited({ ...draft, jobs: draft.jobs.map((j, n) => (n === i ? change(j) : j)) });
  const setParam = (i: number, k: number, change: Partial<ParamDraft>) =>
    setJob(i, (j) => ({ ...j, params: j.params.map((p, n) => (n === k ? { ...p, ...change } : p)) }));
  const busy = save.isPending || remove.isPending;
  const locked = !canWrite || busy;
  const history = stored.data?.history ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle>Build connection — product {name}</CardTitle>
        <CardDescription>
          Says which build server builds the images of this product, which jobs on it may be started, and which parameters each job takes. The build
          connector reads this from Themis and applies it; nobody edits a file on the connector for it. A product has one build server. Needs a
          write-capable key.
        </CardDescription>
        <CardDescription>
          <b>No secrets here.</b> The user and the token of the build server are set once on the connector and never enter Themis. A job or a
          parameter that is not listed here is refused by the connector. Which job a project or a release uses, and with which values, is set in its
          build profile.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {stored.isError ? (
          <ErrorPanel error={stored.error} />
        ) : stored.isPending ? (
          <p className="text-ink-2">reading…</p>
        ) : stored.data === null ? (
          <p className="text-ink-2">This Registry has no build connections yet. Upgrade the Registry node.</p>
        ) : (
          <>
            <p className="text-ink-2">
              {current
                ? `Stored: revision ${current.revision}, saved by ${current.actor}, ${when(current.recorded_at)}.`
                : "No build connection is stored for this product. No build can be started for it."}
            </p>
            <form onSubmit={submit} className="flex flex-col gap-3">
              <div className="flex flex-col gap-1">
                <label htmlFor="bc-server" className="font-medium">
                  Build server address
                </label>
                <Input
                  id="bc-server"
                  className="max-w-xl font-mono"
                  placeholder="https://ci.example"
                  value={draft.server_url}
                  disabled={locked}
                  onChange={(e) => setEdited({ ...draft, server_url: e.target.value })}
                  autoComplete="off"
                />
                <span className="text-ink-2">Must be the same address the connector of that server was set up with. Use https when the server has a certificate.</span>
                {/^\s*http:\/\//i.test(draft.server_url) && (
                  <p role="alert" className="max-w-xl rounded-lg border border-line bg-card p-2 font-medium">
                    Warning: this address is plain http. The user and the token of the build server travel unprotected between the connector and
                    this server. Accept this only inside a closed network.
                  </p>
                )}
              </div>
              {draft.jobs.map((job, i) => (
                <fieldset key={i} className="flex flex-col gap-2 rounded-lg border border-line p-3">
                  <legend className="px-1 font-medium">Job {i + 1}</legend>
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="flex flex-col gap-1">
                      <label htmlFor={`bc-job-${i}`}>Job name</label>
                      <Input
                        id={`bc-job-${i}`}
                        className="w-80 font-mono"
                        placeholder="team/build-image"
                        value={job.name}
                        disabled={locked}
                        onChange={(e) => setJob(i, (j) => ({ ...j, name: e.target.value }))}
                        autoComplete="off"
                      />
                    </div>
                    <Button type="button" variant="outline" disabled={locked} onClick={() => setEdited({ ...draft, jobs: draft.jobs.filter((_, n) => n !== i) })}>
                      Remove job {i + 1}
                    </Button>
                  </div>
                  {job.params.length === 0 ? (
                    <p className="text-ink-2">This job takes no parameter from a build profile.</p>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left">
                        <thead>
                          <tr className="text-ink-2">
                            <th className="py-1 pr-2 font-medium">Parameter</th>
                            <th className="py-1 pr-2 font-medium">Rule</th>
                            <th className="py-1 pr-2 font-medium">Required</th>
                            <th className="py-1 pr-2 font-medium">Longest</th>
                            <th className="py-1 pr-2 font-medium">Values (enum)</th>
                            <th className="py-1 pr-2 font-medium" />
                          </tr>
                        </thead>
                        <tbody>
                          {job.params.map((p, k) => (
                            <tr key={k} className="border-t border-line">
                              <td className="py-1 pr-2">
                                <Input
                                  aria-label={`Job ${i + 1} parameter ${k + 1} name`}
                                  className="w-44 font-mono"
                                  placeholder="BRANCH"
                                  value={p.name}
                                  disabled={locked}
                                  onChange={(e) => setParam(i, k, { name: e.target.value })}
                                  autoComplete="off"
                                />
                              </td>
                              <td className="py-1 pr-2">
                                <Select
                                  aria-label={`Job ${i + 1} parameter ${k + 1} rule`}
                                  className="w-64"
                                  value={p.rule}
                                  disabled={locked}
                                  onChange={(e) => setParam(i, k, { rule: e.target.value as Rule })}
                                >
                                  {RULES.map((r) => (
                                    <option key={r} value={r}>
                                      {RULE_TEXT[r]}
                                    </option>
                                  ))}
                                </Select>
                              </td>
                              <td className="py-1 pr-2">
                                <input
                                  type="checkbox"
                                  aria-label={`Job ${i + 1} parameter ${k + 1} required`}
                                  checked={p.required}
                                  disabled={locked}
                                  onChange={(e) => setParam(i, k, { required: e.target.checked })}
                                />
                              </td>
                              <td className="py-1 pr-2">
                                <Input
                                  aria-label={`Job ${i + 1} parameter ${k + 1} longest length`}
                                  className="w-20"
                                  inputMode="numeric"
                                  placeholder="auto"
                                  value={p.max_len}
                                  disabled={locked}
                                  onChange={(e) => setParam(i, k, { max_len: e.target.value })}
                                />
                              </td>
                              <td className="py-1 pr-2">
                                <Input
                                  aria-label={`Job ${i + 1} parameter ${k + 1} values`}
                                  className="w-56"
                                  placeholder="full, quick"
                                  value={p.values}
                                  disabled={locked || p.rule !== "enum"}
                                  onChange={(e) => setParam(i, k, { values: e.target.value })}
                                />
                              </td>
                              <td className="py-1 pr-2">
                                <Button
                                  type="button"
                                  variant="outline"
                                  disabled={locked}
                                  aria-label={`Remove parameter ${k + 1} of job ${i + 1}`}
                                  onClick={() => setJob(i, (j) => ({ ...j, params: j.params.filter((_, n) => n !== k) }))}
                                >
                                  Remove
                                </Button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <div>
                    <Button type="button" variant="outline" disabled={locked} onClick={() => setJob(i, (j) => ({ ...j, params: [...j.params, emptyParam()] }))}>
                      Add parameter to job {i + 1}
                    </Button>
                  </div>
                </fieldset>
              ))}
              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" variant="outline" disabled={locked} onClick={() => setEdited({ ...draft, jobs: [...draft.jobs, emptyJob()] })}>
                  Add job
                </Button>
                <Button type="submit" disabled={locked} title={canWrite ? undefined : "Your key is read-only"}>
                  Save connection
                </Button>
                {current && (
                  <Button type="button" variant="outline" disabled={locked} onClick={onRemove}>
                    Remove connection
                  </Button>
                )}
                <span className="text-ink-2" role="status">
                  {busy ? "working…" : note}
                </span>
              </div>
            </form>
            {history.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <caption className="pb-1 text-left font-medium">History</caption>
                  <thead>
                    <tr className="text-ink-2">
                      <th className="py-1.5 pr-3 font-medium">Revision</th>
                      <th className="py-1.5 pr-3 font-medium">Change</th>
                      <th className="py-1.5 pr-3 font-medium">Server</th>
                      <th className="py-1.5 pr-3 font-medium">Jobs</th>
                      <th className="py-1.5 pr-3 font-medium">By</th>
                      <th className="py-1.5 pr-3 font-medium">When</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((h) => (
                      <tr key={h.revision} className="border-t border-line">
                        <td className="py-1.5 pr-3">{h.revision}</td>
                        <td className="py-1.5 pr-3">{h.removed ? "removed" : "saved"}</td>
                        <td className="py-1.5 pr-3 font-mono">{h.connection?.server_url ?? ""}</td>
                        <td className="py-1.5 pr-3 font-mono">{h.connection ? Object.keys(h.connection.jobs).join(", ") : ""}</td>
                        <td className="py-1.5 pr-3">{h.actor}</td>
                        <td className="py-1.5 pr-3">{when(h.recorded_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
