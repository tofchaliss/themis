// The estate cascade: products → projects → releases, with the tag filter and the tag editor
// (EDR-REMEDIATION-01 D7: tags are filters only) and, for a project or a release, the build
// profile editor (EDR-REBUILD-01 D10) and, for a product or a release, the rebuild policy (D11). A release opens its posture.
// An admin can correct a project's name (EDR-KERNEL-01 D5): only the name changes, everything
// keyed to it stays. When the name belongs to another project of the product, the page offers
// to move this project's releases into that one instead (D6), after a preview. The projects can
// also be folded into groups, by the name before "/" or by a tag key, each group with one
// severity pie that opens its list (EDR-GUI-02 D17); flat is the default.
import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { ArrowRight, ChevronDown, ChevronRight, Settings2 } from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BuildConnectionEditor } from "@/components/build-connection";
import { BuildProfileEditor } from "@/components/build-profile";
import { RebuildPolicyEditor } from "@/components/rebuild-policy";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { severitySlices } from "@/components/bands";
import { Donut } from "@/components/donut";
import { countingSeverity } from "@/components/finding-bits";
import { Empty, ErrorPanel, Loading } from "@/components/states";
import { apiGet, apiPatch, apiPost, apiPut, ApiError } from "@/lib/api";
import { NO_GROUP, groupByString, groupProjects, loadGroupBy, parseGroupBy, saveGroupBy, shortName, tagKeys, type GroupBy } from "@/lib/groups";
import {
  useEstateSweep,
  useProducts,
  useProjects,
  useReleases,
  useTags,
  useWhoAmI,
  type Project,
  type TagKind,
  type TagSet,
} from "@/lib/queries";
import { groupHash, releaseHash } from "@/lib/router";
import type { components } from "@/types/api/registry";
import { cn } from "@/lib/utils";

type Target = { kind: TagKind; id: string; name: string };
type ProjectMerge = components["schemas"]["ProjectMergeView"];
type Named = { id: string; name: string };

function Tags({ tags }: { tags?: string[] }) {
  return (
    <>
      {(tags ?? []).map((t) => (
        <Badge key={t} tone="info" className="font-mono">
          {t}
        </Badge>
      ))}
    </>
  );
}

function Row({
  active,
  onClick,
  children,
  id,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
  id?: string;
}) {
  return (
    // A row is a button that opens the next column. It must LOOK like one to a
    // first-time reader (owner ask 2026-12-21): a border, a pointer and a
    // chevron at the right. The short id used to sit at the right and read as
    // the thing to click; it now lives in the tooltip only.
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      title={id ? `Open · id ${id}` : "Open"}
      className={cn(
        "group flex w-full cursor-pointer flex-wrap items-center gap-1.5 rounded-lg border border-line px-2.5 py-2 text-left hover:border-accent hover:bg-hover",
        active && "border-accent bg-accent-soft text-accent hover:bg-accent-soft",
      )}
    >
      {children}
      <ChevronRight
        aria-hidden
        className={cn("ml-auto size-4 shrink-0 text-ink-2 group-hover:text-accent", active && "text-accent")}
      />
    </button>
  );
}

function Column({
  title,
  hint,
  tools,
  children,
}: {
  title: string;
  hint: string;
  tools?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Card className="min-w-0">
      <CardHeader className="pb-1">
        <CardTitle>{title}</CardTitle>
        <p className="text-xs text-ink-2">{hint}</p>
        {tools}
      </CardHeader>
      <CardContent className="flex flex-col gap-1 pt-2">
        {children}
      </CardContent>
    </Card>
  );
}

function TagEditor({
  target,
  canWrite,
}: {
  target: Target;
  canWrite: boolean;
}) {
  const qc = useQueryClient();
  const tags = useTags(target.kind, target.id);
  const own = tags.data?.tags ?? [];
  const inherited = (tags.data?.effective ?? []).filter(
    (t) => !own.includes(t),
  );
  const [draft, setDraft] = useState<string | null>(null);
  const value = draft ?? own.join(", ");
  const save = useMutation({
    mutationFn: (list: string[]) =>
      apiPut<TagSet>(
        "registry",
        `/${target.kind}s/${encodeURIComponent(target.id)}/tags`,
        { tags: list },
      ),
    onSuccess: (ts) => {
      qc.setQueryData(["tags", target.kind, target.id], ts);
      void qc.invalidateQueries({ queryKey: ["products"] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["releases"] });
      setDraft(null);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(
      value
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    );
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          Tags — {target.kind} {target.name}
        </CardTitle>
        <CardDescription>
          Filters only: tags never change a priority. A release also carries its
          project's and product's tags (
          {inherited.length ? inherited.join(", ") : "none"}). Lower-case
          letters, digits and <span className="font-mono">: . _ / -</span>; up
          to 20. Needs a write-capable key.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {tags.isError ? (
          <ErrorPanel error={tags.error} />
        ) : (
          <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
            <label htmlFor="tag-editor-input" className="sr-only">
              Tags
            </label>
            <Input
              id="tag-editor-input"
              className="w-80 font-mono"
              placeholder="team:payments, env:prod"
              value={value}
              onChange={(e) => setDraft(e.target.value)}
              disabled={tags.isPending}
              autoComplete="off"
            />
            <Button
              type="submit"
              disabled={!canWrite || save.isPending}
              title={canWrite ? undefined : "Your key is read-only"}
            >
              Save tags
            </Button>
            <span className="text-ink-2" role="status">
              {save.isPending
                ? "saving…"
                : save.isError
                  ? `not saved: ${save.error instanceof ApiError ? save.error.message : "request failed"}`
                  : save.isSuccess
                    ? "saved"
                    : ""}
            </span>
          </form>
        )}
      </CardContent>
    </Card>
  );
}

// MergeProject moves every release of `source` under the project of the same product that
// carries `wanted` (EDR-KERNEL-01 D6). It shows the Registry's dry run first: which releases
// move, the versions both projects have (which stop the merge), and the source's own settings
// that stop applying. Nothing is written before the person confirms.
function MergeProject({
  source,
  productId,
  wanted,
  actor,
  onMerged,
}: {
  source: Named;
  productId: string;
  wanted: string;
  actor: string;
  onMerged: (target: Named) => void;
}) {
  const qc = useQueryClient();
  const target = useQuery({
    queryKey: ["merge-target", productId, wanted.toLowerCase()],
    queryFn: async () => {
      const all =
        (await apiGet<Project[]>(
          "registry",
          `/products/${encodeURIComponent(productId)}/projects`,
        )) ?? [];
      const hit = all.find(
        (p) =>
          (p.name ?? "").toLowerCase() === wanted.toLowerCase() &&
          p.id !== source.id,
      );
      return hit ? { id: hit.id ?? "", name: hit.name ?? "" } : null;
    },
  });
  const into = target.data ?? null;
  const body = (dry: boolean) => ({
    into: into?.id ?? "",
    actor_id: actor,
    dry_run: dry,
  });
  const path = `/projects/${encodeURIComponent(source.id)}/merge`;
  const preview = useQuery({
    queryKey: ["merge-preview", source.id, into?.id],
    enabled: !!into,
    queryFn: async () =>
      (await apiPost<ProjectMerge>("registry", path, body(true))).data,
  });
  const merge = useMutation({
    mutationFn: async () =>
      (await apiPost<ProjectMerge>("registry", path, body(false))).data,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      void qc.invalidateQueries({ queryKey: ["releases"] });
      if (into) onMerged(into);
    },
  });
  if (target.isPending) return <Loading what="the project with that name" />;
  if (target.isError) return <ErrorPanel error={target.error} />;
  if (!into) return null;
  const plan = preview.data;
  const dropped = plan
    ? [
        ...(plan.dropped_tags.length
          ? [`its own tags (${plan.dropped_tags.join(", ")})`]
          : []),
        ...(plan.dropped_requirements ? ["its own CR/IR/AR"] : []),
        ...(plan.dropped_build_profile ? ["its own build profile"] : []),
      ]
    : [];
  return (
    <div
      className="mt-3 flex flex-col gap-2 rounded-lg border border-line p-3"
      role="region"
      aria-label="Merge into existing project"
    >
      <p className="font-medium">
        {into.name} already exists in this product. Move the releases of{" "}
        {source.name} into {into.name} instead?
      </p>
      {preview.isPending ? (
        <Loading what="the merge preview" />
      ) : preview.isError ? (
        <ErrorPanel error={preview.error} />
      ) : plan ? (
        <>
          <p>
            {plan.moved.length === 0
              ? `${source.name} has no releases.`
              : `Releases that move: ${plan.moved.map((r) => (r.new_version ? `v${r.version} (as v${r.new_version})` : `v${r.version}`)).join(", ")}.`}{" "}
            Their findings and decisions move with them. {source.name} is then
            removed.
          </p>
          {dropped.length > 0 && (
            <p className="text-ink-2">
              {source.name} has {dropped.join(", ")}. {into.name}'s own settings
              stay; these stop applying.
            </p>
          )}
          {plan.clashes.length > 0 && (
            // EDR-KERNEL-01 D6 C1b (owner, 2026-12-21): a version both projects have is kept
            // twice; the moved one gets a new name, so no build is lost or mixed.
            <p className="text-warn" role="note">
              Both projects have {plan.clashes.map((v) => `v${v}`).join(", ")}.
              The release from {source.name} moves under a new name (shown
              above), so both builds are kept.
            </p>
          )}
          <p className="text-ink-2">
            Change every CI job that uploads to {source.name} to {into.name}, or
            its next upload creates {source.name} again.
          </p>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              disabled={merge.isPending || merge.isSuccess}
              onClick={() => merge.mutate()}
            >
              Merge into {into.name}
            </Button>
            <span className="text-ink-2" role="status">
              {merge.isPending
                ? "merging…"
                : merge.isError
                  ? `not merged: ${merge.error instanceof ApiError ? merge.error.message : "request failed"}`
                  : merge.isSuccess
                    ? "merged"
                    : ""}
            </span>
          </div>
        </>
      ) : null}
    </div>
  );
}

function RenameProject({
  project,
  productId,
  actor,
  canRename,
  onRenamed,
  onMerged,
}: {
  project: Named;
  productId: string;
  actor: string;
  canRename: boolean;
  onRenamed: (name: string) => void;
  onMerged: (target: Named) => void;
}) {
  const qc = useQueryClient();
  const [draft, setDraft] = useState("");
  // The name asked for, waiting for the person to confirm it; null = nothing asked yet.
  const [asking, setAsking] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (name: string) =>
      apiPatch<Project>(
        "registry",
        `/projects/${encodeURIComponent(project.id)}`,
        { name },
      ),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      onRenamed(p.name ?? draft.trim());
      setDraft("");
    },
  });
  const name = draft.trim();
  const same = name === project.name;
  const why = !canRename
    ? "Renaming needs an admin key."
    : name === ""
      ? "Type the new name above."
      : same
        ? "That is already its name."
        : "";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (why === "") setAsking(name);
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Rename project {project.name}</CardTitle>
        <CardDescription>
          Only the name changes. Findings, decisions, watches and tickets stay
          with this project. Change the name in every CI job that uploads to it
          too, or its next upload creates a new project with the old name. If
          another project of this product already has the name, you are offered
          to move this project's releases into it. Needs an admin key.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p>
          Current name: <span className="font-medium">{project.name}</span>
        </p>
        <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
          <label htmlFor="rename-project-input">New project name</label>
          <Input
            id="rename-project-input"
            className="w-80"
            placeholder="Type the new name"
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              setAsking(null);
            }}
            autoComplete="off"
          />
          <Button
            type="submit"
            disabled={why !== "" || save.isPending || asking !== null}
            title={why || undefined}
          >
            Rename
          </Button>
          <span className="text-ink-2" role="status">
            {save.isPending
              ? "renaming…"
              : save.isError
                ? `not renamed: ${save.error instanceof ApiError ? save.error.message : "request failed"}`
                : save.isSuccess
                  ? "renamed"
                  : asking === null
                    ? why
                    : ""}
          </span>
        </form>
        {asking !== null && !save.isPending && !save.isError && (
          <div
            role="group"
            aria-label="Confirm rename"
            className="flex flex-wrap items-center gap-2 rounded-lg border border-line p-3"
          >
            <span>
              <span className="font-medium">{project.name}</span> will be
              renamed to <span className="font-medium">{asking}</span>.
            </span>
            <Button
              type="button"
              onClick={() => {
                save.mutate(asking);
                setAsking(null);
              }}
            >
              Yes, rename
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => setAsking(null)}
            >
              Cancel
            </Button>
          </div>
        )}
        {save.isError &&
          save.error instanceof ApiError &&
          save.error.status === 409 && (
            <MergeProject
              key={save.variables}
              source={project}
              productId={productId}
              wanted={save.variables ?? name}
              actor={actor}
              onMerged={onMerged}
            />
          )}
      </CardContent>
    </Card>
  );
}

/** One pie per project group: the findings of every release of the group's projects, by the
 * severity that counts (the owner-set one, else Themis's own), each slice a link to its list. */
function GroupSeverity({ product, projects, by }: { product: { id: string; name: string }; projects: Project[]; by: GroupBy }) {
  const sweep = useEstateSweep([{ id: product.id, name: product.name }]);
  const groups = useMemo(() => groupProjects(projects, by), [projects, by]);
  const projectOf = sweep.data?.where ?? {};
  return (
    <Card>
      <CardHeader>
        <CardTitle>Severity by group — {product.name}</CardTitle>
        <CardDescription>
          {by.kind === "tag" ? `Projects grouped by their ${by.key}: tag.` : "Projects grouped by the part of the name before the first /."} A slice opens that
          group's findings at that severity.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {sweep.isError ? (
          <ErrorPanel error={sweep.error} />
        ) : !sweep.data ? (
          <Skeleton className="h-20 w-full" />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {groups.map((g) => {
              const ids = new Set(g.projects.map((p) => p.id));
              const sevs = sweep.data.findings.filter((f) => ids.has(projectOf[f.release_id ?? ""]?.projectId)).map(countingSeverity);
              return (
                <section key={g.name} aria-label={`Group ${g.name}`} className="flex min-w-0 flex-col gap-2 rounded-lg border border-line p-3">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="truncate font-medium">{g.name}</span>
                    <span className="shrink-0 text-xs text-muted">
                      {g.projects.length} {g.projects.length === 1 ? "project" : "projects"}
                    </span>
                  </div>
                  {sevs.length === 0 ? (
                    <span className="text-xs text-ink-2">No findings.</span>
                  ) : (
                    <Donut
                      compact
                      label="findings by severity"
                      slices={severitySlices(sevs)}
                      total={sevs.length}
                      hrefFor={(sl) => groupHash(product.id, groupByString(by), g.name, sl.id)}
                    />
                  )}
                </section>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function Estate() {
  const who = useWhoAmI();
  const [tag, setTag] = useState("");
  const [tagDraft, setTagDraft] = useState("");
  const [product, setProduct] = useState<{ id: string; name: string } | null>(
    null,
  );
  const [project, setProject] = useState<{ id: string; name: string } | null>(
    null,
  );
  const [target, setTarget] = useState<Target | null>(null);
  const [groupBy, setGroupBy] = useState<GroupBy>(loadGroupBy);
  const [open, setOpen] = useState<Set<string>>(new Set());

  const products = useProducts(tag);
  const projects = useProjects(product?.id ?? null, tag);
  const releases = useReleases(project?.id ?? null, tag);
  const keys = tagKeys(projects.data ?? []);
  if (groupBy.kind === "tag" && !keys.includes(groupBy.key)) keys.push(groupBy.key);
  const pickGroupBy = (v: string) => {
    const by = parseGroupBy(v);
    setGroupBy(by);
    saveGroupBy(by);
    setOpen(new Set());
  };
  const toggle = (g: string) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (next.has(g)) next.delete(g);
      else next.add(g);
      return next;
    });
  const projectRow = (p: Project, short: boolean) => (
    <Row
      key={p.id}
      id={p.id}
      active={project?.id === p.id}
      onClick={() => {
        setProject({ id: p.id ?? "", name: p.name ?? "" });
        setTarget({ kind: "project", id: p.id ?? "", name: p.name ?? "" });
      }}
    >
      <span className="font-medium" title={short ? p.name : undefined}>
        {short ? shortName(p, groupBy) : p.name}
      </span>
      <Tags tags={p.tags} />
    </Row>
  );

  const applyTag = (e: FormEvent) => {
    e.preventDefault();
    setTag(tagDraft.trim().toLowerCase());
    setProduct(null);
    setProject(null);
    setTarget(null);
  };

  return (
    <div className="flex flex-col gap-4">
      {product && groupBy.kind !== "flat" && projects.data && projects.data.length > 0 && (
        <GroupSeverity product={product} projects={projects.data} by={groupBy} />
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <Column title="Products" hint="Click a product to see its projects.">
          {products.isPending ? (
            <Loading what="products" />
          ) : products.isError ? (
            <ErrorPanel error={products.error} />
          ) : products.data.length === 0 ? (
            tag ? (
              <Empty title={`No product carries ${tag}`} />
            ) : (
              <Empty title="No products yet">
                <span>
                  Upload the first SBOM in the{" "}
                  <a className="text-accent" href="#/sbom">
                    SBOM manager
                  </a>
                  , or run scripts/gf-upload-sbom.sh.
                </span>
              </Empty>
            )
          ) : (
            products.data.map((p) => (
              <Row
                key={p.id}
                id={p.id}
                active={product?.id === p.id}
                onClick={() => {
                  setProduct({ id: p.id ?? "", name: p.name ?? "" });
                  setProject(null);
                  setTarget({
                    kind: "product",
                    id: p.id ?? "",
                    name: p.name ?? "",
                  });
                }}
              >
                <span className="font-medium">{p.name}</span>
                <Tags tags={p.tags} />
              </Row>
            ))
          )}
        </Column>

        <Column
          title="Projects"
          hint="Click a project to see its releases."
          tools={
            // Owner ask 2026-12-21: the tag filter and the grouping live in the Projects card,
            // small, instead of a card of their own above the columns.
            <div className="mt-2 flex flex-col gap-1.5 rounded-lg border border-line bg-page p-2 text-xs">
              <form onSubmit={applyTag} className="flex flex-wrap items-center gap-1.5">
                <label htmlFor="estate-tag" className="w-20 shrink-0 text-ink-2">
                  Filter by tag
                </label>
                <Input
                  id="estate-tag"
                  className="h-7 min-w-0 flex-1 font-mono text-xs"
                  placeholder="e.g. team:payments"
                  title="A release carries its project's and product's tags too."
                  value={tagDraft}
                  onChange={(e) => setTagDraft(e.target.value)}
                  autoComplete="off"
                />
                <Button type="submit" variant="outline" size="sm">
                  Apply
                </Button>
                {tag && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setTag("");
                      setTagDraft("");
                    }}
                  >
                    Clear
                  </Button>
                )}
              </form>
              <div className="flex flex-wrap items-center gap-1.5">
                <label htmlFor="estate-group-by" className="w-20 shrink-0 text-ink-2">
                  Show projects
                </label>
                <Select
                  id="estate-group-by"
                  className="h-7 min-w-0 flex-1 text-xs"
                  title="A view only: nothing about a project changes."
                  value={groupByString(groupBy)}
                  onChange={(e) => pickGroupBy(e.target.value)}
                >
                  <option value="flat">as one list</option>
                  <option value="name">grouped by name before /</option>
                  {keys.map((k) => (
                    <option key={k} value={`tag:${k}`}>
                      grouped by tag {k}:
                    </option>
                  ))}
                </Select>
              </div>
            </div>
          }
        >
          {!product ? (
            <Empty title="Pick a product" />
          ) : projects.isPending ? (
            <Loading what="projects" />
          ) : projects.isError ? (
            <ErrorPanel error={projects.error} />
          ) : projects.data.length === 0 ? (
            <Empty title="No projects">under {product.name}</Empty>
          ) : groupBy.kind === "flat" ? (
            projects.data.map((p) => projectRow(p, false))
          ) : (
            groupProjects(projects.data, groupBy).map((g) => {
              const isOpen = open.has(g.name);
              const Chevron = isOpen ? ChevronDown : ChevronRight;
              return (
                <div key={g.name} className="flex flex-col gap-0.5">
                  <button
                    type="button"
                    onClick={() => toggle(g.name)}
                    aria-expanded={isOpen}
                    className="flex w-full items-center gap-1.5 rounded-lg px-1.5 py-2 text-left font-medium hover:bg-hover"
                  >
                    <Chevron className="size-4 shrink-0 text-ink-2" aria-hidden />
                    <span className={g.name === NO_GROUP ? "text-ink-2" : undefined}>{g.name}</span>
                    <span className="ml-auto text-xs font-normal text-muted">
                      {g.projects.length} {g.projects.length === 1 ? "project" : "projects"}
                    </span>
                  </button>
                  {isOpen && <div className="flex flex-col gap-0.5 pl-5">{g.projects.map((p) => projectRow(p, true))}</div>}
                </div>
              );
            })
          )}
        </Column>

        <Column title="Releases" hint="Click a version to open its vulnerabilities.">
          {!project ? (
            <Empty title="Pick a project" />
          ) : releases.isPending ? (
            <Loading what="releases" />
          ) : releases.isError ? (
            <ErrorPanel error={releases.error} />
          ) : releases.data.length === 0 ? (
            <Empty title="No releases">
              under {project.name}: register one, then upload its SBOM.
            </Empty>
          ) : (
            releases.data.map((r) => (
              <div
                key={r.id}
                title={`id ${r.id ?? ""}`}
                className="flex flex-wrap items-center gap-1.5 rounded-lg border border-line px-2.5 py-2"
              >
                <a
                  className="flex items-center gap-1 font-medium text-accent underline underline-offset-2 hover:no-underline"
                  href={releaseHash(r.id ?? "", r.version)}
                  title="Open this release's vulnerabilities"
                >
                  v{r.version}
                  <ArrowRight aria-hidden className="size-3.5" />
                </a>
                <Tags tags={r.tags} />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="ml-auto"
                  aria-label="tags, build profile, rebuild policy…"
                  title="Tags, build profile, rebuild policy"
                  onClick={() =>
                    setTarget({
                      kind: "release",
                      id: r.id ?? "",
                      name: `v${r.version}`,
                    })
                  }
                >
                  <Settings2 aria-hidden className="size-3.5" />
                  Settings
                </Button>
              </div>
            ))
          )}
        </Column>
      </div>

      {target && (
        <TagEditor
          key={`${target.kind}:${target.id}`}
          target={target}
          canWrite={who.data?.can_write !== false}
        />
      )}
      {target && target.kind !== "product" && (
        <BuildProfileEditor
          key={`bp:${target.kind}:${target.id}`}
          kind={target.kind}
          id={target.id}
          name={target.name}
          actor={who.data?.user ?? "operator"}
          canWrite={who.data?.can_write !== false}
        />
      )}
      {target && target.kind === "product" && (
        <BuildConnectionEditor
          key={`bc:${target.id}`}
          id={target.id}
          name={target.name}
          actor={who.data?.user ?? "operator"}
          canWrite={who.data?.can_write !== false}
        />
      )}
      {target && target.kind !== "project" && (
        <RebuildPolicyEditor
          key={`rp:${target.kind}:${target.id}`}
          kind={target.kind}
          id={target.id}
          name={target.name}
          actor={who.data?.user ?? "operator"}
          canWrite={who.data?.can_write !== false}
        />
      )}
      {target?.kind === "project" && project && (
        <RenameProject
          key={project.id}
          project={project}
          productId={product?.id ?? ""}
          actor={who.data?.user ?? "operator"}
          canRename={
            who.data?.scopes
              ? who.data.scopes.includes("admin")
              : who.data?.can_write !== false
          }
          onRenamed={(name) => {
            setProject({ id: project.id, name });
            setTarget({ kind: "project", id: project.id, name });
          }}
          onMerged={(into) => {
            setProject(into);
            setTarget({ kind: "project", ...into });
          }}
        />
      )}
    </div>
  );
}
