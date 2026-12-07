// The estate cascade: products → projects → releases, with the tag filter and the tag editor
// (EDR-REMEDIATION-01 D7: tags are filters only) and, for a project or a release, the build
// profile editor (EDR-REBUILD-01 D10) and, for a product or a release, the rebuild policy (D11). A release opens its posture.
// An admin can correct a project's name (EDR-KERNEL-01 D5): only the name changes, everything
// keyed to it stays. When the name belongs to another project of the product, the page offers
// to move this project's releases into that one instead (D6), after a preview.
import { useState, type FormEvent, type ReactNode } from "react";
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
import { Empty, ErrorPanel, Loading } from "@/components/states";
import { apiGet, apiPatch, apiPost, apiPut, ApiError } from "@/lib/api";
import {
  useProducts,
  useProjects,
  useReleases,
  useTags,
  useWhoAmI,
  type Project,
  type TagKind,
  type TagSet,
} from "@/lib/queries";
import { releaseHash } from "@/lib/router";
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
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "flex w-full flex-wrap items-center gap-1.5 rounded-lg px-2.5 py-2 text-left hover:bg-hover",
        active && "bg-accent-soft text-accent hover:bg-accent-soft",
      )}
    >
      {children}
      {id && (
        <span className="ml-auto font-mono text-[11px] text-muted">
          {id.slice(0, 8)}
        </span>
      )}
    </button>
  );
}

function Column({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card className="min-w-0">
      <CardHeader className="pb-1">
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-0.5 pt-2">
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
              : `Releases that move: ${plan.moved.map((r) => `v${r.version}`).join(", ")}.`}{" "}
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
            <p className="text-crit" role="alert">
              Cannot merge: both projects have{" "}
              {plan.clashes.map((v) => `v${v}`).join(", ")}. Nothing will
              change.
            </p>
          )}
          <p className="text-ink-2">
            Change every CI job that uploads to {source.name} to {into.name}, or
            its next upload creates {source.name} again.
          </p>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              disabled={
                plan.clashes.length > 0 || merge.isPending || merge.isSuccess
              }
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
  const [draft, setDraft] = useState(project.name);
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
    },
  });
  const name = draft.trim();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(name);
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
      <CardContent>
        <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
          <label htmlFor="rename-project-input" className="sr-only">
            New project name
          </label>
          <Input
            id="rename-project-input"
            className="w-80"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            autoComplete="off"
          />
          <Button
            type="submit"
            disabled={
              !canRename ||
              save.isPending ||
              name === "" ||
              name === project.name
            }
            title={canRename ? undefined : "Renaming needs an admin key"}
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
                  : ""}
          </span>
        </form>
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

  const products = useProducts(tag);
  const projects = useProjects(product?.id ?? null, tag);
  const releases = useReleases(project?.id ?? null, tag);

  const applyTag = (e: FormEvent) => {
    e.preventDefault();
    setTag(tagDraft.trim().toLowerCase());
    setProduct(null);
    setProject(null);
    setTarget(null);
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent>
          <form
            onSubmit={applyTag}
            className="flex flex-wrap items-center gap-2"
          >
            <label htmlFor="estate-tag" className="text-ink-2">
              Filter by tag
            </label>
            <Input
              id="estate-tag"
              className="w-64 font-mono"
              placeholder="e.g. team:payments"
              value={tagDraft}
              onChange={(e) => setTagDraft(e.target.value)}
              autoComplete="off"
            />
            <Button type="submit" variant="outline">
              Apply
            </Button>
            {tag && (
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setTag("");
                  setTagDraft("");
                }}
              >
                Clear
              </Button>
            )}
            <span className="text-muted">
              A release carries its project's and product's tags too.
            </span>
          </form>
        </CardContent>
      </Card>

      <div className="grid gap-4 md:grid-cols-3">
        <Column title="Products">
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

        <Column title="Projects">
          {!product ? (
            <Empty title="Pick a product" />
          ) : projects.isPending ? (
            <Loading what="projects" />
          ) : projects.isError ? (
            <ErrorPanel error={projects.error} />
          ) : projects.data.length === 0 ? (
            <Empty title="No projects">under {product.name}</Empty>
          ) : (
            projects.data.map((p) => (
              <Row
                key={p.id}
                id={p.id}
                active={project?.id === p.id}
                onClick={() => {
                  setProject({ id: p.id ?? "", name: p.name ?? "" });
                  setTarget({
                    kind: "project",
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

        <Column title="Releases">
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
                className="flex flex-wrap items-center gap-1.5 rounded-lg px-2.5 py-2 hover:bg-hover"
              >
                <a
                  className="flex items-center gap-1 font-medium text-ink hover:text-accent"
                  href={releaseHash(r.id ?? "", r.version)}
                  title="Open this release's posture"
                >
                  v{r.version}
                </a>
                <Tags tags={r.tags} />
                <button
                  type="button"
                  className="text-xs text-ink-2 hover:text-accent"
                  onClick={() =>
                    setTarget({
                      kind: "release",
                      id: r.id ?? "",
                      name: `v${r.version}`,
                    })
                  }
                >
                  tags, build profile, rebuild policy…
                </button>
                <span className="ml-auto font-mono text-[11px] text-muted">
                  {(r.id ?? "").slice(0, 8)}
                </span>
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
