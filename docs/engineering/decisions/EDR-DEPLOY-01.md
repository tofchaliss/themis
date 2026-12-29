# EDR-DEPLOY-01 — One image, a staging copy, and a backup that is proven to restore

Status: **Accepted 2026-12-29** (D1: owner's choice of a Docker image, staging first). Live is not
switched; that is a separate owner decision (D6).

## Purpose

Until now the only place to try a change was live: binaries were built on the VM from whatever was
checked out, and the units ran them from that same folder. A build could not be named afterwards, a
prompt or model change met real data first, and there was no backup of the databases.

## Decisions

- **D1 — One container image holds every node.** The nodes share one Go module and are released
  together, so seven images would only add ways to mix versions. A container names its node as its
  command. *Rejected:* versioned binary folders under systemd. Simpler on one VM, but the planned
  Kubernetes trial needs an image.
- **D2 — An image is built from one commit, never from a working folder.** `staging.sh build` makes
  a clean clone of that commit. Base images are pinned by digest and binaries carry no local path,
  so the same commit gives byte-identical binaries (checked with two builds, one without cache). The
  image ID itself may differ, because it includes file times. What staging tested is therefore
  promoted by **ID**, not rebuilt.
- **D3 — Staging cannot reach live by accident.** Own Postgres, network, keys and loopback-only
  ports. Every peer address is fixed in `compose.yaml`, where it wins over any settings file, since
  a node's defaults (`localhost:808x`) are the live nodes. Delivery, Jira, mail and Jenkins are
  fixed off there too.
- **D4 — Staging uses the live model settings and the live model server.** They are copied from
  `/etc/themis` on each `up`, so the evaluation measures what production would do. The cost is
  shared load. `override.env` changes them for staging only. The golden set is the only data read
  from live.
- **D5 — A backup stops the nodes, and counts only once restored.** Seven databases dumped while
  events flow do not agree about which events were delivered, and the result is silent loss.
  `backup.sh check` restores into throwaway databases and compares exact row counts. A real restore
  renames the current databases and never drops them.
- **D6 — Live stays on systemd for now.** Moving it to the image is a change to production and needs
  its own go-ahead, after staging has been used.

## Limits

- Backup supports a PostgreSQL on the same machine, which is how the installation guide sets it up.
- Images live on the VM only; there is no registry, so another machine has to build its own.
- CI does not build the image yet. A broken `Dockerfile` is noticed at the next staging build.
