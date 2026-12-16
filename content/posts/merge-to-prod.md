---
title: "merge to prod: git, argo workflows, and kargo"
date: 2026-12-16T08:42:00-05:00
draft: false
toc: true
next: true
nomenu: false
notitle: false
---

## tl;dr

earlier this year at EvenUp, i began to look into alternatives to GitHub Actions. not long after that, i ended up rebuilding the entire release path for our applications and microservices. from GitHub Actions, end-to-end, i ended up with 3 open source controllers right on our own cluster:

- **[Argo Events](https://argoproj.github.io/argo-events/)** turns a GitHub push into a run.
- **[Argo Workflows](https://argoproj.github.io/workflows/)** does the bulk of the work: build, test deploy, smoke tests, tags, records, notify (slack).
- **[Kargo](https://kargo.io/)** holds the state of the release (which version is where) and promotes versions between environments.

[Argo CD](https://argo-cd.readthedocs.io/en/stable/) still does the actual deploys. i didn't think anything should replace it, and nothing did.

this design hinges on a central idea: **git tags can be the interface between CI and CD.** Argo Workflows writes tags and Kargo reads tags. neither one needs to call the other to ask "is this commit good?" because the tag *is* the answer. almost every interesting decision in this post (concurrency, retries, idempotency, security) falls out of keeping that contract honest.

i wrote this post to go deep on how the orchestration actually works in practice: the DAG semantics, the locking, the race conditions, the [security model](#security-one-token-per-step), the bugs i hit in the tools, and the places where i changed my mind. 

## why leave github actions?

### outages

this started with GitHub control plane outages, not cost or raw build speed.

even with moving our Actions jobs onto our own GKE cluster with ARC (Actions Runner Controller), hosted runner minutes close to zero, the build pods, the registry, and Argo CD all being ours, GitHub Actions still *started* every job and still *wrote* every check. so on an Actions outage, the picture looked like this:

```mermaid
flowchart TD
  eng(["engineer: push, PR, merge queue"]) --> gh["GitHub<br/>git, Checks, Environments, tokens"]
  gh -->|"Actions must accept the event"| act["GitHub Actions<br/>create the run, write the Check"]
  act -->|"dispatch"| arc
  subgraph ours["ours: up during an Actions outage"]
    arc["ARC runner pod"] --> work["build → push → point Argo CD → wait"]
    reg[("image registry")]
    cd["Argo CD"]
  end
  classDef down stroke:#cf222e,stroke-width:3px
  class act down
```

if (and when) the red box is down, everything in the "ours" box sits idle. even if the cluster is up, the registry is up, Argo CD is up...jobs just wouldn't start.

### three planes

the model that made the decision easy was splitting "CI" into three planes, each of which can fail on its own:

| plane | question | before | after |
|---|---|---|---|
| start | what creates the run? | GitHub Actions | Argo Events, from the GitHub webhook |
| run | what holds the job state? | an ARC pod + a GitHub Check | a Workflow custom resource on our cluster |
| git | where does the commit live? | github.com | github.com |

the migration moves two of the three planes onto infrastructure we already operate. the third one doesn't move, and i want to be upfront about that: a new commit still needs GitHub. if github.com itself is down, there's no webhook, no clone, no merge. the only design that survives a *full* GitHub outage is self-hosted git plus CI that clones from that git, and that's a different (much bigger) project.

### why not another CI vendor

we did a real vendor evaluation (hosted CI, self-hosted CI, alternate git forges). the problem is that a CI-only vendor with GitHub as the git host is still a GitHub-API product for every new commit. a hosted CI vendor adds its own SaaS control plane on top. you swap one start-plane dependency for another, or stack a second one on the first. this also doesn't neatly resolve the "outage" issue, because other vendors are still susceptible to service outages. 

the start plane only moves off GitHub's Actions API if the thing that receives the webhook and creates the run is ours.

### why argo workflows, and why kargo on top

Argo Workflows was a natural fit for the "run" plane because the state of a run is itself a Kubernetes object. that buys properties Actions doesn't have:

- a pod that dies (eviction, node drain, OOM) gets retried in a new pod. the step runs again; the run doesn't restart.
- a controller restart doesn't lose the run. the status lives on the CRD, so a wait resumes.
- a mutex *queues* a second deploy. it never cancels a deploy in flight. Actions `concurrency` with `cancel-in-progress` can kill a deploy halfway through a migration, which is exactly what we don't want.
- the same image goes from test to prod with no unnecessary rebuilds.

but a Workflow is one run. it has no idea which version runs on stage or prod right now, or which commits are eligible to go there. the old Actions flow answered those questions by *inferring* them: scan `stable*` tags, run GitVersion, read a pin file, guess the next commit. Kargo replaces the inference with explicit state. its model is:

- a **Warehouse** watches git and/or a registry and produces **Freight**: an immutable bundle of "this commit + this image."
- a **Stage** is a step in the pipeline (test, stage, prod). it requests Freight from a Warehouse or from an upstream Stage.
- a **Promotion** is one run of a Stage for one piece of Freight. it executes a list of steps (git clone, yaml update, commit, push, argocd-update, http calls).

i ended up thinking of it as "the queue and the picture": Kargo is the queue of tested versions and the picture of what runs where, Argo Workflows is the engine powering the whole thing.

Kargo is Apache-2.0, needs no account or license key, signs users in through Argo CD's Dex, and runs in well under a CPU. we use no paid features.

### what this does not fix

- a full GitHub outage still stops new releases.
- PR checks, the merge queue, Environments, and branch rulesets stay on GitHub. those are GitHub products and Argo can't replace them.
- Slack, Sentry, and Playwright are exactly as reliable as before. a design rule from day one was that none of them may be the thing a release *waits on* for correctness.

## the shape of the system

here's the whole thing in one sketch:

```mermaid
flowchart LR
  merge(["merge to main"]) --> test["test"]
  test -->|"smoke pass"| stable["stable tag"]
  stable --> tl[["test-lane"]]
  tl -->|"cut: person or cron"| v0["vX.Y.0"]
  fix(["PR into release/vX.Y.0"]) -->|"line workflow"| vz["vX.Y.Z"]
  hf(["push to direct-hf/NAME"]) -->|"line workflow"| vhf["vX.Y.Z-direct-hf"]
  v0 --> rl[["release-lane"]]
  vz --> rl
  vhf --> rl
  rl -->|"auto: each new version,<br/>refuses -direct-hf"| stage["stage"]
  stage -->|"promote: person,<br/>only the version on stage"| prod["prod"]
  rl -->|"approve: person,<br/>direct-hf only"| prod
```

and the system context:

```mermaid
flowchart TB
  eng(["engineer"])
  subgraph gh["GitHub"]
    direction LR
    repo[("service repos")]
    ghapi["REST API<br/>(GitHub App)"]
  end
  subgraph cluster["our cluster"]
    recv["webhook receiver<br/>HMAC check"]
    subgraph ae["Argo Events"]
      direction LR
      es["EventSource github"] --> bus[("EventBus<br/>NATS JetStream x3")] --> sen["Sensors"]
    end
    subgraph aw["Argo Workflows"]
      direction LR
      cron["CronWorkflows"] -->|"create Workflow"| ctl["controller + UI"] --> runs["runs of the<br/>WorkflowTemplates"]
    end
    subgraph kg["Kargo"]
      direction LR
      wh["Warehouses"] -->|"Freight"| st["Stages and<br/>Promotions"] --> cpt["ClusterPromotionTasks"]
    end
    apps["Argo CD apps"]
  end
  subgraph ext["other services"]
    direction LR
    reg[("image registry")]
    gcs[("buckets")]
    sentry["Sentry"]
  end
  slack["Slack"]

  eng -->|"push, merge"| repo
  eng -->|"cut, promote, approve"| st
  repo -->|"push webhook"| recv
  recv -->|"POST /push"| es
  sen -->|"create Workflow"| ctl
  runs -->|"clone, tags, statuses,<br/>deployments, releases"| ghapi
  runs -->|"create Promotion (cut)"| st
  runs -->|"patch and sync (test)"| apps
  runs -->|"images, artifacts, records"| ext
  runs -->|"chat.postMessage, chat.update"| slack
  wh -->|"poll tags"| repo
  wh -->|"poll tags"| reg
  cpt -->|"POST Workflow, poll"| ctl
  cpt -->|"git push pin file"| repo
  cpt -->|"argocd-update (stage, prod)"| apps
```

a few words you'll see a lot:

- **stable tag**: `stable_YYYY_MM_DD_HH_MM_SS`. goes on a commit *and* its image after the smoke tests pass on test.
- **version tag**: `vX.Y.0` is a cut. `vX.Y.Z` (Z > 0) is a fix on a release line. `vX.Y.Z-direct-hf` is a direct prod hotfix.
- **release line**: the branch `release/vX.Y.0` that a cut creates. fixes for that version land there.
- **pin**: the version in `argocd/app-stage.yaml` / `argocd/app-prod.yaml` on `main`. Kargo commits it as the git record of what each environment should run.
- **mergeback**: the PR that carries a fix from a release line back to `main`.

a person acts exactly twice on the happy path: the cut (if it's not a cron) and the prod promote. everything else is automatic.

## tags are the interface

### the handshake

the contract between the CI half and the CD half is one Kargo Warehouse definition:

```yaml
kind: Warehouse
metadata:
  name: test-lane
spec:
  freightCreationPolicy: Automatic
  interval: 5m0s
  freightCreationCriteria:
    expression: |
      imageFrom('REGISTRY/<service>').Tag == commitFrom('https://github.com/evenup/<service>').Tag
  subscriptions:
    - image:
        repoURL: REGISTRY/<service>
        # stable_YYYY_MM_DD_HH_MM_SS sorts by time as text.
        imageSelectionStrategy: Lexical
        allowTagsRegexes:
          - ^stable_[0-9]{4}(_[0-9]{2}){5}$
        cacheByTag: true
        discoveryLimit: 20
    - git:
        repoURL: https://github.com/evenup/<service>
        commitSelectionStrategy: NewestTag
        allowTagsRegexes:
          - ^stable_[0-9]{4}(_[0-9]{2}){5}$
        blobless: true
        discoveryLimit: 20
```

the Warehouse subscribes to two things: the stable tags in the image registry and the stable tags in git. it only creates Freight when the newest of each has the same name. the release workflow writes both tags in one step after the smoke tests pass, so a Freight in `test-lane` means that commit and image deployed to test and passed.

there's no shared database and no "is it tested?" API. Kargo polls, Argo writes tags, and the tag name is the join key.

the tag name is the commit's committer time in UTC, so `Lexical` sorting is chronological and re-running the step for the same commit produces the same tag name.

on busy repos we also have to prune old stable tags. above 1,000 matching tags, Kargo's Warehouse gives up its ref short-circuit and falls back to cloning the repo on every reconcile. both `test-lane` (`discoveryLimit: 20`) and our monorepo guard only inspect the newest 20 stable tags anyway. after `stable` creates the new tag, it deletes stable tags for that service older than 30 days while keeping at least the newest 20, capped at 500 deletions per push so a backlog drains across runs. the prune runs in its own shell so a delete failure leaves the old tags alone and never fails the release.

a chart-only service (no image) has no image subscription, and its Freight is just the commit.

### tags never move

`cacheByTag: true` tells Kargo to cache the first digest it reads for a tag and never re-check it. that helps performance on images with thousands of tags, but it means a tag can't change after its first push or Kargo will keep pointing at the old digest.

that constraint shaped the build. pushing `merged-<sha>` and then adding OCI annotations changes the manifest digest, which would push `merged-<sha>` twice. instead, the build pushes a throwaway tag (`unstamped-<sha>`) and a separate step adds annotations and pushes `merged-<sha>` once:

```bash
# build:  BuildKit pushes REGISTRY/<service>:unstamped-<sha>
# stamp:
crane mutate "${IMAGE}:unstamped-${GIT_SHA}" \
  --annotation "org.opencontainers.image.created=${CREATED}" \
  --annotation "org.opencontainers.image.source=${REGISTRY_UI_URL}" \
  --annotation "org.opencontainers.image.revision=${GIT_SHA}" \
  --tag "${IMAGE}:merged-${GIT_SHA}"
```

(the annotations also fix an annoying UI quirk: our base image set `source` and `revision` to the upstream Docker library repo, and Kargo renders those as links in its UI. every Freight linked to the Python image's GitHub.)

the same rule applies to every tag operation in the system. the helper that adds a registry tag refuses to overwrite:

```bash
# add_tag IMAGE FROM TO: tag IMAGE:FROM as TO, unless TO exists. tags add on an existing
# tag deletes it first, and the service account has no artifactregistry.tags.delete.
add_tag() {
  local found=0
  has_tag "$1" "$3" || found=$?
  case "${found}" in
    0) return 0 ;;
    1) gcloud artifacts docker tags add "$1:$2" "$1:$3" --quiet ;;
    *) return 1 ;;
  esac
}
```

the return code has three states: 0 exists, 1 does not exist, 2 error. a lot of shell in this system distinguishes "no" from "the call failed," because treating an API error as "no" is how i got duplicate tags. `has_tag` is also one Artifact Registry `tags.get` call instead of `gcloud ... list --filter`, which reads every tag of the image (~30 s for a few thousand tags).

### version tags are annotated

the second Warehouse, `release-lane`, subscribes only to version tags:

```yaml
kind: Warehouse
metadata:
  name: release-lane
spec:
  interval: 1m0s
  subscriptions:
    - git:
        commitSelectionStrategy: NewestTag
        allowTagsRegexes:
          - ^v[0-9]+\.[0-9]+\.[0-9]+(-direct-hf)?$
```

`NewestTag` picks the tag created *last*, not the highest semver. that's deliberate: a fix on an older release line (`v1.41.3` minted after `v1.42.0`) must still produce Freight. for "created last" to mean anything, the tags have to carry a timestamp, so every version tag is an **annotated** tag. a lightweight tag has no time of its own.

`release-lane` has no image subscription. it doesn't need one: the step that mints a version tags the image *before* it pushes the git tag. by the time Kargo can see `v1.42.0` in git, `REGISTRY/<service>:v1.42.0` already exists.

the image also gets a plain `<sha>` tag, because some ephemeral environments deploy `$ARGOCD_APP_REVISION` (the commit) as the image tag.

### the life of a commit

```mermaid
stateDiagram-v2
  state "commit on main, no tag" as Merged
  state "image merged-SHA" as Built
  state "test runs SHA" as OnTest
  state "stable_TIME on the commit and the image" as Stable
  state "Freight verified in test" as InTest
  state "annotated vX.Y.0 on the commit<br/>image tags vX.Y.0 and SHA<br/>branch release/vX.Y.0, draft release" as Cut
  state "app-stage.yaml pins vX.Y.0<br/>stage runs SHA" as OnStage
  state "app-prod.yaml pins vX.Y.0<br/>prod runs SHA<br/>GitHub release published" as OnProd
  [*] --> Merged : push to main
  Merged --> [*] : guard skips (deploy commit, owned, or superseded)
  Merged --> Built : build and stamp, or the image exists
  Built --> OnTest : pin-then-wait
  OnTest --> [*] : smoke fails, no stable tag, can never be cut
  OnTest --> Stable : smoke passes
  Stable --> InTest : test-lane makes Freight, test auto-promotes it
  InTest --> Cut : cut (a person, or the stage cron)
  Cut --> OnStage : release-lane makes Freight, stage auto-promotes it
  OnStage --> OnProd : a person promotes it to prod
  OnProd --> [*]
```

a newer commit can overtake this one at every arrow. we cut the newest Freight in test, not each one. `main` is linear, so the newest tested commit contains every older one.

## from push to pod: the event path

a push goes through four systems before a run exists:

```mermaid
sequenceDiagram
  autonumber
  actor Eng as engineer
  participant GH as GitHub
  participant Rcv as webhook receiver
  participant ES as EventSource
  participant Bus as EventBus (JetStream)
  participant Sen as Sensors
  participant K8s as Kubernetes API
  participant Ctl as Workflow controller

  Eng->>GH: push, or merge a PR
  GH->>Rcv: POST /webhook (X-Hub-Signature-256)
  alt bad signature
    Rcv-->>GH: 401 Unauthorized
  else good signature
    Rcv-->>GH: 202 Accepted
    opt ref is main, release/vX.Y.Z, direct-hf/*, or ephemeral/*
      Rcv->>ES: POST /push (same headers and body)
      ES->>Bus: publish the event
      Bus->>Sen: deliver to each Sensor
      alt SERVICE-main matches (repo, ref main, not a deploy commit)
        Sen->>K8s: create a Workflow from service-release
      else SERVICE-lines matches (release line or direct-hf, not a new branch)
        Sen->>K8s: create a Workflow from service-line
      else no Sensor matches
        Note over Bus,Sen: the event expires
      end
      K8s-->>Ctl: watch event, a new Workflow
    end
  end
```

### the receiver

GitHub sends an org-level push webhook to a small Express service. it does three things:

```ts
app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.headers['x-hub-signature-256'] as string;
  if (!(await webhooks.verify(req.body.toString(), signature))) {
    res.status(401).send('Unauthorized');
    return;
  }
  res.status(202).send('Accepted');
  // ... dispatch to handlers
});
```

1. verifies the HMAC (`X-Hub-Signature-256`) against the raw body. a stranger can't POST a fake push.
2. returns `202` immediately. GitHub gives webhooks a short timeout, and you don't want delivery to depend on downstream latency.
3. forwards pushes whose ref matters (`main`, `release/vX.Y.Z`, `release/<app>/vX.Y.Z`, `direct-hf/*`, `ephemeral/*`) to the Argo Events EventSource, with the same headers and body.

the receiver has no repo allowlist. an earlier version did, which duplicated the list of services the Sensors already had. onboarding a service meant editing two places and they drifted. now the receiver forwards every repo's pushes and the Sensors filter them; unmatched pushes just expire on the bus.

GitHub's redelivery covers the receiver, and `service-catchup` covers anything lost after it.

### the EventSource is receive-only

```yaml
# Receive-only. Do not set apiToken or githubApp. Those fields make
# the controller create a GitHub webhook.
kind: EventSource
metadata:
  name: github
spec:
  github:
    push:
      webhook:
        endpoint: /push
        port: "12000"
        method: POST
      events: [push]
```

the GitHub EventSource can manage webhooks for you if you give it a token. i didn't want a controller with permission to create webhooks on every repo, so it gets no credentials and only listens for forwarded webhooks.

### the event bus, and the bugs in it

events go onto a three-replica [NATS JetStream EventBus](https://docs.nats.io/concepts/jetstream), each replica with its own persistent disk. this caused a few operational issues:

```yaml
kind: EventBus
spec:
  jetstream:
    replicas: 3
    persistence:
      volumeSize: 10Gi
    streamConfig: |
      replicas: 3
    # Replaces the controller default (max_memory_store: -1, max_file_store: -1).
    # sync_interval default is 2m. A kill then logs "internal inconsistency on recover".
    settings: |
      max_memory_store: 256MB
      max_file_store: 2GB
      sync_interval: 5s
```

- **memory store default.** the controller's default `max_memory_store: -1` lets NATS claim 75% of the *node's* RAM. the container limit is much smaller, so the kernel OOM-killed the process roughly every two hours.
- **fsync default.** with a 2-minute `sync_interval`, an OOM kill left the stream inconsistent on recovery.
- **autoscaler evictions.** consolidation evicts these pods. persistent disks keep the Sensor KV buckets through a move, and a PodDisruptionBudget with `maxUnavailable: 1` keeps quorum.
- **Sensors can die while looking healthy.** a Sensor creates its KV bucket only at process start. if the bucket disappears (bus restart), the reconnect loop logs `nats: bucket not found` every five seconds forever. the pod stays Ready, the Sensor status stays True, and Argo CD stays Healthy. nothing triggers. the workaround is a two-minute CronJob that greps Sensor logs for that string and deletes the pod until this gets fixed upstream.

also: `spec.replicas: 0` does not disable a Sensor. the code treats anything below 1 as 1.

### the sensors

each service gets two Sensors: one for `main`, and one for release lines and hotfix branches. trimmed example of the `main` Sensor:

```yaml
kind: Sensor
metadata:
  name: <service>-main
spec:
  dependencies:
    - name: push-main
      eventSourceName: github
      eventName: push
      filters:
        data:
          - path: body.ref
            type: string
            value: ["refs/heads/main"]
          - path: body.repository.full_name
            type: string
            value: ["evenup/<service>"]
        exprs:
          - expr: '!(message =~ "^(Commit .+ for ArgoCD sync to |pin (test|stage|prod)-)")'
            fields:
              - name: message
                path: body.head_commit.message
  triggers:
    - template:
        name: release
        k8s:
          operation: create
          source:
            resource:
              apiVersion: argoproj.io/v1alpha1
              kind: Workflow
              metadata:
                generateName: <service>-release-
              spec:
                workflowTemplateRef:
                  name: service-release
                arguments:
                  parameters:
                    - name: git-sha
                      value: placeholder
                    - name: service
                      value: <service>
          parameters:
            - src:
                dependencyName: push-main
                dataKey: body.after
              dest: spec.arguments.parameters.0.value
```

the run pins itself to `body.after` (the commit `main` moved to), rather than a PR head, a merge-queue preview SHA, or whatever `main` happens to be when the pod starts. every step that fetches code fetches that SHA.

the commit-message regex prevents loops. Kargo writes pin commits to `main` when it promotes stage or prod, which trigger push webhooks. without the filter, every stage promotion would start a test deploy for a YAML-only commit. the commit message matches the old Actions deploy format so the internal release-notes bot drops them too.

the Workflow controller runs with `templateReferencing: Strict`, so a submitted Workflow can only set `workflowTemplateRef` and `arguments`. it can't pass inline containers or override the service account.

each trigger also stamps two fields on the run so the Argo UI shows where it came from: a label `automated` (`bot`, `no`, `kargo`, `sa`, `cron`) and a description annotation (`Push to main by @someone · commit abc1234 by Someone`).

### catching up

for the rare push that never becomes a run (for example if GitHub webhook delivery is down), `service-catchup` is a manual template. it reads the tip of a branch, picks the newest commit that isn't a deploy commit, checks whether any run already exists for that SHA (by label), and if not, submits `service-release` (for `main`) or `service-line` (for a release line). it doesn't poll GitHub; it reads the tip once.

## the build-and-test DAG

`service-release` is the template every merge to `main` runs. it's a DAG:

```mermaid
flowchart TD
  guard["guard<br/>skip-if-pin"] --> d0{"skip?"}
  d0 -->|"yes"| done(["end, posts nothing"])
  d0 -->|"no"| check["check-image"]
  d0 -->|"no"| plan[["smoke-plan<br/>runs during build + deploy"]]
  check --> d1{"merged-SHA exists?"}
  d1 -->|"no"| clone["clone<br/>that sha, no .git"]
  clone --> build["build<br/>BuildKit → unstamped-SHA"]
  build --> stamp["stamp<br/>crane → merged-SHA"]
  stamp --> d3{"frontend service?"}
  d1 -->|"yes, or chart-only"| d3
  d3 -->|"yes"| assets[["assets<br/>upload JS bundles"]]
  d3 -->|"no"| pin
  assets --> pin["pin-then-wait<br/>point test at the sha"]
  pin --> record[["record"]]
  pin --> follow["follow"]
  pin --> d2{"shards > 0?"}
  plan --> d2
  d2 -->|"yes"| shard[["shard 1..N<br/>smoke · shard"]]
  shard -->|"all end"| merge[["merge<br/>smoke · merge"]]
  d2 -->|"no"| stable
  merge -->|"Succeeded"| stable["stable<br/>stable_TIME on commit + image"]
```

the run holds a `<service>-test` mutex so two runs never deploy test at once.

### failFast: false

by default an Argo DAG stops scheduling new tasks after any task fails, which doesn't work here. `record` (write a GitHub Deployment, a Sentry deploy, a parameter) and `follow` (move a couple of extra environments that track `main`) are secondary. if one of them fails, the run should fail, but smoke tests and `stable` still need to run so the release train doesn't stall.

so the DAG sets `failFast: false`. a failed task blocks its own dependents, the other branches finish, the run ends `Failed`, and the exit hook reports it.

### the skipped-outputs trap

gotcha: the DAG is full of conditional tasks:

```yaml
- name: check
  template: check-image
  when: "{{tasks.guard.outputs.parameters.skip}} == no"
  depends: "guard"
- name: clone
  template: clone
  when: "{{tasks.check.outputs.parameters.exists}} == no"
  depends: "check.Succeeded"
```

if `guard` says skip, Argo skips `check`, and a skipped task has no outputs. if `clone`'s `when` then reads `tasks.check.outputs.parameters.exists`, Argo fails the task for referencing a missing output instead of evaluating it as false.

the fix is `depends: "check.Succeeded"` instead of a bare `check`. a bare `check` matches skipped tasks too, whereas `check.Succeeded` only runs `clone` when `check` actually produced outputs. any task whose `when` reads outputs from another conditional task needs `<task>.Succeeded`. since that's easy to miss in review, `release-guard-check.sh` checks the template in CI.

the same applies to `stamp` (`check.Succeeded && (build.Succeeded || build.Skipped)`) and `stable` (`merge.Succeeded || shard.Skipped`).

### the build

- **rootless BuildKit**: `buildctl-daemonless.sh`, 4 CPU / 24 GiB (bumped from 16 GiB once our largest frontend monorepo enrolled). the nodes run containerd with no Docker socket, so Docker-in-Docker wasn't an option.
- **registry cache**: `--import-cache` / `--export-cache` to `REGISTRY/<service>:buildcache` with `mode=max,ignore-error=true`, so a cache export failure doesn't fail the build.
- **one-hour deadline**: the registry token minted by the init container lasts one hour, so a longer build would finish building and fail to push.
- **retries (`retryPolicy: Always`, limit 2)**: package downloads inside `RUN` steps 404 occasionally.
- **credential handling**: an init container writes Docker `config.json` and pip config to an in-memory `emptyDir` (`sizeLimit: 1Mi`) mounted read-only, and private package indexes go in as BuildKit `--secret`s so they never land in an image layer.
- **Helm render validation**: service build args are checked at render time, failing if a key isn't a valid identifier or a value contains characters outside `[A-Za-z0-9._:/@+=-]`.

`check-image` runs first and checks if `merged-<sha>` already exists in the registry. if it does (a Resubmit, catch-up run, or commit already built by another path), `clone`, `build`, and `stamp` are skipped.

### smoke tests

`smoke-plan` only needs the smoke-test repo, so it runs in parallel with the build and deploy:

1. fetches the smoke-test repo's `main` at depth 1 and runs `git archive` into a tarball in the artifact bucket. every shard uses that tarball, so a merge to the smoke repo mid-run doesn't split shards across two commits.
2. reads the Playwright version from the lockfile and picks the matching `playwright:vX-noble` image.
3. runs `playwright test --list` filtered to `@all-services` or `@<service>` and sets `shards = min(test files, 3)` (the shard balancer keeps one file on one shard, so extra shards would sit idle).

if `shards` is 0, `shard` and `merge` are skipped and `stable` runs after the deploy. otherwise `service-release` fans out N shard pods and one `merge` pod directly in the top-level DAG:

- **gotcha (nested DAGs and Retry)**: originally `service-release` called a nested `smoke.run` DAG that owned `shard` and `merge`. in Argo Workflows v4.1.7, retrying a run after a `stable` failure reset that nested DAG back to `Running` and never closed it, leaving the `<service>-test` mutex locked forever. flattening `shard` and `merge` directly into `service-release` avoided the bug, and we added a Prometheus alert for stuck release mutexes.
- the shards upload blob reports, and `merge` runs `playwright merge-reports --reporter html` and publishes the HTML report before checking shard results so failed runs still have a report.
- a failed shard fails `merge`, so clicking Retry in the UI re-runs `merge` after the shards instead of only the shards.
- retries only cover infrastructure exits: pod errors, eviction / drain (SIGTERM, exit 143), and OOM (SIGKILL, exit 137). a failed test (exit 1) isn't retried so flaky tests stay visible.

the smoke pods run as their own service account with no release secrets and no GitHub token (only `plan` gets a read token), since they run npm packages from another repo.

## concurrency: latest wins, the holder finishes

this is the part that took the most iterations.

### the mutexes

each service has two Argo mutexes:

- **`<service>-test`**: held by `service-release` so only one test deploy runs at a time.
- **`<service>-mint`**: shared by `service-line` and `service-stage-cut` so a release fix and a stage cut can't race to mint the same version number.

Argo mutexes queue waiting runs in `Pending` until the holder finishes, without cancelling the active run.

### the problem with queues

a busy service merges faster than a test deploy finishes (build + deploy + smoke takes several minutes). with a plain FIFO queue, every merge waits its turn and deploys in order. since `main` is linear, commit N+1 already contains commit N, so testing every intermediate commit wastes time.

cancelling the active run on each new merge is worse: under steady merges, no run finishes, nothing gets a stable tag, and the release train starves.

### the guard

`guard` (template `skip-if-pin`) is the first task of every run. it decides whether this run should exist:

```mermaid
flowchart TD
  a{"subject matches the<br/>deploy-commit regex?"} -->|"yes"| s1["skip: a deploy commit tests nothing"]
  a -->|"no"| b{"another run for this sha<br/>is Succeeded or Running?"}
  b -->|"yes"| s2["skip: that run owns the commit"]
  b -->|"no"| c{"a Pending run waits on a newer sha<br/>that is not a deploy commit?"}
  c -->|"yes"| s3["skip: latest wins"]
  c -->|"no, or a GitHub error"| d{"test deploys only:<br/>test already runs a newer sha?"}
  d -->|"yes"| s4["skip: never move test backwards"]
  d -->|"no, no app, or a GitHub error"| e{"monorepo apps only:<br/>package and chart unchanged<br/>since the last verified commit?"}
  e -->|"yes"| s5["skip: this merge did not touch the app"]
  e -->|"no, no base, or any error"| run(["run"])
```

the core of "latest wins" is a few lines of bash against the Kubernetes API and the GitHub compare endpoint:

```bash
# Latest wins: main only moves forward, so a waiting release run for a newer commit also
# tests this commit. This run stops, and that run goes next. The run that holds the mutex
# always finishes, so a steady flow of merges still gets stable tags. A pin commit tests
# nothing, so its run does not count. A GitHub error keeps this run.
for newer in $(jq -r --arg self "${WORKFLOW_NAME}" '.items[]
    | select(.metadata.name != $self and .spec.workflowTemplateRef.name == "service-release")
    | select((.status.phase // "Pending") == "Pending")
    | .spec.arguments.parameters[]? | select(.name == "git-sha") | .value' /tmp/wfs.json); do
  if gh "${GITHUB_TOKEN}" "https://api.github.com/repos/${REPO}/compare/${GIT_SHA}...${newer}" > /tmp/compare.json \
    && [[ "$(jq -r .status /tmp/compare.json)" == ahead ]] \
    && [[ ! "$(jq -r '(.commits[-1].commit.message // "") | split("\n")[0] // ""' /tmp/compare.json)" =~ ${PATTERN} ]]; then
    echo "superseded by ${newer}"
    printf 'yes' > /tmp/skip
    break
  fi
done
```

splitting inside `jq` instead of piping `jq ... | head -n1` avoids a classic `set -o pipefail` failure: on a long squash-merge commit message, `head` closes stdin early, `jq` exits with `SIGPIPE` (141), and `pipefail` fails the guard.

the run holding the mutex always finishes. a newer merge can make a waiting run skip, never the running one, so under any merge rate one run keeps making progress and the effective queue stays one deep (the holder plus the newest waiter).

`Pending` runs don't count as owning a commit (the second rule only checks `Succeeded` and `Running`). a `Pending` run is waiting on the mutex this run holds, so skipping for it would make both runs exit. failed runs don't own the commit either, so reruns of a failed commit still go through.

the newer commit also can't be a deploy commit, since its own run will skip itself. and if the GitHub compare call errors, the run goes ahead (an extra test deploy is better than dropping a commit).

### never move test backwards

the fourth rule handles manual reruns. a Resubmit of an old run, or a manual `argo submit` of an older SHA, would point test back at old code. the guard reads the live Argo CD app's `status.sync.revision` and asks GitHub whether that commit is ahead of ours; if test already runs something newer, it skips.

only `service-release` enables this rule (input `test=yes`). `service-line` reuses the same guard but never deploys test.

### the monorepo rule

for an app inside a monorepo, most merges don't touch it. a false skip here would mean shipping untested code, so the fifth rule is conservative:

- **base commit**: the base is the last *verified* commit, not the parent commit (the newest stable tag present on both the commit and the image, matching `test-lane`). if three merges skip, the next build tests all of their changes together, and changes from a failed run stay in the diff too.
- **affected detection**: `turbo ls --affected` with `TURBO_SCM_BASE=<base>` and `TURBO_SCM_HEAD=<sha>` lists a package when its files, internal dependencies, lockfile entries, or root files like `package.json` change (checking out `package.json` manifests at any depth so turbo sees the full workspace graph). the guard also skips if the app's `Dockerfile` doesn't exist at that commit yet, and runs `git diff` on the app's Helm chart folder because turbo doesn't know charts exist.
- **pinned binary**: turbo is downloaded from npm at a version pinned in the chart and verified against a SHA-512 hash before running, so a commit in the monorepo can't swap the binary.
- **no credentials during turbo**: before running turbo, the guard strips the token from the git remote URL and executes turbo under `env -i` with a minimal environment:

```bash
curl -fsSL -o /tmp/turbo.tgz "https://registry.npmjs.org/@turbo/linux-64/-/linux-64-${TURBO_VERSION}.tgz"
echo "${TURBO_SHA512}  /tmp/turbo.tgz" | sha512sum -c -
# The top folder inside the npm tarball is not always package/, so strip it.
tar -xzf /tmp/turbo.tgz -C /tmp/turbo --strip-components=1
# ...
git remote set-url origin "https://github.com/${REPO}.git"
env -i PATH="${PATH}" HOME="${HOME:-/tmp}" GIT_TERMINAL_PROMPT=0 \
  TURBO_TELEMETRY_DISABLED=1 TURBO_SCM_BASE="${BASE}" TURBO_SCM_HEAD="${GIT_SHA}" \
  /tmp/turbo/bin/turbo ls --affected --output=json > /tmp/affected.json
```

- **blobless fetch**: `git fetch --filter=blob:none` fetches history and trees without file contents (tens of MB instead of hundreds on the frontend monorepo), pulling individual blobs only when read.
- **file output instead of exit code**: the rule runs as its own `bash` script under `set -euo pipefail`. signaling "skip" via exit code would conflate skipping with a crashed tool, so it writes `/tmp/affected-skip` on a positive skip and treats any non-zero exit as "build." (it runs as a separate script rather than a bash function because `set -e` is ignored inside a function called from an `if`.)

any error here falls through to building: better to pay for an extra build than skip a test.

### the retry problem

there's a retry race here too. if a run fails halfway through (say `follow` failed after test deployed) and someone clicks Retry an hour later, Argo re-runs only the failed nodes. the guard does not run again, even if newer merges have already deployed test.

without a check, the retried run would redeploy the old commit to test, run smoke against it, and write a stable tag that makes Kargo treat the old commit as the newest tested one.

every step after the guard that touches test checks the live commit first:

| step | check | if test runs something else |
|---|---|---|
| `pin-then-wait` | is the commit on test newer than ours? (GitHub compare) | succeed, deploy nothing |
| `follow`, `record` (test), `stable` | is the commit on test *exactly* ours? | succeed, change nothing |
| smoke `shard`, `merge` | does the ConfigMap say test runs our commit? | fail immediately |

a step that stands down writes the live commit to an output named `superseded`, and the Slack reporter skips posting for superseded runs.

because the smoke pods run under the locked-down smoke identity and can't read Argo CD, `pin-then-wait` writes the deployed commit into a ConfigMap after each deploy, and the smoke pods mount it as a volume:

```yaml
volumes:
  - name: test-commits
    configMap:
      name: release-test-commits
      optional: true
```

the kubelet mounts it, so the smoke service account needs no RBAC on ConfigMaps.

unlike the other stand-down steps (which exit 0), the smoke check exits 1. if a smoke step exited 0 without running tests, `stable` would run next and tag a commit that wasn't tested. a skipped test should never look like a pass.

`release-follow-check.sh` checks in CI that every post-deploy step touching test includes this guard.

## test deploys without a git commit

### the rule i wrote, and then broke

the first design had a hard rule: every deploy writes the pin file in git first, then syncs. "supposed to be deployed" lives in git, and rollback is `git revert`. if you patch the live Argo CD app without writing the pin, the cluster and git disagree.

a week into dogfooding i reversed it for test. two reasons:

1. nothing read `argocd/app-test.yaml` from git. the old Actions test deploy patched the live app too. test is an ephemeral environment whose app parameters are owned by Terraform anyway.
2. one pin commit per merge doubled the commits on `main`, and they leaked into the release notes.

stage and prod still go through git. test is "whatever the last good merge was," and Kargo records the result as Freight.

### ci.point

the helper that moves an app is called `point`. it reads the Application, figures out the image tag, and then does **one** JSON patch:

```json
[
  {"op": "replace", "path": "/spec/source/targetRevision", "value": "<sha>"},
  {"op": "replace", "path": "/spec/source/helm/parameters/<i>/value", "value": "merged-<sha>"},
  {"op": "add", "path": "/operation", "value": {
    "initiatedBy": {"username": "automation"},
    "retry": {},
    "sync": {"revision": "<sha>", "prune": true, "syncStrategy": {"hook": {}}}
  }},
  {"op": "remove", "path": "/status/operationState"}
]
```

the `remove` op is important. my first version set the spec and the operation and left the old `status.operationState` alone. the sync would start, do almost nothing, and then auto-sync would wait five minutes before actually deploying.

the cause is that the Argo CD application controller merges a new `operation` into an existing `operationState`, turning the sync into a partial no-op ([argoproj/argo-cd#20875](https://github.com/argoproj/argo-cd/issues/20875)). the Argo CD API server avoids this by removing `operationState` in the same write when it starts a sync, so `point` puts all three in one patch.

two other Argo CD edge cases came up later:

- **matching the app's prune setting.** `point` reads `spec.syncPolicy.automated.prune` from the Application and sets `"prune"` in the sync operation to match (when auto-sync is enabled). this sync replaces auto-sync for the new revision; without `prune`, a commit that deletes a resource (such as dropping an HPA) leaves the app `OutOfSync`, and Argo CD's self-heal sync then prunes it and overwrites `operationState.syncResult` while `point` is reading it.
- **0-replica ("stopped") services.** `point` normally checks that `status.summary.images` contains the exact image tag. but `status.summary.images` only lists images of running *pods*. a service stopped in test (scaled to 0 replicas) has no pods running the new image, and an old hook Job that the chart no longer renders can keep its pod around, leaving only an old image in the summary. so if the image isn't in `status.summary.images`, `point` falls back to `status.operationState.syncResult.resources` for the target revision and passes if a `Synced` resource applied that image.

then it polls every five seconds until all of these are true at once:

- `sync.status == Synced`
- `health.status == Healthy`
- `operationState.phase == Succeeded`
- `sync.revision == <sha>`
- `status.summary.images` contains the exact image tag (or, for a 0-replica service, the sync result for `<sha>` applied it)

there are two budgets. the sync gets **70 minutes** (840 polls) because PreSync hooks run database migrations, and the longest migration deadline in the fleet is 60 minutes. but once the sync phase is `Succeeded`, the rollout gets only **15 minutes** (180 polls), because an image that crash-loops never becomes Healthy and you don't want to wait 70 minutes to find out.

the operation has `retry: {}` (no retries). if the sync phase is `Failed` or `Error` *for this revision*, it stays failed, so `point` returns immediately instead of polling until the timeout.

on failure, `point` writes a Slack-formatted link to the most useful page: the logs of the failed hook Job or Pod if there is one (usually the migration), the sync result if the sync failed, or the app otherwise. that link ends up in the failure message, so the person reading Slack lands on the actual error.

also, Terraform owns the parameters of ephemeral apps like test, and a Terraform apply resets the image tag parameter to `$ARGOCD_APP_REVISION`. `point` checks for that literal value and leaves the parameter alone, making sure the image also has a tag equal to the SHA.

## kargo: promotion as a pipeline

### the project

Helm renders one Kargo Project per service from a single values list:

```mermaid
flowchart LR
  subgraph proj["Project SERVICE"]
    direction LR
    tl[("Warehouse test-lane<br/>every 5m<br/>commit + image, same stable tag")]
    rl[("Warehouse release-lane<br/>every 1m<br/>commit with a version tag")]
    test["Stage test<br/>auto · release-test"]
    cut["Stage cut<br/>manual or cron · release-cut"]
    stage["Stage stage<br/>auto · release-stage"]
    prod["Stage prod<br/>manual · release-prod"]
    tl --> test
    tl -->|"verified in test"| cut
    rl --> stage
    rl -->|"verified in stage"| prod
  end
  cut -->|"submits"| sc[["Workflow service-stage-cut"]]
  sc -->|"mints vX.Y.0"| rl
```

the Project also holds an ExternalSecret for the GitHub App credential that Kargo uses to poll tags and push pin commits for that repo.

`cut` is unusual because it deploys nothing. promoting a Freight to `cut` runs a task that submits a Workflow that mints a version. modeling it as a Stage means a cut is a drag-and-drop in the Kargo UI, it has a history, it names an actor, and the scheduled cut uses the exact same path: a CronWorkflow creates a `Promotion` to `cut` through the Kubernetes API. a scheduled cut and a manual cut are indistinguishable downstream.

to pause scheduled cuts across every service at once (for example on a holiday), the cron template (`service-cut-promote`) reads a shared GitHub org variable (`SKIP_SCHEDULED_RELEASE_CANDIDATE_CREATION`) before creating a Promotion, using a dedicated org token with only `organization_actions_variables: read`. when it's `true`, scheduled cuts exit quietly while manual cuts in Kargo still work. if reading the variable fails, the run fails closed and alerts so there's no accidental cut during a pause. to pause just one service, an engineer suspends its CronWorkflow in the Argo UI (Argo CD ignores `spec.suspend`, so the UI owns it).

the Kargo chart sets `minReconciliationInterval` to one minute, so `release-lane`'s 1-minute interval actually applies. a new version reaches stage about a minute after its tag exists. a drag to `cut` lands on stage in about a minute and a half.

### the life of a Freight

a Freight from `release-lane` (one version) moves through these states. the two policy refusals don't send alerts.

```mermaid
stateDiagram-v2
  state "auto-promotion to stage" as PromotingStage
  state "verified in stage<br/>stage pins this version" as VerifiedInStage
  state "refused by stage<br/>direct-hf, no alert" as Refused
  state "approved for prod" as Approved
  state "promotion to prod" as PromotingProd
  state "current in prod<br/>GitHub release published" as InProd
  state "refused by gate-stage<br/>stage pins another version, no alert" as Gate
  state "failed, alert to Slack<br/>promote again" as Failed
  [*] --> PromotingStage : release-lane finds a version tag
  PromotingStage --> VerifiedInStage : Promotion succeeded
  PromotingStage --> Refused : version is vX.Y.Z-direct-hf
  PromotingStage --> Failed : another step failed
  Refused --> Approved : a person approves it
  VerifiedInStage --> PromotingProd : a person promotes it
  Approved --> PromotingProd : a person promotes it
  PromotingProd --> InProd : Promotion succeeded
  PromotingProd --> Gate : stage runs a newer version
  PromotingProd --> Failed : another step failed
  InProd --> [*]
```

### the promotion tasks

each Stage points at a `ClusterPromotionTask`. a task is a list of steps from Kargo's built-in catalog: `git-clone`, `yaml-parse`, `yaml-update`, `git-commit`, `git-push`, `argocd-update`, `http`, `fail`, and so on. here's `release-stage`:

```mermaid
flowchart TD
  subgraph region["steps that stop at the first failure"]
    alias["set-freight-alias<br/>alias = version tag"] --> d1{"ends with -direct-hf?"}
    d1 -->|"yes"| refuse["refuse-direct-hf<br/>fail on purpose"]
    d1 -->|"no"| clone["git-clone main, blobless"]
    clone --> pinf["pin-file<br/>app-stage.yaml targetRevision = vX"]
    pinf --> pini["pin-image, unless chart-only<br/>helm.parameters.0.value = vX"]
    pini --> parse["app-file<br/>read helm.parameters · continueOnError"]
    parse --> sretry["sync-retry<br/>PATCH syncPolicy.retry · continueOnError"]
    sretry --> commit["git-commit<br/>Commit vX for ArgoCD sync to stage"]
    commit --> push["git-push main"]
    push --> sync["argocd-update<br/>desiredRevision = commit sha · 70 min"]
    sync --> healthy["wait-healthy<br/>GET app every 15 s until Synced + Healthy · 20 min"]
    healthy --> autos["reset-auto-sync<br/>PATCH syncPolicy.automated on · continueOnError"]
    autos --> reset["reset-overrides<br/>PATCH helm.parameters · continueOnError"]
    reset --> rec[["submit-record<br/>POST Workflow service-record · no wait"]]
    rec --> recov[["recovered<br/>POST Workflow service-notify · status succeeded"]]
  end
  region -->|"a step failed"| d2{"was it refuse-direct-hf?"}
  d2 -->|"yes: policy, not an incident"| quiet(["end, no alert"])
  d2 -->|"no"| alert[["alert<br/>POST Workflow service-notify · status failed"]]
```

### three Kargo traps

three quirks in Kargo's expression language caught me out, and each one is now a rule in a ~120-line Python linter (`kargo-check.py`) that runs before any task change merges.

**1. `if` doesn't mean what you think.** Kargo runs a step that has an `if` even after an earlier step fails. a step *without* an `if` is skipped after a failure. so `if: ${{ vars.chartOnly != 'true' }}` runs after a failed `git-push`, which is not what anyone means. every `if` must start with `success()`, `failure()`, or `always()`:

```yaml
- uses: yaml-update
  as: pin-image
  if: ${{ success() && vars.chartOnly != 'true' }}
```

**2. `${{` ends at the first `}}`.** the promotion tasks submit Workflows by POSTing JSON built inside an expression. JSON is full of `}}`. Kargo's parser reads `${{` only up to the first `}}`, so the expression silently truncates. the workaround is the alternate delimiter `${% ... %}`:

```yaml
# Kargo reads ${{ only up to the first }}. This JSON holds }}, so it uses ${% %}.
body: '${% quote({"apiVersion":"argoproj.io/v1alpha1","kind":"Workflow", ... }) %}'
```

**3. an empty default is no default.** a task var with `value: ""` is still *required*, and a Stage that doesn't set it can't create a Promotion at all. so chart-only services pass `imageRepo: none` instead of an empty string. related: the `automated` var holds words (`bot`, `kargo`, `sa`, `no`) and not `true` / `false`, because Kargo coerces those into booleans and a Kubernetes label must be a string.

the linter also checks that each task reads earlier steps with `task.outputs`, not `outputs` (which finds nothing inside a task), and that every task that submits a Workflow sets the same trigger metadata.

### submit and poll

Kargo talks to Argo Workflows over the Kubernetes API with two `http` steps and a bearer token:

```yaml
- uses: http
  as: submit-cut
  config:
    method: POST
    url: https://kubernetes.default.svc/apis/argoproj.io/v1alpha1/namespaces/argo-workflows/workflows
    headers:
      - name: Authorization
        value: Bearer ${{ sharedSecret('kargo-workflow-submit').token }}
    body: '${% quote({... "workflowTemplateRef":{"name":"service-stage-cut"} ...}) %}'
    outputs:
      - name: workflowName
        fromExpression: response.body.metadata.name
- uses: http
  as: wait-cut
  config:
    method: GET
    url: https://kubernetes.default.svc/apis/argoproj.io/v1alpha1/namespaces/argo-workflows/workflows/${{ task.outputs['submit-cut'].workflowName }}
    pollInterval: 30s
    # A new Workflow has no status yet. A nil phase must wait, not fail.
    successExpression: response.status == 200 && response.body != nil && response.body.status != nil && response.body.status.phase == 'Succeeded'
    failureExpression: response.status == 200 && response.body != nil && response.body.status != nil && (response.body.status.phase == 'Failed' || response.body.status.phase == 'Error')
```

the nil checks are needed because a freshly created Workflow has no `status` yet. if the failure expression were "phase is not Succeeded," the first poll would fail the Promotion. when neither expression matches, Kargo keeps polling.

each submitted run gets labels `kargo-stage` and `kargo-promotion`, so its Slack status line can link back to the Kargo Stage. the actor of the Promotion (the person who clicked, or `controller:` for an auto-promotion) becomes the run's `releaser` parameter.

### pinning and syncing

the stage and prod tasks write the version into the pin file, commit with the Actions-compatible message plus two trailers, and push:

```text
Commit v1.42.0 for ArgoCD sync to stage

Kargo-Promotion: stage.01jc...
Source-Commit: 9f3e...
```

then `argocd-update` syncs the app. a few things took debugging:

- **`desiredRevision` is the commit SHA, not the tag.** Argo CD stores the resolved SHA in `status.sync.revision`. if you tell Kargo to wait for `v1.42.0`, it compares that to a SHA forever and times out.
- **the default timeout is 5 minutes.** the sync includes the PreSync migration Job. the step has `retry.timeout: 70m`, which is longer than the longest migration deadline. a migration that *hits* its deadline fails the sync, and the step fails immediately. the 70 minutes is a ceiling, not a wait.
- **transient sync errors need `syncPolicy.retry` on the app itself.** `argocd-update` copies the app's `spec.syncPolicy.retry` into its sync operation. without it, a single transient 5xx from the cluster gateway fails the sync, and Kargo retrying the `argocd-update` step never starts a new sync because it finds the failed sync of that same Promotion at the desired revision. so `sync-retry` merge-patches `spec.syncPolicy.retry` (`limit: 2`, 10 s then 20 s backoff, `continueOnError: true`) onto the app. it runs before `git-commit` and `git-push` rather than right before `argocd-update`, because Kargo reads the Argo CD Application from a cache and putting the patch earlier gives the cache time to observe it.
- **`argocd-update` does not wait for Healthy.** a sync ends when Argo CD finishes applying manifests and hooks, *not* when the new pods roll out and pass readiness probes. so right after `argocd-update`, a `wait-healthy` `http` step polls the Application every 15 seconds (20-minute timeout, `errorThreshold: 5` so one transient HTTP blip doesn't fail the wait, fail fast on 403/404):

```yaml
- uses: http
  as: wait-healthy
  retry:
    timeout: 20m
    errorThreshold: 5
  config:
    method: GET
    url: https://kubernetes.default.svc/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/${{ vars.appName }}
    pollInterval: 15s
    successExpression: >-
      response.status == 200
      && response.body.status?.sync?.revision == '${{ commitFrom(vars.gitRepo).ID }}'
      && response.body.status?.sync?.status == 'Synced'
      && response.body.status?.health?.status == 'Healthy'
      && response.body.status?.operationState?.phase == 'Succeeded'
      && (response.body.status?.reconciledAt ?? '') >= (response.body.status?.operationState?.finishedAt ?? '~')
    failureExpression: response.status == 403 || response.status == 404
```

the last clause matters: `reconciledAt >= operationState.finishedAt`. without it, you can read the `Healthy` status computed *before* the sync finished and declare victory on a rollout that hasn't even started. if the Deployment never becomes healthy, `wait-healthy` fails at 20 minutes, `alert` posts, and neither `record` nor `publish` runs.

after `wait-healthy` succeeds, two cleanup steps restore standard GitOps state (both `continueOnError: true`):

- **`reset-auto-sync`** merge-patches `spec.syncPolicy.automated` (`enabled`, `prune`, `selfHeal` = `true`, preserving `retry` and `syncOptions`) in case someone disabled auto-sync during an incident. it runs before `reset-overrides` because `reset-overrides` relies on auto-sync to apply its patch, and it never runs on a failed Promotion so holding a broken release keeps auto-sync off.
- **`reset-overrides`** removes Helm parameters that people set by hand in the Argo CD UI during an incident, replacing `spec.source.helm.parameters` with the list from the pin file. it runs *after* `argocd-update` and `wait-healthy` so its own sync (which also re-runs the migration hook) doesn't eat into their timeouts, and it skips itself if the file's list doesn't contain this version's image tag, because a merge patch replaces the whole list and that would delete the tag from the app.

Kargo only updates an Argo CD app that names its Stage in the `kargo.akuity.io/authorized-stage` annotation, so a misconfigured Stage can't deploy another service's app.

### the prod gate

the prod task opens with this:

```yaml
- uses: yaml-parse
  as: stage-pin
  config:
    path: ./src/argocd/app-stage.yaml
    outputs:
      - name: revision
        fromExpression: spec.source.targetRevision
- uses: fail
  as: gate-stage
  if: ${{ success() && !(vars.version matches '-direct-hf$') && task.outputs['stage-pin'].revision != vars.version }}
  config:
    message: stage revision ${{ task.outputs['stage-pin'].revision }} is not ${{ vars.version }}
```

Kargo already restricts prod to Freight that was *verified in stage*. `gate-stage` is stricter: prod takes only the version that stage pins **right now**. a Freight that was on stage last Tuesday is verified in stage, but if stage has since moved on to a newer candidate, promoting the old one to prod would ship something that isn't what people are looking at on stage. the source of truth for "what stage runs" is the git pin, not Kargo's history.

this makes rollback a two-step promotion: promote the older Freight to stage, then to prod. after the first step, stage pins the older version, so the gate passes.

after the deploy, prod submits `service-record` (no wait, `continueOnError`) and `service-publish` (wait). publish flips the draft GitHub release that the cut created into the real release. a failed publish fails the Promotion and alerts.

### expected failures

two failures are expected and don't page anyone: `refuse-direct-hf` on stage and `gate-stage` on prod. both are `fail` steps, and the alert step excludes them:

```yaml
- uses: http
  as: alert
  if: ${{ failure() && status('gate-stage') != 'Failed' }}
```

any other failure submits `service-notify` (`status: failed`), which posts an `@channel` alert with the failed step. Kargo doesn't retry a failed auto-promotion; to try again, you promote again.

when a later Promotion of that same service, stage, and version *succeeds*, the final `recovered` step submits `service-notify` again with `status: succeeded`, which edits any earlier red alerts for that version to green (`failed, then succeeded`, dropping the `@channel`). how it finds those alerts without Slack read permissions is in [records and notifications](#the-status-line).

## versioning and hotfix lines

### one minter

both `service-stage-cut` (a cut) and `service-line` (a fix) call `service-mint` to create version tags. the git ref picks one of three modes:

| ref | mode | next version |
|---|---|---|
| empty (a cut) | minor | `MINOR + 1` of the newest `vX.Y.Z`, patch 0 |
| `release/vX.Y.0` | patch | next free patch on that line |
| `direct-hf/<name>` | direct | next free patch on the line of the version under the commit, plus `-direct-hf` |

examples:

| trigger | tags before | new tag |
|---|---|---|
| stage cut of a commit on `main` | newest `v1.41.3` | `v1.42.0` |
| fix on `release/v1.42.0` | `v1.42.0`, `v1.42.1` | `v1.42.2` |
| push to `direct-hf/login`, branched from `v1.41.3` | `v1.41.3`, `v1.41.4-direct-hf` | `v1.41.5-direct-hf` |
| a second run on the same commit | commit already has `v1.42.2` | `v1.42.2`, reused |

- **idempotent retries**: if the commit already has a matching version tag, the step reuses it instead of minting a new one, so retrying after a partial failure (tag pushed, output lost) is safe.
- **shared patch sequence**: direct hotfixes consume patch numbers too. if `v1.41.4-direct-hf` exists, the next fix on `release/v1.41.0` is `v1.41.5`, so two artifacts never share a version number.
- **branch creation no-ops**: pushing a brand-new `release/v1.42.0` branch or a `direct-hf/` branch from a prod tag carries a commit that already has a version tag, so the minter exits with an empty output instead of minting a duplicate.
- **hotfix base check**: a `direct-hf/` branch must start at a version tag. branching from `main` by mistake would carry commits stage never ran straight to prod, so the minter fails.
- **no backwards cuts**: in `minor` mode, the minter checks `git merge-base --is-ancestor <newest vX.Y.0> <sha>`. dragging an older Freight onto `cut` stops here instead of minting a higher minor version on an older commit and rolling stage backwards.
- **actor tracking**: Kargo gives an email address and the Sensor gives a GitHub login; the minter normalizes them to `email:<addr>` or `github:<login>` and writes `Released-by:` into the annotated tag message so alerts can name who cut it.
- **image check**: unless chart-only, `merged-<sha>` has to exist in the registry before tagging.

the version logic is intentionally minimal: it handles minor, patch, and direct hotfixes and nothing else. if we ever need complex branch rules, the upgrade path is GitVersion.

### release fixes and the mergeback

a merge into `release/v1.42.0` triggers the `<service>-lines` Sensor, which runs `service-line`: guard, build if needed, mint `v1.42.N`, and open a mergeback PR to `main` with the fix cherry-picked and assigned to the author. `release-lane` sees the new tag and stage auto-promotes it.

### the direct prod hotfix

when stage holds a newer candidate and prod needs a fix right now:

1. branch `direct-hf/<name>` from the prod version tag, and land the fix there.
2. `service-line` builds and mints `v1.41.5-direct-hf` (3–4 minutes from push).
3. `release-lane` makes Freight. stage auto-promotes it, and `refuse-direct-hf` fails that Promotion on purpose so stage keeps its candidate without paging anyone.
4. a person approves the Freight for prod in Kargo (a manual override of "verified in stage"), then promotes it. `gate-stage` skips `-direct-hf` versions.

we reuse `release-lane` with a stage refusal instead of adding a second Warehouse for hotfixes, because a second Warehouse would give prod two current Freight streams from the same repo. one lane plus a refused stage Promotion is simpler.

## security: one token per step

a release pipeline takes a pushed commit and puts code into prod, so it's worth locking down like any other production boundary. three rules guided the setup:

1. no long-lived credential is broader than one step needs.
2. code we didn't write never runs next to a write credential.
3. every input crossing a boundary gets validated at that boundary.

### the trust boundaries

```mermaid
flowchart LR
  subgraph untrusted["untrusted"]
    net(["anyone on the internet"])
    code(["repo code, images,<br/>npm packages"])
  end
  subgraph gh["GitHub (trusted for git)"]
    hook["push webhook"]
  end
  subgraph cluster["our cluster"]
    recv["receiver<br/>HMAC check"]
    sen["Sensors<br/>push only, one repo + ref"]
    ctl["Workflow controller<br/>Strict template refs"]
    subgraph pods["pods, one identity per role"]
      own["our scripts<br/>scoped write tokens"]
      run["build, smoke, turbo<br/>no write credential"]
    end
    kargo["Kargo<br/>SSO, promote by group"]
  end
  ceiling[("write ceiling:<br/>IAM roles, App token scopes,<br/>Kargo RBAC")]
  net -->|"POST"| recv
  hook --> recv
  recv --> sen --> ctl --> pods
  code -.->|"runs only here"| run
  pods --> ceiling
  kargo --> ceiling
```

summary of the security controls across the pipeline:

| threat | control | details |
|---|---|---|
| a stranger POSTs a fake push | HMAC check on the raw body. the EventSource holds no credentials | [the receiver](#the-receiver), [the EventSource](#the-eventsource-is-receive-only) |
| a fork or a hostile PR triggers a deploy | only `push` events are forwarded. each Sensor matches one repo and one ref. the run is pinned to `body.after`, never a PR head | [the sensors](#the-sensors) |
| whoever can create Workflows runs arbitrary pods | `templateReferencing: Strict`: a run can only pick a reviewed template and pass parameters. every parameter is validated | [input validation](#input-validation) |
| repo code steals a write credential | build, smoke, and turbo never see a GitHub write credential. turbo runs under `env -i` after the token leaves the git remote | [the build](#the-build), [smoke tests](#smoke-tests), [the monorepo rule](#the-monorepo-rule) |
| the repo picks the binary that runs | turbo is pinned by version and SHA-512 in the chart, not in the repo | [the monorepo rule](#the-monorepo-rule) |
| a hostile image exfiltrates the pod token | the asset export rejects links and special files before any upload | [gcp](#gcp) |
| secrets land in an image layer | registry creds in an in-memory volume, package indexes as BuildKit secrets, every `.git` deleted before the build | [the build](#the-build), [github](#github) |
| a bad values entry injects shell | Helm fails the render on a bad build arg, path, or context | [the build](#the-build) |
| a compromised release pod promotes to prod | its Kargo role can promote to `cut` and nothing else | [kubernetes and kargo](#kubernetes-and-kargo) |
| a misconfigured Stage deploys someone else's app | Kargo only updates an Argo CD app that names the Stage in `kargo.akuity.io/authorized-stage` | [pinning and syncing](#pinning-and-syncing) |
| untested code reaches prod | no smoke pass, no stable tag, no Freight. `gate-stage`. a person for prod. an approval for a direct hotfix | [tags are the interface](#tags-are-the-interface), [the prod gate](#the-prod-gate) |

### github

there are no personal access tokens anywhere in the release path, read or write. one GitHub App holds the write permissions, and each step that writes to GitHub mints its own installation token scoped to one repository with only the permissions of that step. even read-only steps (`clone`, `guard`, `smoke-plan`) use a 1-hour installation token from a separate read-only GitHub App, refreshed by External Secrets Operator.

```bash
app_token() {
  printf '%s\n' "$APP_PRIVATE_KEY" | sed 's/\\n/\n/g' > /tmp/app.pem
  b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  now=$(date +%s)
  h=$(printf '%s' '{"alg":"RS256","typ":"JWT"}' | b64)
  p=$(printf '%s' "{\"iat\":$((now-60)),\"exp\":$((now+540)),\"iss\":\"${APP_ID}\"}" | b64)
  jwt=$h.$p.$(printf '%s' "$h.$p" | openssl dgst -sha256 -sign /tmp/app.pem -binary | b64)
  id=$(gh "$jwt" https://api.github.com/orgs/evenup/installation | jq -r .id)
  token=$(gh "$jwt" -X POST "https://api.github.com/app/installations/$id/access_tokens" -d "$1" | jq -r .token)
  # GitHub can refuse a new token for some seconds ("Repository not found"). Wait until it works.
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if gh "$token" "https://api.github.com/installation/repositories?per_page=1" >/dev/null 2>&1; then
      echo "$token"; return 0
    fi
    sleep 2
  done
  return 1
}
# repo_token PERMISSIONS: an App token for the repo of this run only.
repo_token() { app_token "$(jq -nc --arg r "${REPO_NAME}" --argjson p "$1" '{repositories: [$r], permissions: $p}')"; }
```

that's a JWT signed with `openssl` in bash. it's ~20 lines with no dependencies beyond what's already in the image, and if a second App ever appears it can move to a sidecar. the retry loop is there because a freshly minted installation token sometimes returns "Repository not found" for a few seconds.

callers ask for only what they need:

| step | token |
|---|---|
| commit status hooks | `statuses: write` |
| `stable`, `service-mint`, `service-stage-cut`, `service-publish` | `contents: write`, `workflows: write` (GitHub rejects creating a ref or publishing a release when the commit differs from `main` in `.github/workflows`) |
| mergeback | `contents`, `pull_requests`, `workflows: write` (so a fix to `.github/workflows` can be cherry-picked) |
| `service-cut-promote` | `organization_actions_variables: read` (org-scoped, only to read the global pause variable) |
| clone, guard, smoke plan | 1-hour token from a separate read-only GitHub App (via External Secrets Operator) |

the JWT is valid for nine minutes and the installation token for an hour. nothing is written to disk outside the pod's `/tmp`.

the clone fetches exactly one commit by URL (`git fetch --depth 1 https://x-access-token:...@github.com/... <sha>`), so git writes the URL to `FETCH_HEAD` without the token and never stores it in `.git/config`. then it deletes every `.git` (including submodule `.git` files) before the build, because the Dockerfiles `COPY . /code` and repo history has no business in an image layer.

### gcp

no service account JSON keys exist. each Kubernetes service account is bound to a GCP service account through Workload Identity, and each role gets its own pair:

| identity | used by | can |
|---|---|---|
| release | every release step | push images, patch Argo CD apps, create Workflows |
| smoke | `plan`, `shard`, `merge` | write to the smoke artifact bucket. no release secrets, no GitHub write |
| assets | `service-assets` only | read the registry, write the frontend asset bucket |

for example, frontend services serve their JS bundles from a bucket. `service-assets` runs `crane export` on the image and copies two folders into the bucket; only its identity can write there, so the main release identity can't.

`service-assets` also treats the image as untrusted data: if either bundle directory is a symlink or contains any symlinks or special files, the step aborts before uploading anything. otherwise a malicious image with `assets -> /var/run/secrets/kubernetes.io/serviceaccount` would upload the pod's token to a public bucket.

### kubernetes and kargo

- **Kargo → Argo Workflows** uses one shared token (`kargo-workflow-submit`) whose service account can create and get Workflows in one namespace, and `get` and `patch` the stage and prod Argo CD apps.
- **Argo Workflows → Kargo** goes the other direction for the scheduled cut. the release service account has a Kargo Role in each Project that allows `get` and `promote` on the Stage `cut` only, plus `create` on Promotions, so a compromised release pod can't promote to stage or prod.
- **Kargo → GitHub** uses a per-Project ExternalSecret that pulls the GitHub App credential from Secret Manager. Kargo uses it only for the Project's repo (it matches on `repoURL`).
- **people** sign in to Kargo and the Argo UI through SSO (Argo CD's Dex, which passes Google groups). a group of engineers can cut, promote, approve, abort, and retry; a separate admin group runs the platform; everyone else is read-only.

### input validation

every script step validates its inputs before doing anything (`git-sha` must match `^[0-9a-f]{40}$`, version tags must match their regex). service settings are validated at Helm render time so a typo in values fails the render instead of generating a broken shell script. with `templateReferencing: Strict`, parameters are the only input to a submitted run.

## records and notifications

### service-record

after each deploy (test inside the release DAG; stage and prod submitted by Kargo with no wait), `service-record` fans out to the tools that care:

- a **GitHub Deployment** with a success status, `production_environment: true` for prod. our issue tracker moves linked tickets when the prod Deployment appears.
- a **parameter store** entry for the environment, which an internal CLI reads to answer "what runs in prod?" and to compute the previous version.
- a **Sentry release and deploy**. if Sentry rejects the repository refs (400, unknown repo), it retries without refs instead of failing.
- for stage and prod, **release notes**: the PRs between the previous version and this one, as JSON uploaded to a bucket. an internal bot ingests the file and posts the notes to Slack with a checkbox per author, so authors can confirm their change looks right on stage.

`record` retries twice (a second Deployment or parameter version does no harm). the notes step is `continueOn: failed`. Sentry and dispatch failures are logged, not fatal.

### the status line

each release run posts one Slack message and updates it when the run finishes:

```mermaid
stateDiagram-v2
  state "no message" as NoLine
  state "started" as Started
  state "succeeded in DURATION" as Succeeded
  state "failed after DURATION<br/>thread reply with the failed steps,<br/>@channel, reply_broadcast true" as Failed
  state "one failure post, @channel" as FailurePost
  state hasline <<choice>>
  state noline <<choice>>
  [*] --> NoLine : the run starts
  NoLine --> Started : start / chat.postMessage, save ts
  NoLine --> noline : end, no start line
  noline --> [*] : Succeeded / post nothing
  noline --> FailurePost : Failed or Error / chat.postMessage
  Started --> hasline : end
  hasline --> Succeeded : Succeeded / chat.update
  hasline --> Failed : Failed or Error / chat.update, then a reply
  Succeeded --> [*]
  Failed --> [*]
  FailurePost --> [*]
```

- the start template saves the message `ts` as a global workflow output, and the exit hook's end template reads it and calls `chat.update`.
- editing a message doesn't notify anyone, so failures also post a thread reply with `reply_broadcast: true` and `@channel`.
- if every failed step is a smoke step, the deploy itself succeeded, so there's no `@channel`.
- test deploys post nothing on success. a busy service merges dozens of times a day, and posting on every merge just makes people mute the channel. the commit status on GitHub and the Argo UI show running deploys.
- superseded runs post nothing.
- status posts never fail the run they report on: the script exits 0 on error so a Slack outage doesn't fail a deploy.

Promotion failure alerts (`service-notify`) self-heal without extra Slack permissions. the Slack bot has no `channels:history` scope, so when a later Promotion of the same version succeeds, the bot can't search the channel for its earlier red alert. instead, every failed `service-notify` run stamps itself with labels (`service`, `notify-stage`, `notify-version`, `notify-status=failed`) and saves `alert-channel`, `alert-ts`, and `alert-title` as Workflow outputs. when the `recovered` step runs `service-notify` with `status: succeeded`, it lists prior failed runs by label selector (`kubectl get workflows -l ...`), reads their saved timestamps, and calls `chat.update` to turn each red alert green, using Argo's 7-day run history as the lookup table.

### metrics

the Workflow controller emits two Prometheus histograms: `release_run_duration_seconds{kind}` (merge, cut, line) and `release_step_duration_seconds{step}` (build, test-deploy, follow, smoke). since a metric name has to keep one help text and one bucket list, only two Helm helpers define them.

## checks and docs

a lot of the rules above are easy to break during a refactor, so each one has a CI check that runs on chart changes:

```text
release-guard-check.sh       skipped outputs → .Succeeded dependencies
release-follow-check.sh      every post-deploy step checks the live commit
release-affected-check.sh    the monorepo skip rule
release-assets-check.sh      asset upload placement in the three templates
release-direct-hf-check.sh   hotfix branch rules
release-names-check.sh       tag / branch / pin names across three charts
release-cut-cron-check.sh    stage cron wiring
release-posts-check.sh       Slack post formats
release-prune-check.sh       30-day stable tag pruning (keep newest 20)
services-lists-check.sh      the three services lists agree (pre-commit)
smoke-check.sh               smoke template contract
ci-lib-inline.sh             inlines ConfigMap shell helpers so static checks see full scripts
kargo-check.py               six Kargo expression faults
```

they're small `yq` and `grep` scripts with clear failure messages, not a test framework.

the docs live next to the YAML as Mermaid diagrams (activity diagrams for DAGs and tasks, sequence diagrams for cross-system flows, state machines for Freight and the status line). template changes update their diagram in the same PR, and if the two ever disagree, the YAML is the source of truth.

## the cutover

### one destination, one writer

the main rule during cutover was one writer per destination (one Argo CD app and its pin file). if both the old Actions deploy workflow and the new Sensor are on for the same app, one merge deploys twice and the two writers fight over the pin.

so the migration went destination by destination, then service by service:

1. **test for one dogfood service.** Sensor on, `deployment.yml` off, in the same window.
2. **parameterize the templates.** the first template hard-coded the dogfood repo, image, and app name; nothing else moved until a second service could reuse it.
3. **stage via Kargo for the dogfood service.** turn off the Actions stage deploy and the Actions "promote test to stage" workflow in the same window as the first stage Promotion.
4. **the release train**: version mint, release branches, release-line Sensor.
5. **test for each other service**, one repo at a time.
6. **stage, then prod, per service.**
7. **the monorepos last**, because they needed the affected-package rule and per-app names.

we disabled old Actions workflows (`workflow_dispatch` + `if: false`) instead of deleting them, and kept each one on until the new writer completed a full release train cleanly.

### proving durability

before moving services over, i tested three failure modes:

1. **kill the build pod mid-build.** the step must retry in a new pod and still push one tag.
2. **restart the Workflow controller during the Argo CD wait.** the wait must resume without changing the image tag.
3. **break Slack on purpose.** the deploy still has to pass.

### speed

the first measured run for a skeletal service took 16 minutes: about 12 of work and 3.5 of waiting between steps. a warm-cache run of the same service took about 7. almost all of the difference was cold image pulls: the first step pulled `cloud-sdk:slim` and `apt-get install`ed `jq`; another step started on a node that had to pull a large image from scratch.

most of the speedup came from a few changes: one small script image for all steps (it already has `jq`, `curl`, and `gcloud`), a DaemonSet that pre-pulls it and the build images on the workflow nodes, a registry HEAD instead of `gcloud artifacts docker images list`, and BuildKit layer cache.

comparing first-attempt successes across six services before and after cutover (30 days of GitHub Actions runs vs. weeks of live Argo + Kargo runs):

| phase | GitHub Actions median (p90) | Argo + Kargo median (p90) | per-service speedup |
|---|---|---|---|
| merge to test | 14.5m (28.0m) | 7.5m (16.9m) | 1.5x to 2.1x |
| cut to stage | 6.8m (9.7m) | 3.2m (5.3m) | 1.6x to 3.1x |
| promote to prod | 7.2m (11.1m) | 2.4m (4.8m) | 1.7x to 3.4x |
| release-line fix | 9.5m (15.0m) | 6.0m (9.4m) | 1.1x to 1.9x |

one bonus from leaving Actions `schedule`: the old scheduled cut crons started 14.4 minutes late at the median (26.5m p90) because GitHub throttles cron triggers on the hour. Kubernetes `CronWorkflow` fires on time.

### scaling: controller memory and node pools

enrolling our largest frontend monorepo (multiple apps out of one repo) hit bottlenecks in the controllers rather than the builds:

- **inline shell helpers were ~70% of every Workflow object.** Argo Workflows stores *two* copies of every template a run executes (`storedTemplates` and `storedWorkflowTemplateSpec`), and the controller's informer holds every Workflow in memory for its entire 7-day TTL. at high run volume, inlining shared bash helpers into every template bloated the controller's heap fast. we moved the large helpers (`ci.service`, `ci.point`, `ci.tags`, `ci.app-token`, and friends) into one read-only ConfigMap (`ci-lib`) mounted at `/ci-lib`, and replaced each inline block with `source /ci-lib/<name>.sh`. one consequence: a Retry now runs the *current* helpers from the ConfigMap rather than the snapshot from the first attempt.
- **`GOMEMLIMIT` and `DEFAULT_REQUEUE_TIME`.** setting `GOMEMLIMIT` slightly below the controller's container memory limit tells Go's runtime to run GC harder before the kernel OOM-kills the pod. dropping `DEFAULT_REQUEUE_TIME` from Argo's 10-second default to 5 seconds shaved tens of seconds off multi-step runs without hammering the API server.
- **executor sidecar resources (and a Helm gotcha).** Argo attaches `init` and `wait` executor containers to every step pod. without an explicit `executor.resources` block they inherited the namespace LimitRange default on every single pod; once we added an `executor` block to right-size them, the Helm chart flipped the executor image pull policy to `Always` unless `pullPolicy: IfNotPresent` was set explicitly.
- **separating controllers from CI compute.** the Workflow, Kargo, and cert-manager controllers are pinned to static node pools so cluster autoscaler consolidation doesn't trigger leader elections (or pause Promotions on a single-replica Kargo controller). workflow pods select a dedicated CI compute class via `workflowDefaults`, so bursty builds scale their own nodes without touching the control plane.

## what i got wrong, and known limits

### reversals

- **the git pin for test.** i originally wrote "never patch the live app without a pin" in the design doc, then dropped git pins for test because nothing read `app-test.yaml` and per-merge pin commits cluttered `main`. stage and prod still go through git.
- **the smoke suite.** early on i left smoke tests in GitHub Actions since they also gated pre-merge checks and their owners debugged there. once most services moved over, moving `smoke` into a WorkflowTemplate meant an Actions outage no longer blocks stable tags.
- **the deploy-commit filter.** the first filter only dropped `pin test-<service>`. the first stage pin (`pin stage-...`) would have gone straight through and triggered a test deploy of a YAML change. i caught that in review and widened it to `pin (test|stage|prod)-<service>`, then widened it again to match the old Actions commit format so the release-notes bot drops them. it's now one regex tested in both bash and Go (Argo Events' expression engine), since the two regex dialects don't always agree.
- **the receiver allowlist.** removed the duplicate repo list in the webhook receiver so the Sensors are the single source of truth.

### limits

- a full GitHub outage stops new releases. Promotions also need GitHub because they push the pin commit and Argo CD reads the chart from git.
- the deploy-commit regex lives in two values files (Argo Events and Argo Workflows) that have to stay in sync.
- a Slack or Argo Workflows outage fails a stage/prod Promotion after its deploy (because the Promotion waits on `service-publish`). the version still deploys, though the Promotion ends up marked failed.

## closing

that's the whole setup: Argo Events starts the run, Argo Workflows builds, tests, and tags, Kargo tracks Freight and promotes it, and Argo CD reconciles the cluster. keeping git tags as the only interface between CI and CD kept the pieces decoupled enough that once it worked for Kubernetes services, we reused the same Kargo + Argo Workflows flow for data pipelines (Dagster+) and ML workloads (Modal and Vertex AI) by swapping only the deploy template.

most of the work after the first prototype wasn't adding features. it was closing edge cases and deciding which way each failure mode should fail: API errors in change detection build instead of skipping, superseded smoke shards fail instead of passing, an unreadable pause flag fails closed instead of cutting, and notification errors never fail a deploy. writing those rules down as small CI checks kept them from breaking as more services moved over.
