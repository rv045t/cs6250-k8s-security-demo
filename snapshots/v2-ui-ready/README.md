# Kubernetes SRE Security & Incident Guard

This CS 6250 extra-credit demo extends the Kubernetes SRE & Networking Lab
with a command-line security audit, enforceable zero-trust network controls,
and guided incident diagnosis and recovery. It uses a local three-node `kind`
cluster, Kubernetes `NetworkPolicy` resources, and the lab's existing
workloads and incident manifests.

> **Repository and sharing requirement:** Publish the code to Georgia Tech
> GitHub (`github.gatech.edu`) for the intended Georgia Tech audience. Do not
> push this code to public `github.com`. The assignment separately requires a
> shareable demo video and a public Ed Discussion post.

## What this adds to the starter lab

The starter provides a three-node `kind` cluster configuration, a setup
script, Nginx and Redis workloads, a Redis client, a netshoot debug pod, and
four intentionally broken incident manifests. Its setup script installs
Cilium and deploys a healthy application baseline, but it does not audit
network security, install a least-privilege application policy set, or
automate incident diagnosis and recovery.

This extension adds:

- **A security guard CLI:** `security_guard/guard_cli.py` checks cluster and
  workload readiness, service endpoints, DNS resolution, TCP reachability,
  and whether namespace traffic is segmented. It safely limits operations to
  the `kind-sre-lab` kubectl context.
- **Zero-trust enforcement:** A namespace-wide ingress and egress default
  deny, with explicit DNS, netshoot-to-Nginx, and Redis-client-to-Redis
  allowlists. The CLI tests allowed and denied flows and can remove only
  policies it manages.
- **Multi-layer incident diagnosis and remediation:** The CLI applies the
  starter's service-routing, NetworkPolicy, image/rollout, and DNS incidents;
  reports the affected layer; and restores the baseline.
- **Versioned, browsable milestones:** `v0-baseline` and `v1-guard-ready`
  Git tags mark the starter and completed extension. Matching folders under
  `snapshots/` are standalone file archives with no nested `.git` metadata.

## Navigate the implementation

- [`sre-lab-tutorial/kind_config.yaml`](sre-lab-tutorial/kind_config.yaml) —
  one control-plane node, two workers, Cilium-managed CNI, and the pod/service
  CIDRs.
- [`sre-lab-tutorial/scripts/setup.sh`](sre-lab-tutorial/scripts/setup.sh) —
  creates the `sre-lab` kind cluster, installs Cilium, and deploys the
  baseline workloads.
- [`sre-lab-tutorial/scripts/check-lab.sh`](sre-lab-tutorial/scripts/check-lab.sh) —
  validates the baseline cluster, workloads, services, and connectivity.
- [`sre-lab-tutorial/manifests/`](sre-lab-tutorial/manifests/) —
  namespace, Nginx frontend, Redis backend, Redis client, and netshoot debug
  pod. `manifests/monitoring/` also contains resource-conscious
  kube-prometheus-stack values; the baseline setup script does not install
  that chart.
- [`sre-lab-tutorial/manifests/incidents/`](sre-lab-tutorial/manifests/incidents/) —
  the four supplied broken-state manifests used by the incident drills.
- [`security_guard/guard_cli.py`](security_guard/guard_cli.py) —
  `audit`, `zero-trust [apply|clean]`, `drill --incident 1|2|3|4|all`, and
  `remediate` command implementation.
- [`security_guard/ui_server.py`](security_guard/ui_server.py) and
  [`security_guard/ui/index.html`](security_guard/ui/index.html) — a
  standard-library local web server and offline, dependency-free dashboard
  that dispatches the same guard CLI actions.
- [`security_guard/policies/zero-trust.yaml`](security_guard/policies/zero-trust.yaml) —
  default deny and explicit DNS, Nginx, and Redis allowlist NetworkPolicies.
- [`security_guard/README.md`](security_guard/README.md) — concise CLI usage
  and behavior details.
- [`snapshots/v0-baseline/`](snapshots/v0-baseline/) and
  [`snapshots/v1-guard-ready/`](snapshots/v1-guard-ready/) — standalone
  milestone archives; the corresponding Git tags are `v0-baseline` and
  `v1-guard-ready`.

## Background and motivation

A service can be healthy in isolation and still be unreachable because of a
bad Service port, missing endpoints, a network policy, or incorrect DNS.
Troubleshooting those failures requires checking multiple layers instead of
assuming every outage is an application bug.

The starter lab is intentionally permissive so students can first establish
connectivity and then investigate faults. This extension demonstrates the
next operational step: segment traffic so each workload receives only the
connections it needs, verify both permitted and denied paths, and diagnose
failures using Kubernetes resource state and in-cluster probes. Default-deny
controls reduce unintended lateral access, while repeatable checks and
remediation make the security posture easier to validate and recover.

### Scope for the walkthrough

The implementation operates at the Kubernetes API and workload-connectivity
level: it inspects Pods, Services, Endpoints, DNS results, and
NetworkPolicies, then probes application traffic. It does not instrument or
directly inspect Linux network namespaces, veth pairs, packet captures with
`tcpdump`, conntrack state, or Cilium's eBPF programs. In your own-voice
walkthrough, explain conceptually how those lower layers support the
Kubernetes networking behavior demonstrated here; do not imply that this CLI
collects or verifies those internals.

## Prerequisites

- Windows with Docker Desktop and its Linux-container engine running.
- **Docker Desktop built-in Kubernetes disabled** to avoid a competing
  cluster/context. The lab creates its own kind cluster.
- Git Bash (the commands below use the Windows x86-64 CLI binaries), or a
  separate WSL 2 Ubuntu environment with Linux-compatible `kind` and Cilium
  CLI binaries installed.
- Git, Python 3.10 or later, `docker`, and `kubectl`.
- `kind` and the Cilium CLI on `PATH`.
- Enough Docker Desktop resources to run a three-node cluster and pull the
  workload images.

### Install the CLIs in Git Bash on Windows

The lab scripts and guard CLI are run in Git Bash with path conversion
disabled. In PowerShell, create a user-local binary directory and download the
Windows x86-64 CLIs:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
curl.exe -fL https://kind.sigs.k8s.io/dl/v0.33.0/kind-windows-amd64 `
  -o "$env:USERPROFILE\bin\kind.exe"
curl.exe -fL https://github.com/cilium/cilium-cli/releases/download/v0.20.3/cilium-windows-amd64.zip `
  -o "$env:TEMP\cilium-windows-amd64.zip"
Expand-Archive -Force "$env:TEMP\cilium-windows-amd64.zip" "$env:TEMP\cilium-cli"
Copy-Item "$env:TEMP\cilium-cli\cilium.exe" "$env:USERPROFILE\bin\cilium.exe"
```

In Git Bash, add that directory to `PATH` for the current shell and verify
tools. The user's Git Bash may already include `~/bin` on `PATH`.

```bash
export PATH="$HOME/bin:$PATH"
export MSYS_NO_PATHCONV=1
docker info
kubectl version --client
kind version
cilium version --client
python --version
```

If using WSL 2 Ubuntu instead, install Linux builds of `kind` and `cilium` in
that distribution and ensure Docker Desktop WSL integration is enabled for
Ubuntu. Do not put Windows `.exe` binaries on the Linux `PATH`.

Confirm Docker Desktop Kubernetes is disabled in Docker Desktop settings (or,
where supported, run `docker desktop kubernetes status` from PowerShell). If
it is enabled, turn it off before proceeding. The expected kubectl context
after kind creates the lab is `kind-sre-lab`.

## Run the demo from a fresh checkout

Run these commands from the project root in Git Bash. Keep
`MSYS_NO_PATHCONV=1` set for the shell session.

1. **Start Docker Desktop** with the Linux-container engine running, verify
   Docker Desktop Kubernetes is disabled, then check `docker info`,
   `kubectl version --client`, `kind version`, and `cilium version --client`.
2. **Create the cluster and deploy the baseline:**

   ```bash
   export MSYS_NO_PATHCONV=1
   bash ./sre-lab-tutorial/scripts/setup.sh
   ```

   The script creates the `sre-lab` kind cluster, installs Cilium as the CNI,
   and deploys Nginx (two replicas), Redis, `redis-client`, and `netshoot`.
   The first run downloads container images and can take several minutes.
3. **Verify the baseline:**

   ```bash
   bash ./sre-lab-tutorial/scripts/check-lab.sh
   kubectl config current-context
   kubectl get nodes
   ```

   Expect `14 passed, 0 failed`, three Ready nodes, and current context
   `kind-sre-lab`.
4. **Audit the baseline security posture:**

   ```bash
   python security_guard/guard_cli.py audit
   ```

   With the clean starter baseline, this reports health/connectivity checks
   and warns that namespace traffic is open and zero-trust policies are not
   installed.
5. **Apply and verify zero-trust controls:**

   ```bash
   python security_guard/guard_cli.py zero-trust
   ```

   The command allows DNS to CoreDNS, `netshoot` to Nginx on TCP 80, and
   `redis-client` to Redis on TCP 6379. It also checks that unlisted
   `netshoot`-to-Redis and Redis-client-to-Nginx flows are blocked.
6. **Return to the clean baseline before the starter health check or incident
   drills:**

   ```bash
   python security_guard/guard_cli.py zero-trust clean
   ```

   `zero-trust clean` removes only NetworkPolicies labeled
   `security-guard=true`. It does not remove other incident changes.
7. **Drill an incident, inspect the diagnosis, then restore and verify:**

   ```bash
   python security_guard/guard_cli.py drill --incident 1
   python security_guard/guard_cli.py remediate
   bash ./sre-lab-tutorial/scripts/check-lab.sh
   ```

   Choose incident `1`, `2`, `3`, `4`, or `all`. A drill intentionally leaves
   the incident applied. `remediate` restores the healthy manifests, removes
   the incident NetworkPolicy and broken DNS pod, removes guard-managed
   policies, and audits the result.
8. **Launch the local web dashboard (optional):**

   From the project root, start the standard-library server in Git Bash:

   ```bash
   export MSYS_NO_PATHCONV=1
   python security_guard/ui_server.py
   ```

   Open `http://127.0.0.1:8765/` in your browser. The page loads an audit and
   provides the same audit, zero-trust, drill, and remediation actions as the
   CLI. The server binds to loopback only; press `Ctrl+C` in its terminal when
   finished.
9. **Remove the local cluster when finished (optional):**

   ```bash
   kind delete cluster --name sre-lab
   ```

   This permanently deletes the local lab cluster and its workloads. It does
   not delete the source files or Git snapshots.

## Milestones

- **`v0-baseline`** — untouched starter code plus a standalone starter archive
  under `snapshots/v0-baseline/`.
- **`v1-guard-ready`** — tested security guard implementation plus a
  standalone project archive under `snapshots/v1-guard-ready/`. The final
  baseline health check passed with `14 passed, 0 failed`.
- **`v2-ui-ready`** — offline local operator dashboard plus a standalone
  project archive under `snapshots/v2-ui-ready/`.

Inspect the files stored at either milestone with Git:

```bash
git tag --list
git ls-tree -r --name-only v0-baseline
git show v0-baseline:sre-lab-tutorial/kind_config.yaml
git ls-tree -r --name-only v1-guard-ready
git show v1-guard-ready:security_guard/guard_cli.py
git ls-tree -r --name-only v2-ui-ready
git show v2-ui-ready:security_guard/ui_server.py
```

## Publish to Georgia Tech GitHub

Create a repository on **`github.gatech.edu`** with the intended Georgia Tech
visibility, then add its URL as `origin` and push the branch and milestone
tags. Replace the placeholders with your account and repository name:

```bash
git remote add origin https://github.gatech.edu/<GT_USERNAME>/<REPO_NAME>.git
git push -u origin master
git push origin v0-baseline v1-guard-ready v2-ui-ready
```

Verify the remote before pushing:

```bash
git remote -v
```

Use the Georgia Tech GitHub host only. **Do not add a `github.com` remote or
push this coursework to public GitHub.**

## Remaining submission deliverables

The assignment also requires deliverables outside this repository:

- Record a shareable walkthrough video using **your own voice**; the
  assignment says submissions using AI voice-over will be returned ungraded.
- Make a public Ed Discussion post with a brief explanation of the demo's
  motivation/goals and links to the Georgia Tech repository and video.
- Submit the repository, video, and Ed Discussion links in the Canvas text
  entry. Ensure each link has the visibility required by the assignment.
