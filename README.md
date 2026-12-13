# CS 6250 Path #3: Kubernetes SRE & Networking Lab

This project is a hands-on Site Reliability Engineering (SRE) and networking lab. It runs on a local Kubernetes cluster created with [`kind`](https://kind.sigs.k8s.io/). Cilium provides pod networking and enforces network policies. CoreDNS lets workloads find services by name, such as `nginx` and `redis`.

The cluster has one control-plane node named `sre-lab-control-plane` and two worker nodes. The control plane manages the cluster; the data plane carries the application's network traffic.

**Prerequisites & Setup:** Docker Desktop (Linux engine), `kind`, `kubectl`, Cilium CLI, Python, and Git Bash. See [Environment Setup and Lab Check](#environment-setup-and-lab-check).

## Control plane and data plane

### Control plane

The **control plane** is Kubernetes' management system. It keeps track of the cluster's state and resources, including applications, Services, and NetworkPolicies. Its scheduler decides which node should run each workload. In this lab, the control-plane node is `sre-lab-control-plane`.

The dashboard's **CONTROL PLANE** badge marks the panel for actions that inspect or change this managed state. For example, applying access rules creates NetworkPolicy resources through Kubernetes.

### Data plane

The **data plane** is where workloads run and their network traffic moves. In this lab it includes Cilium, CoreDNS, and these five application Pods in the `sre-lab` namespace:

- **Two `nginx` Pods** serve the web frontend. The `nginx` Service gives them a shared address.
- **`redis`** accepts connections on TCP port 6379.
- **`redis-client`** runs `redis-cli PING` against `redis:6379` every five seconds and writes a timestamped success or failure to its container logs.
- **`netshoot`** is a troubleshooting Pod with tools for checking DNS, ports, routes, and packets, including `nslookup`, `nc`, `traceroute`, and `tcpdump`.

CoreDNS translates Kubernetes service names into addresses. Cilium connects Pods and enforces the network rules. The dashboard's **DATA PLANE** badge highlights the live cluster, DNS, service, and traffic checks.

## Security guard and access rules

[`security_guard/policies/access-rules.yaml`](security_guard/policies/access-rules.yaml) describes the lab's intended network access:

- Deny incoming and outgoing traffic by default.
- Allow DNS queries to CoreDNS.
- Allow `netshoot` to reach `nginx` on TCP port 80.
- Allow `redis-client` to reach `redis` on TCP port 6379.

[`security_guard/cluster_security.py`](security_guard/cluster_security.py) is the command-line guard. It checks cluster and application health, tests DNS and network reachability, runs **Apply Access Rules** or **Clear Access Rules**, diagnoses simulated incidents, and restores the normal setup. The dashboard calls this same program rather than duplicating its Kubernetes logic.

## Incidents and recovery

Each incident creates a realistic symptom with a different underlying cause:

| Incident | Simulated failure | What to investigate |
| --- | --- | --- |
| **Incident 1 - Service Port** | The `nginx` Service sends traffic to port 8080 instead of the port 80 used by the Nginx Pods. | Service configuration and endpoints |
| **Incident 2 - Redis Policy Block** | A NetworkPolicy denies incoming traffic to Redis, blocking `redis-client`. | NetworkPolicy and allowed traffic |
| **Incident 3 - Bad Image Rollout** | Nginx is given an invalid image tag, so replacement Pods cannot start. | Deployment image and Pod status |
| **Incident 4 - DNS Config** | A diagnostic Pod uses node DNS instead of cluster DNS and cannot resolve service names. | Pod DNS settings and CoreDNS |

An application error does not always mean the application itself is broken. A request can fail because of a Service port, a NetworkPolicy, a workload rollout, or DNS. Checking the application, Kubernetes resources, and network path together helps identify the actual layer causing the failure.

Drills leave their simulated failure in place so you can inspect it. **Run Recovery & Restore Normal Operations** (or the `remediate` command) removes the incident changes, reapplies the baseline workloads, performs **Clear Access Rules** for guard-managed policies, and runs an audit.

## Local dashboard

[`security_guard/ui_server.py`](security_guard/ui_server.py) starts the local server. It serves [`security_guard/ui/index.html`](security_guard/ui/index.html), which displays the results returned by the guard.

The dashboard shows:

- **CURRENT POLICY STATUS** — whether the expected access rules are active.
- **OUT OF SYNC** — the live policy state is missing required rules or otherwise does not match the expected access rules.
- **APPS READY** — readiness of the lab's application workloads.
- **CONTROL PLANE** and **DATA PLANE** badges — distinguish management actions from live workload, DNS, and traffic checks.
- **Incident Diagnostics** — buttons for each individual incident.
- **Run All Diagnostics** — applies and diagnoses all four simulated incidents.
- **Run Recovery & Restore Normal Operations** — returns the lab to its healthy baseline.
- **Output / Error** — shows the command that ran, its output or error, exit status, and duration.

The dashboard is local-only and listens at `http://127.0.0.1:8765/`. Start the server from the repository root in Git Bash:

```bash
export MSYS_NO_PATHCONV=1
python security_guard/ui_server.py
```

Keep the terminal open while using the dashboard, then open the address above in your browser. Stop the server with `Ctrl+C`. In PowerShell, run `python .\security_guard\ui_server.py` from the repository root instead.

## CLI commands and dashboard buttons

Run these commands from the repository root. In Git Bash on Windows, set `MSYS_NO_PATHCONV=1` first:

| Command | What it does | Matching dashboard button |
| --- | --- | --- |
| `python security_guard/cluster_security.py audit` | Checks cluster and workload readiness, Services, DNS, connectivity, and policy status. | **Refresh / Run Audit** or **Run Audit** |
| `python security_guard/cluster_security.py apply-rules` | Applies and verifies the access rules. | **Apply Access Rules** |
| `python security_guard/cluster_security.py clear-rules` | Removes only NetworkPolicies managed by this guard. | **Clear Access Rules** |
| `python security_guard/cluster_security.py drill --incident 1` | Applies and diagnoses the Service Port failure. | **Incident 1 - Service Port** |
| `python security_guard/cluster_security.py drill --incident 2` | Applies and diagnoses the Redis Policy Block. | **Incident 2 - Redis Policy Block** |
| `python security_guard/cluster_security.py drill --incident 3` | Applies and diagnoses the Bad Image Rollout. | **Incident 3 - Bad Image Rollout** |
| `python security_guard/cluster_security.py drill --incident 4` | Applies and diagnoses the DNS Config failure. | **Incident 4 - DNS Config** |
| `python security_guard/cluster_security.py drill --incident all` | Applies and diagnoses all four incidents. | **Run All Diagnostics** |
| `python security_guard/cluster_security.py remediate` | Restores the baseline and audits the result. | **Run Recovery & Restore Normal Operations** |

The older commands remain available as aliases: `enforce` and `zero-trust` (or `zero-trust apply`) run **Apply Access Rules**; `clear` and `zero-trust clean` run **Clear Access Rules**. The dashboard uses the primary `apply-rules` and `clear-rules` commands.

## Environment Setup and Lab Check

You need Docker Desktop with its Linux engine running, `kind`, `kubectl`, the Cilium CLI, Python, and Git Bash. Create the local cluster and deploy the baseline workloads:

```bash
export MSYS_NO_PATHCONV=1
bash ./sre-lab-tutorial/scripts/setup.sh
```

From the repository root, enter the lab directory and run its health check:

```bash
cd sre-lab-tutorial
bash ./scripts/check-lab.sh
```

With the cluster running in its healthy baseline state, the check should report **14 passed, 0 failed**. Run it again after recovery to verify normal operations have been restored.
