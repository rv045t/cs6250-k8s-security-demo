# SRE Lab Security Guard

`guard_cli.py` audits the `sre-lab` namespace, applies a least-privilege
NetworkPolicy set, and exercises the four supplied incident manifests. It uses
the `kubectl` context selected in your kubeconfig and requires the lab cluster
to be running. For safety, it refuses to operate unless the current context is
`kind-sre-lab`.

Run commands from the project root in Git Bash:

```bash
export MSYS_NO_PATHCONV=1
python security_guard/guard_cli.py audit
python security_guard/guard_cli.py zero-trust
python security_guard/guard_cli.py zero-trust clean
python security_guard/guard_cli.py drill --incident 1
python security_guard/guard_cli.py remediate
```

`audit` reports readiness, service endpoints, CoreDNS lookups, TCP access, and
missing zero-trust policies. Security posture gaps are warnings;
failed health or connectivity checks make the command return nonzero.

`zero-trust` applies a namespace-wide ingress/egress default deny, then allows
DNS to CoreDNS, `netshoot` to Nginx on TCP 80, and `redis-client` to Redis on
TCP 6379. It checks those permitted flows and confirms that the two
unlisted application flows are blocked. `zero-trust clean` removes only
policies labeled `security-guard=true`.

`drill --incident 1|2|3|4|all` applies the matching files from
`sre-lab-tutorial/manifests/incidents/` and prints the affected layer. A drill
intentionally leaves its incident active. `remediate` removes the incident
NetworkPolicy and broken DNS pod, removes guard-managed policies, reapplies the
baseline manifests, and audits the restored baseline.

## Local web dashboard

The offline, dependency-free dashboard delegates every operation to this same
CLI; it does not duplicate policy or diagnostic logic. Start it from the
project root in Git Bash:

```bash
export MSYS_NO_PATHCONV=1
python security_guard/ui_server.py
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) in a browser. Use the
header refresh button or the control panel to audit, apply/clean zero-trust
policies, drill incidents, and remediate. The dashboard shows the command,
exit status, duration, and output, then derives its four layer cards from the
CLI's existing output. The server accepts only predefined actions and binds
to `127.0.0.1`; it is intended for local use. Stop it with `Ctrl+C`.
