#!/usr/bin/env python3
"""Audit and exercise the SRE lab's network controls and incident manifests."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence


ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "sre-lab-tutorial"
MANIFESTS = LAB / "manifests"
INCIDENTS = MANIFESTS / "incidents"
POLICIES = Path(__file__).resolve().parent / "policies"
NAMESPACE = "sre-lab"

GUARD_POLICY_NAMES = {
    "sg-default-deny",
    "sg-allow-dns-egress",
    "sg-allow-netshoot-nginx-egress",
    "sg-allow-netshoot-nginx-ingress",
    "sg-allow-redis-client-egress",
    "sg-allow-redis-client-ingress",
}

BASELINE_MANIFESTS = (
    MANIFESTS / "namespace.yaml",
    MANIFESTS / "redis.yaml",
    MANIFESTS / "redis-client.yaml",
    MANIFESTS / "nginx.yaml",
    MANIFESTS / "netshoot.yaml",
)

INCIDENT_MANIFESTS = {
    "1": INCIDENTS / "incident-01-nginx-service-broken.yaml",
    "2": INCIDENTS / "incident-02-redis-networkpolicy-deny.yaml",
    "3": INCIDENTS / "incident-03-nginx-bad-image.yaml",
    "4": INCIDENTS / "incident-04-dns-wrong-config.yaml",
}
BASELINE_APP_NAMES = ("nginx", "redis", "redis-client", "netshoot")


def main(argv: Sequence[str] | None = None) -> int:
    """Prepare the CLI, read the requested task, and run it against the lab."""
    prepare_cli_environment()
    arguments = parse_arguments(argv)
    exit_code = run_requested_command(arguments)
    return exit_code


class GuardError(RuntimeError):
    """Explain that a cluster command or required lab setup did not work."""


class Results:
    def __init__(self) -> None:
        """Start fresh totals so the report can summarize each check."""
        self.passed = 0
        self.warnings = 0
        self.failed = 0
        return None

    def pass_(self, message: str) -> None:
        """Count a healthy result so the final report shows what worked."""
        self.passed += 1
        print(f"[PASS] {message}")
        return None

    def warn(self, message: str) -> None:
        """Count a warning so incomplete security settings remain visible."""
        self.warnings += 1
        print(f"[WARN] {message}")
        return None

    def fail(self, message: str) -> None:
        """Count a failure so required checks can produce a failing exit code."""
        self.failed += 1
        print(f"[FAIL] {message}")
        return None

    def summary(self) -> int:
        """Print the check totals and return failure when any check failed."""
        print(
            f"Summary: {self.passed} passed, {self.warnings} warnings, "
            f"{self.failed} failed."
        )
        exit_code = 1 if self.failed else 0
        return exit_code


def prepare_cli_environment() -> None:
    """Keep Windows shell arguments intact before kubectl receives them."""
    os.environ["MSYS_NO_PATHCONV"] = "1"
    return None


def parse_arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    """Read the requested lab action so the CLI can run the matching workflow."""
    parser = build_parser()
    arguments = parser.parse_args(argv)
    return arguments


def run_requested_command(arguments: argparse.Namespace) -> int:
    """Check the selected cluster, run one action, and report expected guard errors."""
    try:
        ensure_lab_context()
        exit_code = dispatch_command(arguments)
    except GuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        exit_code = 2
    return exit_code


def dispatch_command(arguments: argparse.Namespace) -> int:
    """Send each CLI action to its workflow so commands stay easy to follow."""
    if arguments.command == "audit":
        exit_code = audit()
    elif arguments.command in ("apply-rules", "enforce"):
        exit_code = apply_access_rules()
    elif arguments.command in ("clear-rules", "clear"):
        exit_code = clear_access_rules()
    elif arguments.command == "zero-trust":
        if arguments.zero_trust_action == "clean":
            exit_code = clear_access_rules()
        else:
            exit_code = apply_access_rules()
    elif arguments.command == "drill":
        exit_code = drill(arguments.incident)
    elif arguments.command == "remediate":
        exit_code = remediate()
    else:
        exit_code = 2
    return exit_code


def run_kubectl(
    *args: str, check: bool = True, timeout: int = 30
) -> subprocess.CompletedProcess[str]:
    """Run kubectl safely so every workflow talks to the configured lab cluster."""
    env = os.environ.copy()
    env["MSYS_NO_PATHCONV"] = "1"
    command = ["kubectl", *args]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise GuardError("kubectl was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        if check:
            raise GuardError(
                f"kubectl timed out after {timeout}s: {' '.join(command)}"
            ) from exc
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        result = subprocess.CompletedProcess(
            command,
            124,
            stdout,
            f"{stderr}kubectl probe timed out after {timeout}s".strip(),
        )

    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise GuardError(
            f"kubectl command failed ({result.returncode}): "
            f"{' '.join(command)}\n{detail}"
        )
    return result


def kubectl_json(*args: str) -> dict:
    """Turn kubectl's JSON output into data the health checks can inspect."""
    result = run_kubectl(*args, "-o", "json")
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        message = f"kubectl returned invalid JSON for: {' '.join(args)}"
        raise GuardError(message) from exc
    return data


def ensure_lab_context() -> None:
    """Prevent commands from changing a Kubernetes cluster other than this local lab."""
    context = run_kubectl("config", "current-context").stdout.strip()
    if context != "kind-sre-lab":
        raise GuardError(
            f"Refusing to operate on kubectl context {context!r}; "
            "select the local kind-sre-lab context first."
        )
    return None


def exec_probe(
    pod_or_resource: str, *command: str, timeout: int = 10
) -> subprocess.CompletedProcess[str]:
    """Run a network check inside a workload where its real traffic originates."""
    result = run_kubectl(
        "exec",
        "-n",
        NAMESPACE,
        pod_or_resource,
        "--",
        *command,
        check=False,
        timeout=timeout,
    )
    return result


def condition_is_true(resource: dict, condition_type: str) -> bool:
    """Read readiness so unhealthy resources are not counted as ready."""
    is_true = any(
        condition.get("type") == condition_type and condition.get("status") == "True"
        for condition in resource.get("status", {}).get("conditions", [])
    )
    return is_true


def apply_manifest(path: Path) -> None:
    """Apply one lab manifest so Kubernetes receives the requested resource state."""
    if not path.is_file():
        raise GuardError(f"Required manifest does not exist: {path}")
    run_kubectl("apply", "-f", str(path))
    return None


def report_probe(
    results: Results,
    label: str,
    pod_or_resource: str,
    command: Sequence[str],
    expected_success: bool = True,
    attempts: int = 1,
) -> bool:
    """Retry connections so short startup delays do not look like outages."""
    last_result: subprocess.CompletedProcess[str] | None = None
    succeeded = False
    for attempt in range(attempts):
        last_result = exec_probe(pod_or_resource, *command)
        probe_succeeded = last_result.returncode == 0
        if probe_succeeded == expected_success:
            results.pass_(label)
            succeeded = True
            break
        if attempt + 1 < attempts:
            time.sleep(2)

    if not succeeded:
        expectation = "succeed" if expected_success else "be blocked"
        detail = ""
        if last_result is not None:
            output = last_result.stderr.strip() or last_result.stdout.strip()
            if output:
                detail = f" ({output.splitlines()[0][:180]})"
        results.fail(f"{label}: expected the probe to {expectation}{detail}")
    return succeeded


def policy_names() -> set[str]:
    """List NetworkPolicies so the guard can compare them with expected rules."""
    items = kubectl_json("get", "networkpolicies", "-n", NAMESPACE).get("items", [])
    names = {
        item.get("metadata", {}).get("name", "")
        for item in items
        if item.get("metadata", {}).get("name")
    }
    return names


def check_cluster_nodes(results: Results) -> Results:
    """Check node readiness so the lab has places to run its workloads."""
    nodes = kubectl_json("get", "nodes").get("items", [])
    ready_nodes = [node for node in nodes if condition_is_true(node, "Ready")]
    if len(nodes) == 3 and len(ready_nodes) == 3:
        results.pass_(f"nodes: {len(ready_nodes)}/{len(nodes)} Ready")
    else:
        results.fail(f"nodes: {len(ready_nodes)}/{len(nodes)} Ready; expected 3")
    return results


def check_workload_readiness(results: Results) -> Results:
    """Check app Pods so cluster capacity is not mistaken for a healthy application."""
    pods = kubectl_json("get", "pods", "-n", NAMESPACE).get("items", [])
    ready_pods = [
        pod
        for pod in pods
        if pod.get("status", {}).get("phase") == "Running"
        and condition_is_true(pod, "Ready")
    ]
    app_pods = [
        pod
        for pod in pods
        if pod.get("metadata", {}).get("labels", {}).get("app") in BASELINE_APP_NAMES
    ]
    ready_app_pods = [
        pod
        for pod in app_pods
        if pod.get("status", {}).get("phase") == "Running"
        and condition_is_true(pod, "Ready")
    ]
    app_counts = {name: 0 for name in BASELINE_APP_NAMES}
    for pod in app_pods:
        app_name = pod.get("metadata", {}).get("labels", {}).get("app")
        if app_name in app_counts:
            app_counts[app_name] += 1
    app_summary = ", ".join(
        f"{name} (x{count})" if count > 1 else name
        for name, count in app_counts.items()
        if count
    ) or "no app pods found"
    app_details = (
        f"; apps: {len(ready_app_pods)}/{len(app_pods)} Running and Ready; "
        f"{app_summary}"
    )
    pod_details = f"pods: {len(ready_pods)}/{len(pods)} Running and Ready{app_details}"
    if pods and len(ready_pods) == len(pods):
        results.pass_(pod_details)
    else:
        results.fail(pod_details)
    return results


def check_service_endpoints(results: Results) -> Results:
    """Check Service endpoints so traffic has ready Pods to reach."""
    endpoints = kubectl_json("get", "endpoints", "-n", NAMESPACE).get("items", [])
    endpoint_counts = {
        endpoint.get("metadata", {}).get("name"): sum(
            len(subset.get("addresses", []))
            for subset in endpoint.get("subsets", [])
        )
        for endpoint in endpoints
    }
    for service in ("nginx", "redis"):
        count = endpoint_counts.get(service, 0)
        if count:
            results.pass_(f"Service {service} has {count} endpoint(s)")
        else:
            results.fail(f"Service {service} has no ready endpoints")
    return results


def check_dns_and_connectivity(results: Results) -> Results:
    """Probe DNS and app ports to separate name-lookup and network failures."""
    for service in ("nginx", "redis"):
        report_probe(
            results,
            f"CoreDNS resolves {service} from netshoot",
            "netshoot",
            ("nslookup", service),
        )

    report_probe(
        results,
        "TCP netshoot -> nginx:80",
        "netshoot",
        ("nc", "-z", "-w", "3", "nginx", "80"),
    )
    report_probe(
        results,
        "TCP redis-client -> redis:6379",
        "deployment/redis-client",
        ("redis-cli", "-h", "redis", "-p", "6379", "ping"),
    )
    return results


def check_active_access_rules(results: Results) -> Results:
    """Compare live policies with the allowlist to spot missing or extra rules."""
    active_policies = policy_names()
    missing_controls = sorted(GUARD_POLICY_NAMES - active_policies)
    if not active_policies:
        results.warn(
            "Policy state: Access Rules Disabled; namespace is open/unsegmented."
        )
    elif active_policies - GUARD_POLICY_NAMES:
        results.warn(
            "Policy state: policy incident active; "
            "non-managed NetworkPolicies are present."
        )
    elif missing_controls:
        results.warn(
            "Policy state: OUT OF SYNC; required access rules are missing."
        )
    else:
        results.pass_("Policy state: Access Rules Enabled; active and enforced.")
    if missing_controls:
        results.warn("Missing access rules: " + ", ".join(missing_controls))
    unexpected_policies = sorted(active_policies - GUARD_POLICY_NAMES)
    if unexpected_policies:
        results.warn("Unexpected NetworkPolicies: " + ", ".join(unexpected_policies))

    if "sg-default-deny" in active_policies:
        report_probe(
            results,
            "NetworkPolicy blocks unauthorized netshoot -> redis:6379",
            "netshoot",
            ("nc", "-z", "-w", "3", "redis", "6379"),
            expected_success=False,
            attempts=4,
        )
    elif not active_policies:
        unrestricted = exec_probe("netshoot", "nc", "-z", "-w", "3", "redis", "6379")
        if unrestricted.returncode == 0:
            results.warn("netshoot can reach redis:6379; no segmentation is enforced.")
        else:
            results.fail(
                "netshoot cannot reach redis:6379 even though "
                "no NetworkPolicy is active."
            )
    else:
        results.warn(
            "The required default-deny rule is not active; "
            "unlisted traffic may remain reachable."
        )
    return results


def audit() -> int:
    """Run health checks in order so the final report reads like a checklist."""
    results = Results()
    results = check_cluster_nodes(results)
    results = check_workload_readiness(results)
    results = check_service_endpoints(results)
    results = check_dns_and_connectivity(results)
    results = check_active_access_rules(results)
    exit_code = results.summary()
    return exit_code


def check_access_policy_set(results: Results) -> Results:
    """Confirm every expected NetworkPolicy exists before testing its effect."""
    active = policy_names()
    missing = sorted(GUARD_POLICY_NAMES - active)
    unexpected = sorted(active - GUARD_POLICY_NAMES)
    if unexpected:
        results.warn(
            "Policy state: policy incident active; unexpected NetworkPolicies remain."
        )
    elif missing:
        results.warn(
            "Policy state: OUT OF SYNC; required access rules are missing."
        )
    else:
        results.pass_("Policy state: Access Rules Enabled; active and enforced.")
    if missing:
        results.fail("Required access rules are missing: " + ", ".join(missing))
    if unexpected:
        results.warn("Unexpected NetworkPolicies: " + ", ".join(unexpected))
    return results


def check_allowed_access_paths(results: Results) -> Results:
    """Test approved connections so essential app and DNS traffic keeps working."""
    report_probe(
        results,
        "DNS allowed: netshoot resolves nginx",
        "netshoot",
        ("nslookup", "nginx"),
        attempts=5,
    )
    report_probe(
        results,
        "DNS allowed: netshoot resolves redis",
        "netshoot",
        ("nslookup", "redis"),
        attempts=5,
    )
    report_probe(
        results,
        "TCP allowed: netshoot -> nginx:80",
        "netshoot",
        ("nc", "-z", "-w", "3", "nginx", "80"),
        attempts=5,
    )
    report_probe(
        results,
        "TCP allowed: redis-client -> redis:6379",
        "deployment/redis-client",
        ("redis-cli", "-h", "redis", "-p", "6379", "ping"),
        attempts=5,
    )
    return results


def check_blocked_access_paths(results: Results) -> Results:
    """Test unapproved paths to confirm default-deny blocks lateral traffic."""
    report_probe(
        results,
        "TCP blocked: netshoot -> redis:6379",
        "netshoot",
        ("nc", "-z", "-w", "3", "redis", "6379"),
        expected_success=False,
        attempts=5,
    )
    report_probe(
        results,
        "TCP blocked: redis-client -> nginx:80",
        "deployment/redis-client",
        ("wget", "-T", "3", "-q", "-O", "/dev/null", "http://nginx"),
        expected_success=False,
        attempts=5,
    )
    return results


def verify_access_rules() -> int:
    """Check policy resources and traffic paths before reporting rule status."""
    results = Results()
    results = check_access_policy_set(results)
    results = check_allowed_access_paths(results)
    results = check_blocked_access_paths(results)
    exit_code = results.summary()
    return exit_code



def apply_access_rules() -> int:
    """Apply the allowlist and test approved and denied traffic."""
    policy_file = POLICIES / "access-rules.yaml"
    apply_manifest(policy_file)
    print("Apply Access Rules: required NetworkPolicies applied.")
    exit_code = verify_access_rules()
    return exit_code


def remove_guard_policies() -> None:
    """Delete only policies owned by this guard so unrelated rules remain untouched."""
    run_kubectl(
        "delete",
        "networkpolicy",
        "-n",
        NAMESPACE,
        "-l",
        "security-guard=true",
        "--ignore-not-found=true",
    )
    return None


def verify_guard_policies_removed(remaining: list[dict]) -> None:
    """Confirm guard policies are gone so Clear Access Rules reports accurately."""
    guard_policies = [
        item.get("metadata", {}).get("name", "")
        for item in remaining
        if item.get("metadata", {}).get("labels", {}).get("security-guard") == "true"
    ]
    if guard_policies:
        raise GuardError(
            "Failed to remove guard policies: " + ", ".join(sorted(guard_policies))
        )
    return None


def report_remaining_policy_state(remaining: list[dict]) -> None:
    """Show whether other policies still restrict namespace traffic."""
    if not remaining:
        print("Policy state: Access Rules Disabled; namespace is open/unsegmented.")
    else:
        print(
            "Policy state: policy incident active; "
            "non-managed NetworkPolicies remain."
        )
    return None


def clear_access_rules() -> int:
    """Remove guard policies and show whether other rules still affect traffic."""
    remove_guard_policies()
    remaining = kubectl_json("get", "networkpolicies", "-n", NAMESPACE).get(
        "items", []
    )
    verify_guard_policies_removed(remaining)
    print("Clear Access Rules: removed all guard-managed NetworkPolicies.")
    report_remaining_policy_state(remaining)
    exit_code = 0
    return exit_code


def deployment_image(name: str) -> str:
    """Read the deployed image so rollout diagnoses can spot a bad image tag."""
    deployment = kubectl_json("get", "deployment", name, "-n", NAMESPACE)
    containers = deployment.get("spec", {}).get("template", {}).get("spec", {}).get(
        "containers", []
    )
    image = ", ".join(
        container.get("image", "<unknown>") for container in containers
    )
    return image


def incident_one_diagnosis() -> None:
    """Compare Service and Pod ports to locate Nginx routing failures."""
    service = kubectl_json("get", "service", "nginx", "-n", NAMESPACE)
    target_port = service.get("spec", {}).get("ports", [{}])[0].get("targetPort")
    endpoints = kubectl_json("get", "endpoints", "nginx", "-n", NAMESPACE)
    endpoint_ports = sorted(
        {
            port.get("port")
            for subset in endpoints.get("subsets", [])
            for port in subset.get("ports", [])
        }
    )
    print(
        "[DIAGNOSIS][SERVICE] "
        f"nginx targetPort={target_port}, endpoint port(s)={endpoint_ports}; "
        "the frontend listens on port 80, so the service targetPort must be 80."
    )
    return None


def incident_two_diagnosis() -> None:
    """Inspect Redis ingress rules and probe its client path for blocks."""
    policy = kubectl_json(
        "get", "networkpolicy", "redis-deny-ingress", "-n", NAMESPACE
    )
    ingress = policy.get("spec", {}).get("ingress", [])
    probe = exec_probe(
        "deployment/redis-client",
        "redis-cli",
        "-h",
        "redis",
        "-p",
        "6379",
        "ping",
        timeout=5,
    )
    print(
        "[DIAGNOSIS][NETWORKPOLICY] "
        f"redis-deny-ingress has {len(ingress)} ingress allow rule(s); "
        f"redis-client TCP probe {'succeeded' if probe.returncode == 0 else 'failed'}."
    )
    if not ingress:
        print(
            "[DIAGNOSIS][NETWORKPOLICY] The empty ingress list denies all inbound "
            "traffic to Redis."
        )
    return None


def incident_three_diagnosis() -> None:
    """Check Nginx image and container state to explain a failed Deployment rollout."""
    image = deployment_image("nginx")
    deadline = time.monotonic() + 45
    waiting_reasons: set[str] = set()
    while time.monotonic() < deadline:
        pods = kubectl_json(
            "get", "pods", "-n", NAMESPACE, "-l", "app=nginx"
        ).get("items", [])
        waiting_reasons = {
            state.get("waiting", {}).get("reason", "")
            for pod in pods
            for status in pod.get("status", {}).get("containerStatuses", [])
            for state in [status.get("state", {})]
            if state.get("waiting", {}).get("reason")
        }
        if waiting_reasons.intersection({"ErrImagePull", "ImagePullBackOff"}):
            break
        time.sleep(2)
    print(
        "[DIAGNOSIS][DEPLOYMENT/IMAGE] "
        f"nginx deployment image={image}; container waiting reason(s)="
        f"{sorted(waiting_reasons) or ['not observed yet']}."
    )
    if "alpin3" in image:
        print(
            "[DIAGNOSIS][DEPLOYMENT/IMAGE] The incident tag is invalid; "
            "restore nginx:1.25-alpine and wait for the rollout."
        )
    return None


def incident_four_diagnosis() -> None:
    """Check Pod DNS settings to explain service-name lookup failures."""
    run_kubectl(
        "wait",
        "-n",
        NAMESPACE,
        "--for=condition=Ready",
        "pod/broken-dns-pod",
        "--timeout=90s",
    )
    pod = kubectl_json("get", "pod", "broken-dns-pod", "-n", NAMESPACE)
    dns_policy = pod.get("spec", {}).get("dnsPolicy", "<unset>")
    probe = exec_probe("broken-dns-pod", "nslookup", "nginx", timeout=15)
    print(
        "[DIAGNOSIS][DNS] "
        f"broken-dns-pod dnsPolicy={dns_policy}; cluster service lookup "
        f"{'succeeded' if probe.returncode == 0 else 'failed'}."
    )
    if dns_policy == "Default":
        print(
            "[DIAGNOSIS][DNS] dnsPolicy=Default uses node DNS instead of "
            "ClusterFirst; restore ClusterFirst (or remove the incident pod)."
        )
    return None


def select_incidents(incident: str) -> list[str]:
    """Select one or all incidents for the same diagnostic sequence."""
    if incident == "all":
        selected = list(INCIDENT_MANIFESTS)
    else:
        selected = [incident]
    return selected


def apply_incident(number: str) -> None:
    """Apply one broken manifest so its failure can be examined in the cluster."""
    path = INCIDENT_MANIFESTS[number]
    apply_manifest(path)
    print(f"[DRILL] Applied incident {number}: {path.name}")
    if number == "2":
        print(
            "[WARN] Policy state: policy incident active; "
            "incident NetworkPolicy is applied."
        )
    return None


def apply_incidents(selected: Sequence[str]) -> None:
    """Apply each selected failure before collecting any diagnosis results."""
    for number in selected:
        apply_incident(number)
    return None


def diagnose_incident(number: str) -> None:
    """Run a focused check so each incident gets a clear explanation."""
    diagnoses = {
        "1": incident_one_diagnosis,
        "2": incident_two_diagnosis,
        "3": incident_three_diagnosis,
        "4": incident_four_diagnosis,
    }
    diagnosis = diagnoses[number]
    diagnosis()
    return None


def diagnose_incidents(selected: Sequence[str]) -> None:
    """Inspect every selected failure after all of its manifests have been applied."""
    for number in selected:
        diagnose_incident(number)
    return None


def report_drill_complete() -> int:
    """Remind the operator that simulated failures stay active until recovery is run."""
    print(
        "[DRILL] Simulated failures remain active. Run the recovery step "
        "to restore normal operations."
    )
    exit_code = 0
    return exit_code


def drill(incident: str) -> int:
    """Select incidents, apply their failures, and diagnose each affected layer."""
    selected = select_incidents(incident)
    apply_incidents(selected)
    diagnose_incidents(selected)
    exit_code = report_drill_complete()
    return exit_code


def remove_incident_changes() -> None:
    """Delete incident-only resources before restoring the healthy baseline."""
    run_kubectl(
        "delete",
        "networkpolicy",
        "redis-deny-ingress",
        "-n",
        NAMESPACE,
        "--ignore-not-found=true",
    )
    run_kubectl(
        "delete",
        "pod",
        "broken-dns-pod",
        "-n",
        NAMESPACE,
        "--ignore-not-found=true",
        "--wait=false",
    )
    run_kubectl(
        "wait",
        "-n",
        NAMESPACE,
        "--for=delete",
        "pod/broken-dns-pod",
        "--timeout=90s",
        timeout=100,
    )
    return None


def apply_baseline_manifests() -> None:
    """Reapply healthy manifests to replace incident-modified settings."""
    for path in BASELINE_MANIFESTS:
        apply_manifest(path)
    return None


def wait_for_baseline_ready() -> None:
    """Wait for Nginx and Pods before reporting that recovery is complete."""
    run_kubectl(
        "rollout",
        "status",
        "deployment/nginx",
        "-n",
        NAMESPACE,
        "--timeout=180s",
        timeout=190,
    )
    run_kubectl(
        "wait",
        "-n",
        NAMESPACE,
        "--for=condition=Ready",
        "pod",
        "--all",
        "--timeout=180s",
        timeout=190,
    )
    return None


def remediate() -> int:
    """Remove failures, restore workloads, and audit the lab to confirm recovery."""
    remove_incident_changes()
    clear_access_rules()
    apply_baseline_manifests()
    wait_for_baseline_ready()
    print("Simulated failures and access rules cleared; normal operations restored.")
    exit_code = audit()
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    """List supported actions so operators can discover lab commands."""
    parser = argparse.ArgumentParser(
        description="Audit the SRE lab and manage its network access rules."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "audit", help="check readiness, connectivity, and policy posture"
    )

    zero_trust = commands.add_parser(
        "zero-trust",
        help="legacy alias for apply-rules; use 'clean' to clear access rules",
    )
    zero_trust_actions = zero_trust.add_subparsers(dest="zero_trust_action")
    zero_trust_actions.add_parser(
        "apply", help="legacy alias for apply-rules (Apply Access Rules)"
    )
    zero_trust_actions.add_parser(
        "clean", help="legacy alias for clear-rules (Clear Access Rules)"
    )
    commands.add_parser(
        "apply-rules", help="Apply Access Rules and verify the required policies"
    )
    commands.add_parser("clear-rules", help="Clear Access Rules managed by this guard")
    commands.add_parser(
        "enforce", help="legacy alias for apply-rules (Apply Access Rules)"
    )
    commands.add_parser(
        "clear", help="legacy alias for clear-rules (Clear Access Rules)"
    )

    incident_drill = commands.add_parser(
        "drill", help="apply and diagnose an incident manifest"
    )
    incident_drill.add_argument(
        "--incident",
        choices=(*INCIDENT_MANIFESTS.keys(), "all"),
        required=True,
        help="incident number 1-4, or all",
    )
    commands.add_parser(
        "remediate", help="restore normal operations after simulated failures"
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
