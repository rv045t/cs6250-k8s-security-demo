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


class GuardError(RuntimeError):
    """A kubectl operation or required lab precondition failed."""


class Results:
    def __init__(self) -> None:
        self.passed = 0
        self.warnings = 0
        self.failed = 0

    def pass_(self, message: str) -> None:
        self.passed += 1
        print(f"[PASS] {message}")

    def warn(self, message: str) -> None:
        self.warnings += 1
        print(f"[WARN] {message}")

    def fail(self, message: str) -> None:
        self.failed += 1
        print(f"[FAIL] {message}")

    def summary(self) -> int:
        print(
            f"Summary: {self.passed} passed, {self.warnings} warnings, "
            f"{self.failed} failed."
        )
        return 1 if self.failed else 0


def run_kubectl(
    *args: str, check: bool = True, timeout: int = 30
) -> subprocess.CompletedProcess[str]:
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
        if not check:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode(errors="replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
            return subprocess.CompletedProcess(
                command,
                124,
                stdout,
                f"{stderr}kubectl probe timed out after {timeout}s".strip(),
            )
        raise GuardError(f"kubectl timed out after {timeout}s: {' '.join(command)}") from exc

    if check and result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise GuardError(
            f"kubectl command failed ({result.returncode}): "
            f"{' '.join(command)}\n{detail}"
        )
    return result


def kubectl_json(*args: str) -> dict:
    result = run_kubectl(*args, "-o", "json")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise GuardError(f"kubectl returned invalid JSON for: {' '.join(args)}") from exc


def ensure_lab_context() -> None:
    context = run_kubectl("config", "current-context").stdout.strip()
    if context != "kind-sre-lab":
        raise GuardError(
            f"Refusing to operate on kubectl context {context!r}; "
            "select the local kind-sre-lab context first."
        )


def exec_probe(
    pod_or_resource: str, *command: str, timeout: int = 10
) -> subprocess.CompletedProcess[str]:
    return run_kubectl(
        "exec",
        "-n",
        NAMESPACE,
        pod_or_resource,
        "--",
        *command,
        check=False,
        timeout=timeout,
    )


def condition_is_true(resource: dict, condition_type: str) -> bool:
    return any(
        condition.get("type") == condition_type and condition.get("status") == "True"
        for condition in resource.get("status", {}).get("conditions", [])
    )


def apply_manifest(path: Path) -> None:
    if not path.is_file():
        raise GuardError(f"Required manifest does not exist: {path}")
    run_kubectl("apply", "-f", str(path))


def report_probe(
    results: Results,
    label: str,
    pod_or_resource: str,
    command: Sequence[str],
    expected_success: bool = True,
    attempts: int = 1,
) -> bool:
    last_result: subprocess.CompletedProcess[str] | None = None
    for attempt in range(attempts):
        last_result = exec_probe(pod_or_resource, *command)
        succeeded = last_result.returncode == 0
        if succeeded == expected_success:
            results.pass_(label)
            return True
        if attempt + 1 < attempts:
            time.sleep(2)

    expectation = "succeed" if expected_success else "be blocked"
    detail = ""
    if last_result is not None:
        output = last_result.stderr.strip() or last_result.stdout.strip()
        if output:
            detail = f" ({output.splitlines()[0][:180]})"
    results.fail(f"{label}: expected the probe to {expectation}{detail}")
    return False


def policy_names() -> set[str]:
    items = kubectl_json("get", "networkpolicies", "-n", NAMESPACE).get("items", [])
    return {
        item.get("metadata", {}).get("name", "")
        for item in items
        if item.get("metadata", {}).get("name")
    }


def audit() -> int:
    results = Results()
    nodes = kubectl_json("get", "nodes").get("items", [])
    ready_nodes = [node for node in nodes if condition_is_true(node, "Ready")]
    if len(nodes) == 3 and len(ready_nodes) == 3:
        results.pass_(f"nodes: {len(ready_nodes)}/{len(nodes)} Ready")
    else:
        results.fail(f"nodes: {len(ready_nodes)}/{len(nodes)} Ready; expected 3")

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

    active_policies = policy_names()
    missing_controls = sorted(GUARD_POLICY_NAMES - active_policies)
    if not active_policies:
        results.warn(
            "Policy state: Access Rules Disabled; namespace is open/unsegmented."
        )
    elif active_policies - GUARD_POLICY_NAMES:
        results.warn(
            "Policy state: policy incident active; non-managed NetworkPolicies are present."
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
                "netshoot cannot reach redis:6379 even though no NetworkPolicy is active."
            )
    else:
        results.warn(
            "The required default-deny rule is not active; "
            "unlisted traffic may remain reachable."
        )

    return results.summary()


def verify_access_rules() -> int:
    results = Results()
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
    return results.summary()


def apply_access_rules() -> int:
    policy_file = POLICIES / "access-rules.yaml"
    apply_manifest(policy_file)
    print("Apply Access Rules: required NetworkPolicies applied.")
    return verify_access_rules()


def clear_access_rules() -> int:
    run_kubectl(
        "delete",
        "networkpolicy",
        "-n",
        NAMESPACE,
        "-l",
        "security-guard=true",
        "--ignore-not-found=true",
    )
    remaining = kubectl_json("get", "networkpolicies", "-n", NAMESPACE).get(
        "items", []
    )
    guard_policies = [
        item.get("metadata", {}).get("name", "")
        for item in remaining
        if item.get("metadata", {}).get("labels", {}).get("security-guard") == "true"
    ]
    if guard_policies:
        raise GuardError(
            "Failed to remove guard policies: " + ", ".join(sorted(guard_policies))
        )
    print("Clear Access Rules: removed all guard-managed NetworkPolicies.")
    if not remaining:
        print(
            "Policy state: Access Rules Disabled; namespace is open/unsegmented."
        )
    else:
        print("Policy state: policy incident active; non-managed NetworkPolicies remain.")
    return 0


def deployment_image(name: str) -> str:
    deployment = kubectl_json("get", "deployment", name, "-n", NAMESPACE)
    containers = deployment.get("spec", {}).get("template", {}).get("spec", {}).get(
        "containers", []
    )
    return ", ".join(container.get("image", "<unknown>") for container in containers)


def incident_one_diagnosis() -> None:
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


def incident_two_diagnosis() -> None:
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


def incident_three_diagnosis() -> None:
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


def incident_four_diagnosis() -> None:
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


def drill(incident: str) -> int:
    selected = list(INCIDENT_MANIFESTS) if incident == "all" else [incident]
    for number in selected:
        path = INCIDENT_MANIFESTS[number]
        apply_manifest(path)
        print(f"[DRILL] Applied incident {number}: {path.name}")
        if number == "2":
            print(
                "[WARN] Policy state: policy incident active; "
                "incident NetworkPolicy is applied."
            )

    diagnoses = {
        "1": incident_one_diagnosis,
        "2": incident_two_diagnosis,
        "3": incident_three_diagnosis,
        "4": incident_four_diagnosis,
    }
    for number in selected:
        diagnoses[number]()
    print(
        "[DRILL] Simulated failures remain active. Run the recovery step "
        "to restore normal operations."
    )
    return 0


def remediate() -> int:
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
    run_kubectl(
        "delete",
        "networkpolicy",
        "-n",
        NAMESPACE,
        "-l",
        "security-guard=true",
        "--ignore-not-found=true",
    )
    for path in BASELINE_MANIFESTS:
        apply_manifest(path)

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
    print("Simulated failures and guard policies cleared; normal operations restored.")
    return audit()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit the SRE lab and manage its network access rules."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("audit", help="check readiness, connectivity, and policy posture")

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
    commands.add_parser(
        "clear-rules", help="Clear Access Rules managed by this guard"
    )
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


def main(argv: Sequence[str] | None = None) -> int:
    os.environ["MSYS_NO_PATHCONV"] = "1"
    args = build_parser().parse_args(argv)
    try:
        ensure_lab_context()
        if args.command == "audit":
            return audit()
        if args.command == "apply-rules":
            return apply_access_rules()
        if args.command == "clear-rules":
            return clear_access_rules()
        if args.command == "zero-trust":
            if args.zero_trust_action == "clean":
                return clear_access_rules()
            return apply_access_rules()
        if args.command == "enforce":
            return apply_access_rules()
        if args.command == "clear":
            return clear_access_rules()
        if args.command == "drill":
            return drill(args.incident)
        if args.command == "remediate":
            return remediate()
    except GuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
