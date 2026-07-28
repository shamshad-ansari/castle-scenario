"""Native (no-Docker) deploy backend: run the ``deploy_native/`` Ansible roles over SSH.

This is the executor the native-vulnerability pivot (ADR 0013) dispatches to. Where the retired
cloud-init design emitted a per-VM ``user_data`` boot script that ran ``docker compose up``, Option
B instead stands each native vulnerability up by running its existing Ansible role against the
already-provisioned target host. A native module's recipe *is* its role under
``deploy_native/roles/`` (build-from-source, config, systemd unit, self-check, ``verify.sh``); this
module drives ``ansible-playbook`` over an inventory derived from the topology + deployment manifest.

Two seams keep it unit-testable offline:

- ``CommandRunner`` — the injectable ``subprocess.run``-shaped callable that actually shells out.
  Tests pass a mock that records the command and returns a canned ``CompletedProcess``; only a live
  run with a real inventory invokes ``ansible-playbook``.
- The per-kind builder registry ``DEPLOY_BUILDERS`` — the single place deploy dispatch happens. The
  two native kinds map to :func:`run_role_builder`; ``castle_role`` / ``image_version`` have no
  builder here (they are not the Option B mechanism).

Role selection: ``deploy_native/site.yml`` hardcodes its role list on ``hosts: targets``. Rather
than gate it with vars, S1 generates a per-scenario play (a scoped derivative of that file) that
lists only the placed role and runs it with ``--limit <host>`` — the cleaner of the two options in
the port reference. A non-clean apply (a failed/unreachable host in the PLAY RECAP) is a failed
deploy, surfaced the same way :mod:`pipeline.deploy.openstack` parses its recap.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set

__all__ = [
    "CommandRunner",
    "DEFAULT_USER",
    "DEFAULT_KEY_PATH",
    "DEFAULT_SITE_YML",
    "REPO_ROOT",
    "NativeDeployError",
    "RoleDeployRequest",
    "RoleDeployOutcome",
    "generate_inventory",
    "run_role_builder",
    "DEPLOY_BUILDERS",
    "deploy_native_modules",
]

#: ``subprocess.run``-shaped callable. Injected so the orchestration is testable offline.
CommandRunner = Callable[..., subprocess.CompletedProcess]

#: Repo root (``pipeline/deploy/native.py`` -> parents[2]); ``deploy_native/`` sits beside ``pipeline/``.
REPO_ROOT = Path(__file__).resolve().parents[2]

#: The canonical native playbook and roles the generated per-scenario play derives from.
DEFAULT_SITE_YML = REPO_ROOT / "deploy_native" / "site.yml"
DEFAULT_ROLES_DIR = REPO_ROOT / "deploy_native" / "roles"

#: Default SSH identity, matching the key castle-vm primes onto the hosts (``castle-control``).
#: Mirrors the constants the shamshad-dev seeding backend used; kept here so the native backend
#: does not drag in that (unported) module.
DEFAULT_USER = "ubuntu"
DEFAULT_KEY_PATH = "~/.ssh/castle-control.pem"

_SSH_COMMON = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

# Ansible prints ``fatal: [host]: UNREACHABLE!/FAILED!`` the moment a host trips, and repeats a
# per-host tally in the closing PLAY RECAP. Either pinpoints a host that failed to apply — for the
# native path, a failed build / verify.sh. (Same shape openstack.py parses for its live deploy.)
_ANSIBLE_FATAL = re.compile(r"fatal:\s*\[([^\]]+)\]:\s*(?:UNREACHABLE|FAILED)!")
_ANSIBLE_RECAP = re.compile(
    r"^(\S+)\s*:\s*ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)"
)


def _failed_hosts(output: str) -> List[str]:
    """Host names ansible reported as unreachable or failed, parsed from the apply output."""
    hosts: Set[str] = set()
    for match in _ANSIBLE_FATAL.finditer(output):
        hosts.add(match.group(1))
    for line in output.splitlines():
        recap = _ANSIBLE_RECAP.match(line.strip())
        if recap and (int(recap.group(2)) > 0 or int(recap.group(3)) > 0):
            hosts.add(recap.group(1))
    return sorted(hosts)


class NativeDeployError(Exception):
    """Raised when a native deploy cannot even be attempted (unknown role, no address to reach a host)."""


# --------------------------------------------------------------------------- #
# Inventory generation (the native analogue of cloud-init user_data)           #
# --------------------------------------------------------------------------- #
def generate_inventory(
    placed_hosts: List[str],
    manifest_hosts: Dict[str, dict],
    *,
    user: str = DEFAULT_USER,
    key_path: str = DEFAULT_KEY_PATH,
) -> str:
    """Build an Ansible inventory for the placed target hosts, from the deployment manifest.

    One ``[targets]`` entry per placed host (the group ``deploy_native/site.yml`` runs against).
    A host with a floating IP is reached directly; a host with none is reached over a
    ``ProxyJump`` through its ``pivot`` foothold (whose floating IP the manifest carries), with
    ``ansible_host`` set to its internal address. ``ansible_user`` / key are the deploy
    credentials, not the in-scenario attacker's.

    ``manifest_hosts`` is :meth:`DeploymentPlan.manifest`'s ``hosts`` map: ``name -> {floating_ip,
    internal_ip, pivot}`` (addresses are placeholders until the live deploy resolves them).
    """
    lines: List[str] = ["[targets]"]
    for name in placed_hosts:
        entry = manifest_hosts.get(name, {})
        floating = entry.get("floating_ip")
        internal = entry.get("internal_ip")
        pivot = entry.get("pivot")

        if floating:
            ansible_host = floating
            common = _SSH_COMMON
        elif pivot:
            ansible_host = internal
            jump = manifest_hosts.get(pivot, {}).get("floating_ip")
            if not ansible_host:
                raise NativeDeployError(
                    f"host '{name}' has no floating IP and no internal IP to reach it through "
                    f"the pivot '{pivot}'"
                )
            proxy = f"{user}@{jump}" if jump else pivot
            common = f"{_SSH_COMMON} -o ProxyJump={proxy}"
        else:
            ansible_host = internal or floating
            if not ansible_host:
                raise NativeDeployError(
                    f"host '{name}' has no floating IP, no pivot, and no internal IP; nothing to "
                    "reach it at"
                )
            common = _SSH_COMMON

        lines.append(
            f"{name} ansible_host={ansible_host} ansible_user={user} "
            f"ansible_ssh_private_key_file={key_path} ansible_ssh_common_args='{common}'"
        )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# The Ansible-runner builder (one per placed host/role)                         #
# --------------------------------------------------------------------------- #
@dataclass
class RoleDeployRequest:
    """One placed (host, role) to stand up natively."""

    host: str
    role: str
    kind: str
    inventory_path: Path
    workdir: Path
    port: Optional[int] = None


@dataclass
class RoleDeployOutcome:
    """The result of applying one role to one host."""

    host: str
    role: str
    command: List[str]
    playbook: Path
    returncode: int
    failed_hosts: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """A clean apply: zero exit and no host reported failed/unreachable in the PLAY RECAP."""
        return self.returncode == 0 and not self.failed_hosts


def _scoped_play(role: str, host: str) -> str:
    """A per-scenario play (scoped derivative of ``deploy_native/site.yml``) for one role.

    ``deploy_native/site.yml`` fixes its role list on ``hosts: targets``; this lists only the
    placed role so ``--limit <host>`` pins the apply to exactly the one placed (host, role).
    """
    return (
        "---\n"
        f"# Generated per-scenario play (ADR 0013). Scoped derivative of deploy_native/site.yml:\n"
        f"# only the role placed on '{host}', applied with --limit {host}.\n"
        f"- name: Deploy native module {role} on {host}\n"
        "  hosts: targets\n"
        "  gather_facts: true\n"
        "  roles:\n"
        f"    - {role}\n"
    )


def run_role_builder(
    request: RoleDeployRequest,
    *,
    runner: CommandRunner,
    roles_dir: Path = DEFAULT_ROLES_DIR,
) -> RoleDeployOutcome:
    """Apply one placed role to one host via ``ansible-playbook``, limited to that host/role.

    Writes a scoped per-scenario play into the work area, invokes ``ansible-playbook <play> -i
    <inventory> --limit <host>`` through the injected ``runner``, and reads the PLAY RECAP for any
    failed/unreachable host — a non-clean apply is a failed deploy. The role's own deploy-time
    self-check / ``verify.sh`` runs inside the play, so a broken build fails the apply here.
    """
    # Fail fast on a typo'd role name while offline, rather than deep inside an ansible run. Only
    # enforced when the roles tree is present (it always is in-repo); a test roles_dir may not be.
    if roles_dir.exists() and not (roles_dir / request.role).is_dir():
        raise NativeDeployError(
            f"role '{request.role}' not found under {roles_dir}; a native module's "
            "deploy_method.ref must name an existing role directory"
        )

    request.workdir.mkdir(parents=True, exist_ok=True)
    playbook = request.workdir / f"play.{request.host}.{request.role}.yml"
    playbook.write_text(_scoped_play(request.role, request.host), encoding="utf-8")

    command = [
        "ansible-playbook",
        str(playbook),
        "-i",
        str(request.inventory_path),
        "--limit",
        request.host,
    ]
    result = runner(command, cwd=str(REPO_ROOT))
    output = (result.stdout or "") + (result.stderr or "")
    return RoleDeployOutcome(
        host=request.host,
        role=request.role,
        command=command,
        playbook=playbook,
        returncode=result.returncode,
        failed_hosts=_failed_hosts(output),
    )


#: The one place native deploy dispatch happens: ``deploy_method.kind`` -> builder. Both native
#: kinds run the same Ansible role builder (``native_config`` simply carries no port). The
#: non-native kinds resolve to artifacts in the Deployment Agent but have no builder here.
DEPLOY_BUILDERS: Dict[str, Callable[..., RoleDeployOutcome]] = {
    "native_service": run_role_builder,
    "native_config": run_role_builder,
}


def deploy_native_modules(
    module_artifacts,
    manifest_hosts: Dict[str, dict],
    *,
    runner: CommandRunner,
    workdir: Path,
    user: str = DEFAULT_USER,
    key_path: str = DEFAULT_KEY_PATH,
    roles_dir: Path = DEFAULT_ROLES_DIR,
) -> List[RoleDeployOutcome]:
    """Stand up every native module in a deployment plan, dispatching through ``DEPLOY_BUILDERS``.

    Generates one inventory for the placed hosts, then runs each native (host, role) through its
    registered builder. Non-native artifacts (no registered builder) are skipped — their kinds are
    handled elsewhere or banned. Returns one outcome per native module applied.
    """
    native = [a for a in module_artifacts if a.kind in DEPLOY_BUILDERS]
    if not native:
        return []

    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    placed_hosts = sorted({a.host for a in native})
    inventory_path = workdir / "inventory.ini"
    inventory_path.write_text(
        generate_inventory(placed_hosts, manifest_hosts, user=user, key_path=key_path),
        encoding="utf-8",
    )

    outcomes: List[RoleDeployOutcome] = []
    for artifact in native:
        builder = DEPLOY_BUILDERS[artifact.kind]
        if not artifact.role:
            raise NativeDeployError(
                f"native artifact for '{artifact.vuln_id}' names no role; a native module's "
                "deploy_method.ref must name a role under deploy_native/roles/"
            )
        request = RoleDeployRequest(
            host=artifact.host,
            role=artifact.role,
            kind=artifact.kind,
            inventory_path=inventory_path,
            workdir=workdir,
            port=artifact.port,
        )
        outcomes.append(builder(request, runner=runner, roles_dir=roles_dir))
    return outcomes
