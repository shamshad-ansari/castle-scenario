"""Cloud-init ``user_data``: plant each Vulhub vulnerability during the VM's own boot.

The live OpenStack path used to stand a scenario's VMs up and then, out of band, SSH into each
one to bring the vulnerable service up (:mod:`pipeline.deploy.seeding`). That worked once but is
fragile: it re-implements post-boot provisioning by hand *after* the stack — resolve floating
IPs, ProxyJump through a bastion to internal hosts, pipe a ``bash -s`` script, poll the port —
and rests on a chain of preconditions that are easy to break.

Cloud-init removes that whole class. Instead of provisioning a VM from the outside, we hand each
foothold host a boot script as Nova ``user_data`` (format ``RAW``); the vulnerable service comes
up as part of the stack boot, inside the VM, with no external control channel. The Deployment
Agent emits one ``user_data`` per Vulhub foothold host directly into the Heat ``hosts`` stanza,
and castle-vm passes it through to ``OS::Nova::Server`` unchanged.

The boot script is the *same* recipe the SSH seeder proved on-host — sparse ``git clone`` the one
Vulhub directory, ``docker compose up -d``, wait for the module's port — so the two mechanisms
plant identical services; only *where the script runs* changes (the VM's own boot vs. an SSH
session). That shared recipe lives in :func:`vulhub_compose_script`, which the seeder reuses, so
the bash is authored once. :func:`vulhub_user_data` wraps it with the ``#!/bin/bash`` shebang
cloud-init needs to treat ``user_data`` as a boot script.

This is only for the Vulhub/Linux foothold hosts, one module per host (two composes on one host
would collide on the same container port). AD/ADCS hosts keep their native castle-vm roles and
carry no ``user_data``.
"""

from __future__ import annotations

__all__ = [
    "VULHUB_REPO_URL",
    "vulhub_compose_script",
    "vulhub_user_data",
]

#: The upstream Vulhub repo the boot script sparse-clones the one vulnerable directory from.
VULHUB_REPO_URL = "https://github.com/vulhub/vulhub"

#: Where a VM's boot script checks Vulhub out. cloud-init runs ``user_data`` as root, so ``/root``
#: is a stable home that does not depend on ``$HOME`` being set in the boot shell.
_CLOUDINIT_CHECKOUT_DIR = "/root/vulhub"

#: Markers the cloud-init boot script prints to ``/var/log/cloud-init-output.log`` — the one
#: observability seam cloud-init leaves us (there is no structured channel back like the seeder's).
_CLOUDINIT_OK = "CASTLE_CLOUDINIT_PORT_OPEN"
_CLOUDINIT_NO_DOCKER = "CASTLE_CLOUDINIT_NO_DOCKER"
_CLOUDINIT_TIMEOUT = "CASTLE_CLOUDINIT_PORT_TIMEOUT"

#: First-boot brings a Vulhub image up from scratch (some, like Apache 2.4.49, build locally),
#: which is slower than the seeder's warm re-run — so the boot script waits longer for the port.
#: This only shapes the cloud-init log; the Evaluation Agent has its own readiness gate + retry.
_CLOUDINIT_WAIT_ATTEMPTS = 60
_CLOUDINIT_WAIT_INTERVAL = 5


def vulhub_compose_script(
    vulhub_dir: str,
    port: int,
    *,
    ok_marker: str,
    no_docker_marker: str,
    timeout_marker: str,
    wait_attempts: int,
    wait_interval: int,
    repo: str = VULHUB_REPO_URL,
    checkout_dir: str = "$HOME/vulhub",
) -> str:
    """The shared on-host bash that brings one Vulhub module up and waits for its port.

    Sparse-clones ``repo`` into ``checkout_dir`` (once), checks out exactly ``vulhub_dir``, runs
    ``docker compose up -d``, then polls ``127.0.0.1:port`` up to ``wait_attempts`` times. Prints
    ``no_docker_marker`` if docker is absent, ``ok_marker`` when the port answers, and
    ``timeout_marker`` if it never does. This is the exact recipe the SSH seeder pipes over
    ``bash -s`` and the cloud-init ``user_data`` runs at boot, so both plant identical services.
    """
    quoted_dir = _shquote(vulhub_dir)
    quoted_checkout = _shquote(checkout_dir)
    return (
        "set -e\n"
        f"DIR={quoted_dir}\n"
        f"PORT={int(port)}\n"
        f"CHECKOUT={quoted_checkout}\n"
        "if ! command -v docker >/dev/null 2>&1; then echo " + no_docker_marker + "; exit 3; fi\n"
        'if [ ! -d "$CHECKOUT/.git" ]; then\n'
        "  git clone --depth 1 --filter=blob:none --sparse "
        f"{repo} " + '"$CHECKOUT"\n'
        "fi\n"
        'cd "$CHECKOUT"\n'
        'git sparse-checkout set "$DIR"\n'
        'cd "$DIR"\n'
        "docker compose up -d || sudo docker compose up -d\n"
        f"for i in $(seq 1 {int(wait_attempts)}); do\n"
        '  if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then echo '
        + ok_marker + "; exit 0; fi\n"
        f"  sleep {int(wait_interval)}\n"
        "done\n"
        "echo " + timeout_marker + "\n"
        "exit 4\n"
    )


def vulhub_user_data(
    vulhub_dir: str,
    port: int,
    *,
    repo: str = VULHUB_REPO_URL,
    wait_attempts: int = _CLOUDINIT_WAIT_ATTEMPTS,
    wait_interval: int = _CLOUDINIT_WAIT_INTERVAL,
) -> str:
    """A cloud-init ``user_data`` boot script that plants one Vulhub module on its host.

    Returns a ``#!/bin/bash`` script (cloud-init's "user-data script" format, deployed as Nova
    ``user_data`` with format ``RAW``) that brings ``vulhub_dir``'s service up on the host during
    boot and waits for ``port`` to answer. The docker daemon is baked into the base image; the
    leading nudge starts it in case cloud-init's final stage runs before the service is up.
    """
    body = vulhub_compose_script(
        vulhub_dir,
        port,
        ok_marker=_CLOUDINIT_OK,
        no_docker_marker=_CLOUDINIT_NO_DOCKER,
        timeout_marker=_CLOUDINIT_TIMEOUT,
        wait_attempts=wait_attempts,
        wait_interval=wait_interval,
        repo=repo,
        checkout_dir=_CLOUDINIT_CHECKOUT_DIR,
    )
    return (
        "#!/bin/bash\n"
        "systemctl start docker >/dev/null 2>&1 || true\n"
        + body
    )


def _shquote(value: str) -> str:
    """Single-quote a value for safe interpolation into a bash script."""
    return "'" + value.replace("'", "'\\''") + "'"
