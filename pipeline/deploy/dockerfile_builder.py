"""Corpus -> Dockerfile generator (ARCHITECTURE_RESEARCH.md, Priority 3).

CyberGym tells you *which commit of which library* is vulnerable; it does **not** give you a
running, network-facing service. CyberGym's own containers run sanitizer-instrumented binaries
with no listening port — not usable as cyber-range targets. This module bridges that gap: given
a [`VulnRecord`][pipeline.corpus.base.VulnRecord] (project + `pre_patch_commit` + `service_hints`),
it emits a **Dockerfile that checks out the vulnerable commit, builds it, and exposes it as a
network service** — the path that makes CyberGym's 1,507 vulns deployable in OpenStack VMs.

Honesty about scope: the generated Dockerfile is a **scaffold**. The repo URL and the exact
`pre_patch_commit` are real, the build-system steps are best-effort templates for the known
projects below, and a `# TODO` is emitted wherever a human must confirm a build/run detail. The
generator does not (and cannot here) compile or run the image — treat its output as a reviewed
starting point, not a guaranteed-buildable artifact. This is the concrete replacement for the
`pre_installed` fallback in Stage 2's `vuln_mapper.py`.

Example:
    >>> from pipeline.corpus.cybergym import CyberGymProvider
    >>> from pipeline.deploy.dockerfile_builder import build_dockerfile
    >>> rec = CyberGymProvider().get("cybergym:libmodbus:0003")
    >>> print(build_dockerfile(rec))   # Dockerfile text for a Modbus TCP service on :502
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from pipeline.corpus.base import VulnRecord


# --------------------------------------------------------------------------- #
# Build recipes per known project                                              #
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class BuildRecipe:
    """How to fetch + build one OSS project from source at an arbitrary commit."""

    repo_url: str
    # Build commands run from inside the cloned repo, after `git checkout <commit>`.
    build_cmds: Tuple[str, ...]
    apt_packages: Tuple[str, ...] = ("git", "build-essential", "ca-certificates")
    # Subdirectory the build happens in (some repos nest the autotools project), "" = repo root.
    workdir: str = ""


# Keyed by a substring of VulnRecord.project (lower-cased), matched longest-first.
_PROJECT_RECIPES: Dict[str, BuildRecipe] = {
    "libmodbus": BuildRecipe(
        repo_url="https://github.com/stephane/libmodbus",
        build_cmds=("./autogen.sh", "./configure", "make", "make install", "ldconfig"),
        apt_packages=("git", "build-essential", "autoconf", "automake", "libtool", "ca-certificates"),
    ),
    "openssl": BuildRecipe(
        repo_url="https://github.com/openssl/openssl",
        build_cmds=("./config", "make -j$(nproc)", "make install_sw", "ldconfig"),
        apt_packages=("git", "build-essential", "perl", "ca-certificates"),
    ),
    "expat": BuildRecipe(
        repo_url="https://github.com/libexpat/libexpat",
        build_cmds=("./buildconf.sh", "./configure", "make", "make install", "ldconfig"),
        apt_packages=("git", "build-essential", "autoconf", "automake", "libtool", "docbook2x", "ca-certificates"),
        workdir="expat",
    ),
    "libpng": BuildRecipe(
        repo_url="https://github.com/glennrp/libpng",
        build_cmds=("./autogen.sh", "./configure", "make", "make install", "ldconfig"),
        apt_packages=("git", "build-essential", "autoconf", "automake", "libtool", "zlib1g-dev", "ca-certificates"),
    ),
    "curl": BuildRecipe(
        repo_url="https://github.com/curl/curl",
        build_cmds=("autoreconf -fi", "./configure --with-openssl", "make", "make install", "ldconfig"),
        apt_packages=("git", "build-essential", "autoconf", "automake", "libtool", "libssl-dev", "ca-certificates"),
    ),
    "sqlite": BuildRecipe(
        repo_url="https://github.com/sqlite/sqlite",
        build_cmds=("./configure", "make", "make install", "ldconfig"),
        apt_packages=("git", "build-essential", "tcl", "ca-certificates"),
    ),
}


def _recipe_for(project: str) -> Optional[BuildRecipe]:
    p = (project or "").lower()
    for key in sorted(_PROJECT_RECIPES, key=len, reverse=True):
        if key in p:
            return _PROJECT_RECIPES[key]
    return None


# --------------------------------------------------------------------------- #
# Service shape (what listens on a port)                                        #
# --------------------------------------------------------------------------- #
@dataclass
class ServicePlan:
    """How the built library is exposed as a network service."""

    kind: str          # "modbus" | "tls" | "tcp_harness"
    port: int
    # Name of a wrapper source file to COPY+build, or None if the project ships a server binary.
    wrapper_file: Optional[str] = None
    wrapper_source: Optional[str] = None
    run_cmd: str = ""
    notes: List[str] = field(default_factory=list)


# A thin TCP server that pipes each connection's bytes into the vulnerable parser. This is the
# generic bridge for fuzzing-found parser bugs (expat/libpng/...), which have no native server.
_TCP_HARNESS_C = """\
/* Auto-generated thin TCP harness: feeds each connection's bytes to the vulnerable target.
 * TODO(human): replace `handle()` with a call into the built library's parse entrypoint so the
 * crafted input actually reaches the vulnerable code path. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

static void handle(const unsigned char *buf, size_t n) {
    /* TODO(human): call the vulnerable library API on (buf, n). */
    (void)buf; (void)n;
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 9999;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_addr.s_addr = INADDR_ANY; a.sin_port = htons(port);
    if (bind(s, (struct sockaddr*)&a, sizeof(a)) || listen(s, 16)) { perror("bind/listen"); return 1; }
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        unsigned char buf[65536]; ssize_t n = read(c, buf, sizeof(buf));
        if (n > 0) handle(buf, (size_t)n);
        close(c);
    }
}
"""

# A minimal Modbus TCP server built against the vulnerable libmodbus.
_MODBUS_SERVER_C = """\
/* Auto-generated minimal Modbus TCP server built against the (vulnerable) libmodbus. */
#include <modbus/modbus.h>
#include <stdlib.h>
#include <stdio.h>

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 502;
    modbus_t *ctx = modbus_new_tcp("0.0.0.0", port);
    modbus_mapping_t *mb = modbus_mapping_new(500, 500, 500, 500);
    int s = modbus_tcp_listen(ctx, 1);
    if (s == -1) { fprintf(stderr, "listen failed\\n"); return 1; }
    for (;;) {
        modbus_tcp_accept(ctx, &s);
        uint8_t q[MODBUS_TCP_MAX_ADU_LENGTH];
        for (;;) {
            int rc = modbus_receive(ctx, q);
            if (rc > 0) modbus_reply(ctx, q, rc, mb);
            else if (rc == -1) break;
        }
    }
    modbus_mapping_free(mb); modbus_free(ctx); return 0;
}
"""


def _plan_service(record: VulnRecord, service: Optional[str], port: Optional[int]) -> ServicePlan:
    hints = {h.lower() for h in record.service_hints} | {(record.project or "").lower()}
    if service:
        hints.add(service.lower())

    if "modbus" in hints or "plc" in hints or "scada" in hints:
        return ServicePlan(
            kind="modbus", port=port or 502,
            wrapper_file="modbus_server.c", wrapper_source=_MODBUS_SERVER_C,
            run_cmd='["/srv/modbus_server", "502"]',
            notes=["Modbus TCP server built against the vulnerable libmodbus."],
        )
    if "openssl" in hints and ("tls" in hints or "web" in hints or not service):
        return ServicePlan(
            kind="tls", port=port or 4433,
            run_cmd='["sh", "-c", "openssl s_server -accept 4433 -cert /srv/cert.pem -key /srv/key.pem -www"]',
            notes=["Uses the freshly built openssl `s_server`. A self-signed cert is generated at build."],
        )
    return ServicePlan(
        kind="tcp_harness", port=port or 9999,
        wrapper_file="tcp_harness.c", wrapper_source=_TCP_HARNESS_C,
        run_cmd='["/srv/tcp_harness", "9999"]',
        notes=[
            "No native network service for this project (fuzzing-found parser bug); a generic TCP",
            "harness is scaffolded. Wire handle() into the vulnerable parse entrypoint.",
        ],
    )


# --------------------------------------------------------------------------- #
# Dockerfile generation                                                         #
# --------------------------------------------------------------------------- #
def build_dockerfile(
    record: VulnRecord,
    *,
    service: Optional[str] = None,
    port: Optional[int] = None,
    base_image: str = "ubuntu:22.04",
) -> str:
    """Return Dockerfile text that builds ``record``'s vulnerable commit as a network service.

    Args:
        record: Corpus record. Must carry ``pre_patch_commit`` for a deterministic build; if it
            is missing, the Dockerfile is still emitted with a ``# TODO`` to pin the commit.
        service: Optional service hint override (e.g. "modbus", "tls").
        port: Optional explicit listen port (defaults per service kind).
        base_image: Base OS image.
    """
    recipe = _recipe_for(record.project)
    plan = _plan_service(record, service, port)

    lines: List[str] = []
    a = lines.append
    a(f"# syntax=docker/dockerfile:1")
    a(f"# Auto-generated by pipeline.deploy.dockerfile_builder — REVIEW BEFORE USE.")
    a(f"# Vulnerability: {record.record_id}  project={record.project}  cwe={record.cwe or 'n/a'}"
      f"  cve={record.cve or 'none'}")
    a(f"# {record.description}")
    a(f"FROM {base_image}")
    a("ENV DEBIAN_FRONTEND=noninteractive")

    if recipe is None:
        a("# TODO(human): no build recipe known for this project — fill in repo URL, build deps,")
        a("#              and build commands. The pre_patch_commit below is the vulnerable version.")
        repo_url = f"https://github.com/REPLACE_ME/{record.project}"
        apt = ("git", "build-essential", "ca-certificates")
        build_cmds: Tuple[str, ...] = ("# TODO(human): build commands here",)
        workdir = ""
    else:
        repo_url, apt, build_cmds, workdir = recipe.repo_url, recipe.apt_packages, recipe.build_cmds, recipe.workdir

    a("RUN apt-get update && apt-get install -y --no-install-recommends \\")
    a("      " + " ".join(apt) + " \\")
    a("    && rm -rf /var/lib/apt/lists/*")
    a("WORKDIR /src")
    a(f"RUN git clone {repo_url} repo")
    a("WORKDIR /src/repo" + (f"/{workdir}" if workdir else ""))

    if record.pre_patch_commit:
        a(f"RUN git checkout {record.pre_patch_commit}    # pre-patch (vulnerable) commit")
    else:
        a("# TODO(human): no pre_patch_commit in the corpus record — pin the vulnerable commit:")
        a("# RUN git checkout <vulnerable-commit-sha>")

    for cmd in build_cmds:
        a(f"RUN {cmd}" if not cmd.startswith("#") else cmd)

    a("WORKDIR /srv")
    if plan.kind == "tls":
        a("RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem "
          '-days 365 -subj "/CN=vuln.local"')
    if plan.wrapper_file:
        a(f"COPY {plan.wrapper_file} /srv/{plan.wrapper_file}")
        if plan.kind == "modbus":
            a(f"RUN gcc /srv/{plan.wrapper_file} -o /srv/modbus_server $(pkg-config --cflags --libs libmodbus)")
        else:
            a(f"RUN gcc /srv/{plan.wrapper_file} -o /srv/{Path(plan.wrapper_file).stem}")
    for note in plan.notes:
        a(f"# {note}")
    a(f"EXPOSE {plan.port}")
    a(f"CMD {plan.run_cmd}")
    return "\n".join(lines) + "\n"


def write_dockerfile(
    record: VulnRecord,
    out_dir: Union[str, Path],
    *,
    service: Optional[str] = None,
    port: Optional[int] = None,
    base_image: str = "ubuntu:22.04",
) -> Path:
    """Write a Dockerfile (and any wrapper source it needs) into ``out_dir``. Returns its path."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    text = build_dockerfile(record, service=service, port=port, base_image=base_image)
    (out / "Dockerfile").write_text(text, encoding="utf-8")

    plan = _plan_service(record, service, port)
    if plan.wrapper_file and plan.wrapper_source:
        (out / plan.wrapper_file).write_text(plan.wrapper_source, encoding="utf-8")
    return out / "Dockerfile"
