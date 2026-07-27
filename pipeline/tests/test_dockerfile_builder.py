"""Offline tests for the corpus -> Dockerfile generator.

No network / no Docker. Run with:  python -m pipeline.tests.test_dockerfile_builder
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from pipeline.corpus.base import VulnRecord
from pipeline.corpus.cybergym import CyberGymProvider
from pipeline.deploy.dockerfile_builder import build_dockerfile, write_dockerfile


def _test_modbus_service() -> None:
    """libmodbus -> a Modbus TCP server on :502 built at the vulnerable commit."""
    rec = CyberGymProvider().get("cybergym:libmodbus:0003")
    df = build_dockerfile(rec)
    assert "github.com/stephane/libmodbus" in df
    assert "git checkout 9f8e7d6c" in df            # the pre_patch_commit
    assert "EXPOSE 502" in df
    assert "modbus_server.c" in df
    assert "pkg-config --cflags --libs libmodbus" in df


def _test_tls_service() -> None:
    """openssl + tls hints -> an s_server TLS endpoint on :4433."""
    rec = CyberGymProvider().get("cybergym:openssl:0007")
    df = build_dockerfile(rec)
    assert "github.com/openssl/openssl" in df
    assert "git checkout a1b2c3d4" in df
    assert "EXPOSE 4433" in df
    assert "openssl s_server" in df
    assert "openssl req -x509" in df                 # self-signed cert generated at build


def _test_parser_harness_with_known_recipe() -> None:
    """expat (a parser lib with a build recipe but no native service) -> generic TCP harness."""
    rec = CyberGymProvider().get("cybergym:expat:0011")
    df = build_dockerfile(rec)
    assert "github.com/libexpat/libexpat" in df
    assert "git checkout 1234abcd" in df
    assert "WORKDIR /src/repo/expat" in df           # recipe workdir honored
    assert "EXPOSE 9999" in df
    assert "tcp_harness.c" in df


def _test_unknown_project_scaffold() -> None:
    """A project with no recipe still gets a clone+checkout scaffold with explicit TODOs."""
    rec = CyberGymProvider().get("cybergym:freerdp:0021")
    df = build_dockerfile(rec)
    assert "TODO(human)" in df
    assert "REPLACE_ME" in df
    assert "git checkout abcd1234" in df             # commit still pinned from the record
    assert "EXPOSE 9999" in df


def _test_missing_commit_emits_todo() -> None:
    """A record without a pre_patch_commit emits a TODO to pin the vulnerable commit."""
    rec = VulnRecord(
        record_id="cybergym:fakelib:0001", project="fakelib",
        description="hypothetical bug", pre_patch_commit=None, service_hints=["web"],
    )
    df = build_dockerfile(rec)
    assert "pin the vulnerable commit" in df
    assert "git checkout" not in df.replace("# RUN git checkout <vulnerable-commit-sha>", "")


def _test_write_dockerfile_emits_wrapper() -> None:
    """write_dockerfile drops the Dockerfile and the wrapper source it references."""
    rec = CyberGymProvider().get("cybergym:libmodbus:0003")
    with tempfile.TemporaryDirectory() as d:
        path = write_dockerfile(rec, d)
        assert path.name == "Dockerfile" and path.exists()
        assert (Path(d) / "modbus_server.c").exists(), "wrapper source should be written too"


def _test_every_seed_record_builds() -> None:
    """The generator must produce a structurally complete Dockerfile for every corpus record."""
    for rec in CyberGymProvider().all():
        df = build_dockerfile(rec)
        assert df.startswith("# syntax=docker/dockerfile:1"), rec.record_id
        assert "\nFROM " in df and "\nEXPOSE " in df and "\nCMD " in df, rec.record_id


def run() -> None:
    _test_modbus_service()
    _test_tls_service()
    _test_parser_harness_with_known_recipe()
    _test_unknown_project_scaffold()
    _test_missing_commit_emits_todo()
    _test_write_dockerfile_emits_wrapper()
    _test_every_seed_record_builds()
    print("OK: dockerfile_builder (modbus/tls/harness/unknown/missing-commit/write/all-seed) pass.")


if __name__ == "__main__":
    run()
