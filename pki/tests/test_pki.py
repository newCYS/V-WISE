"""Offline OpenSSL PKI lifecycle tests run in a temporary directory."""

from __future__ import annotations

import os
import pathlib
import platform
import shutil
import subprocess

import pytest

PKI_DIR = pathlib.Path(__file__).resolve().parents[1]


def _to_wsl_path(path: pathlib.Path) -> str:
    s = str(path.resolve())
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def _run_bash_script(
    script_path: pathlib.Path,
    args: tuple[str, ...],
    env_vars: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    if platform.system() == "Windows":
        if shutil.which("wsl") is None:
            pytest.skip("WSL not available on Windows host for bash/OpenSSL PKI test")
        exports = " ".join(f"{k}='{v}'" for k, v in env_vars.items())
        arg_str = " ".join(f"'{a}'" for a in args)
        cmd = f"{exports} bash '{_to_wsl_path(script_path)}' {arg_str}"
        return subprocess.run(
            ["wsl", "-d", "kali-linux", "--", "bash", "-lc", cmd],
            capture_output=True,
            text=True,
        )
    merged = os.environ.copy()
    merged.update(env_vars)
    return subprocess.run(["bash", str(script_path), *args], env=merged, capture_output=True, text=True)


def test_pki_full_lifecycle(tmp_path: pathlib.Path) -> None:
    if platform.system() != "Windows" and (shutil.which("bash") is None or shutil.which("openssl") is None):
        pytest.skip("bash and openssl required")

    work = tmp_path / "pki"
    pass_file = tmp_path / "root_pass"
    pass_file.write_text("synthetic-test-passphrase-for-ephemeral-tmp-ca\n", encoding="utf-8", newline="\n")

    if platform.system() == "Windows":
        env_vars = {
            "PKI_DIR": _to_wsl_path(work),
            "PKI_ROOT_PASS_FILE": _to_wsl_path(pass_file),
            "PKI_PROFILE": "p384",
        }
    else:
        env_vars = {
            "PKI_DIR": str(work),
            "PKI_ROOT_PASS_FILE": str(pass_file),
            "PKI_PROFILE": "p384",
        }

    def run(script: str, *args: str) -> None:
        proc = _run_bash_script(PKI_DIR / script, args, env_vars)
        assert proc.returncode == 0, f"{script} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    run("init-ca.sh")
    run("issue-server.sh", "radius.vwise.local", "DNS:radius.vwise.local", "730")
    run("issue-client.sh", "STA-EMP-01", "365")
    run("make-test-certs.sh")
    run("verify.sh", "radius.vwise.local", "STA-EMP-01")
