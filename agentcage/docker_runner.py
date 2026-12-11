"""
docker_runner.py — Hardened cross-platform Docker execution engine for agentcage.

Security defaults (all enforced out of the box):
- `--rm` (ephemeral container, zero lingering state)
- `--network none` (offline by default; opt-in via `--allow-net`)
- `--read-only` root filesystem + scoped writable `/tmp` tmpfs (`noexec,nosuid`)
- `--cap-drop ALL` + `--security-opt no-new-privileges`
- `--memory`, `--cpus`, `--pids-limit` resource caps (prevents OOM & fork bombs)
- Hard wall-clock timeout with forced `docker rm -f` cleanup
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agentcage.cloak import validate_env_var_name

PREFERRED_IMAGES = (
    "python:3.12-slim",
    "python:3.11-slim",
    "openclaw-sandbox:bookworm-slim",
    "alpine:latest",
)


@dataclass
class RunResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    elapsed_ms: int
    image: str
    timed_out: bool = False
    network_enabled: bool = False


def inspect_docker() -> dict:
    """Check Docker CLI/daemon readiness and list locally available lightweight images."""
    try:
        ver = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}|{{.Server.Os}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if ver.returncode != 0:
            return {
                "ok": False,
                "linux_containers": False,
                "server_version": None,
                "server_os": None,
                "local_images": [],
                "recommended_image": None,
                "error": (ver.stderr or ver.stdout or "Docker daemon is not running.").strip(),
            }
        parts = ver.stdout.strip().split("|", 1)
        server_version = parts[0].strip()
        server_os = parts[1].strip().lower() if len(parts) > 1 else "linux"
        linux_containers = server_os == "linux"
        if not linux_containers:
            return {
                "ok": False,
                "linux_containers": False,
                "server_version": server_version,
                "server_os": server_os,
                "local_images": [],
                "recommended_image": None,
                "error": (
                    f"Docker daemon is running in '{server_os}' container mode. "
                    "Switch Docker Desktop to Linux containers to run agentcage."
                ),
            }
        imgs = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        local_images = [ln.strip() for ln in imgs.stdout.splitlines() if ln.strip() and "<none>" not in ln]
        recommended = pick_default_image(local_images)
        return {
            "ok": True,
            "linux_containers": True,
            "server_version": server_version,
            "server_os": server_os,
            "local_images": local_images,
            "recommended_image": recommended,
            "error": None,
        }
    except FileNotFoundError:
        return {
            "ok": False,
            "linux_containers": False,
            "server_version": None,
            "server_os": None,
            "local_images": [],
            "recommended_image": None,
            "error": "Docker CLI not found in PATH. Install Docker Desktop or Docker Engine.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "linux_containers": False,
            "server_version": None,
            "server_os": None,
            "local_images": [],
            "recommended_image": None,
            "error": str(exc),
        }


def pick_default_image(local_images: list[str] | None = None) -> str:
    """Choose an explicit override, an already-cached local image, or python:3.12-slim."""
    env_img = os.environ.get("AGENTCAGE_IMAGE", "").strip()
    if env_img:
        return env_img
    if local_images is None:
        info = inspect_docker()
        local_images = info.get("local_images") or []
    local_set = set(local_images)
    for candidate in PREFERRED_IMAGES:
        if candidate in local_set:
            return candidate
    for img in local_images:
        if "python" in img.lower() or "sandbox" in img.lower() or "ubuntu" in img.lower() or "debian" in img.lower():
            return img
    return "python:3.12-slim"


def _pump_stream(
    pipe,
    chunks: list[str],
    callback: Callable[[str], None] | None,
) -> None:
    if pipe is None:
        return
    try:
        for raw_line in iter(pipe.readline, b""):
            text = raw_line.decode("utf-8", errors="replace")
            chunks.append(text)
            if callback is not None:
                callback(text)
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _write_stdin(pipe, data: bytes) -> None:
    if pipe is None:
        return
    try:
        pipe.write(data)
        pipe.flush()
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def run_in_docker_cage(
    shadow_dir: Path,
    command: str | Sequence[str],
    image: str | None = None,
    allow_net: bool = False,
    memory: str = "512m",
    cpus: str = "1.5",
    pids_limit: int = 128,
    timeout_sec: int = 120,
    stdin_bytes: bytes | None = None,
    pass_env: dict[str, str] | None = None,
    on_stdout_line: Callable[[str], None] | None = None,
    on_stderr_line: Callable[[str], None] | None = None,
) -> RunResult:
    """
    Execute `command` inside an ephemeral hardened Docker container mounted
    exclusively onto `shadow_dir` at `/work`.

    - `pass_env` injects allowlisted env vars via `-e KEY` (never placing values
      in argv; values are supplied through the subprocess environment).
    - `on_stdout_line` / `on_stderr_line` receive decoded lines as they stream.
    """
    args = ["sh", "-c", command] if isinstance(command, str) else list(command)
    if not args or not args[0]:
        raise ValueError("Missing container executable")

    validated_env: dict[str, str] = {}
    for key, val in (pass_env or {}).items():
        validate_env_var_name(key)
        validated_env[key] = val

    chosen_image = image or pick_default_image()
    container_name = f"agentcage-{uuid.uuid4().hex[:10]}"
    mount_src = str(shadow_dir.resolve())

    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--memory",
        memory,
        "--cpus",
        str(cpus),
        "--pids-limit",
        str(pids_limit),
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "-e",
        "PYTHONIOENCODING=utf-8",
        "-e",
        "PYTHONUTF8=1",
        "-e",
        "HOME=/tmp",
        "-v",
        f"{mount_src}:/work:rw",
        "-w",
        "/work",
        "--entrypoint",
        args[0],
    ]
    for env_key in sorted(validated_env):
        docker_cmd.extend(["-e", env_key])
    # On POSIX hosts, run container as host UID:GID so non-root owns 0700 shadow_dir with --cap-drop ALL
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        docker_cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    if not allow_net:
        docker_cmd.extend(["--network", "none"])
    if stdin_bytes is not None:
        docker_cmd.append("-i")

    docker_cmd.extend(["--", chosen_image, *args[1:]])

    run_env = os.environ.copy()
    run_env.update(validated_env)

    started = time.perf_counter()
    proc = subprocess.Popen(
        docker_cmd,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
    )
    out_chunks: list[str] = []
    err_chunks: list[str] = []
    t_out = threading.Thread(target=_pump_stream, args=(proc.stdout, out_chunks, on_stdout_line), daemon=True)
    t_err = threading.Thread(target=_pump_stream, args=(proc.stderr, err_chunks, on_stderr_line), daemon=True)
    t_out.start()
    t_err.start()

    t_in: threading.Thread | None = None
    if stdin_bytes is not None:
        t_in = threading.Thread(target=_write_stdin, args=(proc.stdin, stdin_bytes), daemon=True)
        t_in.start()

    try:
        exit_code = proc.wait(timeout=timeout_sec)
        t_out.join()
        t_err.join()
        if t_in is not None:
            t_in.join(timeout=1.0)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return RunResult(
            ok=exit_code == 0,
            exit_code=exit_code,
            stdout="".join(out_chunks),
            stderr="".join(err_chunks),
            elapsed_ms=elapsed_ms,
            image=chosen_image,
            timed_out=False,
            network_enabled=allow_net,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=5)
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        timeout_msg = f"agentcage: command timed out after {timeout_sec}s and container was killed."
        existing_err = "".join(err_chunks)
        stderr_final = f"{existing_err}\n{timeout_msg}" if existing_err else timeout_msg
        return RunResult(
            ok=False,
            exit_code=124,
            stdout="".join(out_chunks),
            stderr=stderr_final,
            elapsed_ms=elapsed_ms,
            image=chosen_image,
            timed_out=True,
            network_enabled=allow_net,
        )
    except KeyboardInterrupt:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=5)
        try:
            proc.kill()
        except OSError:
            pass
        raise
