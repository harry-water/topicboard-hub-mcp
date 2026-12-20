"""Hardened systemd .service and .socket unit generator for Linux Hub hosts.

Supports Debian, Ubuntu, Arch, Fedora, and NixOS (zero open TCP/UDP ports, DynamicUser=yes,
AF_UNIX-only socket activation, ProtectSystem=strict, MemoryMax=128M, CPUQuota=25%).
"""
from __future__ import annotations

import json
import os
import shlex
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from topicboard_hub import SERVICE_NAME
from topicboard_hub.policy import check


@dataclass(frozen=True)
class SystemdSpec:
    service_name: str = SERVICE_NAME
    python_bin: str = ""
    exec_start: str = ""
    state_dir_name: str = SERVICE_NAME
    socket_path: str = "/run/topicboard-hub/hub.sock"
    socket_group: str = "topicboard"
    socket_mode: str = "0660"
    dynamic_user: str = "tbhub"
    config_file: Optional[str] = None
    auth_file: Optional[str] = None
    auto_init: bool = True
    memory_max: str = "128M"
    cpu_quota: str = "25%"
    tasks_max: int = 12


def render_units(spec: SystemdSpec) -> Dict[str, str]:
    py = spec.python_bin or sys.executable
    if spec.exec_start:
        exec_line = spec.exec_start
    else:
        data_arg = f"/var/lib/{spec.state_dir_name}"
        parts = [py, "-I", "-B", "-m", "topicboard_hub", "serve", "--data-dir", data_arg, "--socket", spec.socket_path]
        if spec.config_file:
            parts.extend(["--config-file", spec.config_file])
        if spec.auth_file:
            parts.extend(["--auth-file", spec.auth_file])
        if spec.auto_init:
            parts.append("--auto-init")
        exec_line = " ".join(shlex.quote(p) for p in parts)

    socket_unit = "\n".join(
        [
            "[Unit]",
            f"Description=TopicBoard Hub AF_UNIX socket ({spec.service_name})",
            "",
            "[Socket]",
            f"ListenStream={spec.socket_path}",
            f"SocketMode={spec.socket_mode}",
            "SocketUser=root",
            f"SocketGroup={spec.socket_group}",
            "DirectoryMode=0755",
            "RemoveOnStop=yes",
            "",
            "[Install]",
            "WantedBy=sockets.target",
            "",
        ]
    )

    service_unit = "\n".join(
        [
            "[Unit]",
            f"Description=TopicBoard Hub daemon ({spec.service_name})",
            f"Requires={spec.service_name}.socket",
            f"After={spec.service_name}.socket",
            "",
            "[Service]",
            "Type=exec",
            f"ExecStart={exec_line}",
            "DynamicUser=yes",
            f"User={spec.dynamic_user}",
            f"StateDirectory={spec.state_dir_name}",
            "StateDirectoryMode=0700",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ProtectKernelTunables=yes",
            "ProtectControlGroups=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=",
            f"CPUQuota={spec.cpu_quota}",
            "Nice=10",
            f"MemoryMax={spec.memory_max}",
            f"TasksMax={spec.tasks_max}",
            "Restart=on-failure",
            "RestartSec=5",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    return {
        f"{spec.service_name}.socket": socket_unit,
        f"{spec.service_name}.service": service_unit,
    }


def _ensure_root_owned_parents(path: Path) -> None:
    for parent in [path, *path.parents]:
        if not parent.exists() and not parent.is_symlink():
            continue
        st = parent.stat()
        check(
            parent.is_dir() and not parent.is_symlink() and st.st_uid == 0 and not (st.st_mode & 0o022),
            "UNSAFE_DIRECTORY",
            path=str(parent),
        )


def install_units(
    spec: SystemdSpec,
    *,
    unit_dir: Path = Path("/etc/systemd/system"),
    systemctl_bin: str = "systemctl",
    start_now: bool = True,
) -> Dict[str, object]:
    """Safely install systemd units on Linux with preflight checks and rollback on failure."""
    check(os.getuid() == 0, "ROOT_REQUIRED", hint="Run systemd install as root (e.g. via sudo).")
    units = render_units(spec)
    _ensure_root_owned_parents(unit_dir)

    targets: List[Tuple[Path, str]] = [(unit_dir / name, body) for name, body in units.items()]
    for path, _ in targets:
        check(not path.exists() and not path.is_symlink(), "ALREADY_EXISTS", path=str(path))

    created: List[Path] = []
    sock_name = f"{spec.service_name}.socket"
    svc_name = f"{spec.service_name}.service"
    try:
        os.umask(0o022)
        for path, body in targets:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as fh:
                fh.write(body)
            created.append(path)
        subprocess.run([systemctl_bin, "daemon-reload"], check=True)
        if start_now:
            subprocess.run([systemctl_bin, "enable", "--now", sock_name], check=True)
            subprocess.run([systemctl_bin, "enable", "--now", svc_name], check=True)
            time.sleep(1.0)
            subprocess.run([systemctl_bin, "is-active", sock_name, svc_name], check=True)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(5.0)
                probe.connect(spec.socket_path)
                # Send a valid 64-hex nonexistent token so preflight exercises clients.json loading too.
                probe.sendall(b'{"auth":"' + b"0" * 64 + b'","tool":"topic_list","args":{}}\n')
                reply = json.loads(probe.recv(2048).decode("utf-8"))
                check(reply.get("error") == "DENIED", "AUTH_PREFLIGHT_FAILED")
        return {
            "ok": True,
            "unit_dir": str(unit_dir),
            "units": [str(p) for p, _ in targets],
            "socket": spec.socket_path,
            "started": start_now,
        }
    except BaseException:
        subprocess.run([systemctl_bin, "disable", "--now", sock_name, svc_name], check=False)
        for p in reversed(created):
            if p.is_file() or p.is_symlink():
                p.unlink()
        subprocess.run([systemctl_bin, "daemon-reload"], check=False)
        raise
