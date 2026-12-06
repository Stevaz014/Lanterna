from __future__ import annotations

import io
import json
import os
import re
import socket
import tarfile
from pathlib import Path
from typing import Any

import docker
from docker.errors import DockerException

PSEUDO_MOUNT_SOURCES = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/proc",
    "/sys",
    "/dev",
    "/etc/resolv.conf",
    "/etc/hostname",
    "/etc/hosts",
)


def _slugify(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_") or "item"


class DockerService:
    def __init__(self, host_root: Path) -> None:
        self.host_root = host_root
        self._self_hostname = socket.gethostname()

    def _client(self) -> docker.DockerClient:
        return docker.from_env(timeout=30)

    def get_status(self) -> dict[str, Any]:
        try:
            client = self._client()
            info = client.info()
            return {
                "connected": True,
                "server_version": info.get("ServerVersion", ""),
                "containers_total": info.get("Containers", 0),
                "containers_running": info.get("ContainersRunning", 0),
                "host_name": info.get("Name", ""),
            }
        except DockerException as exc:
            return {
                "connected": False,
                "error": str(exc),
                "containers_total": 0,
                "containers_running": 0,
                "host_name": "",
            }

    def is_self_or_skipped(self, container: Any) -> bool:
        labels = container.attrs.get("Config", {}).get("Labels") or {}
        if str(labels.get("lanterna.skip", "")).lower() in {"true", "1", "yes"}:
            return True
        cid = container.id or ""
        if self._self_hostname and cid.startswith(self._self_hostname):
            return True
        if container.name == "lanterna":
            return True
        return False

    def extract_persistent_mounts(self, attrs: dict[str, Any]) -> list[dict[str, Any]]:
        mounts = attrs.get("Mounts") or []
        valid: list[dict[str, Any]] = []
        for m in mounts:
            mtype = m.get("Type", "")
            if mtype not in {"volume", "bind"}:
                continue
            src = str(m.get("Source") or "")
            dst = str(m.get("Destination") or "")
            if not src or any(src == p or src.startswith(p + "/") for p in PSEUDO_MOUNT_SOURCES):
                continue
            valid.append(
                {
                    "type": mtype,
                    "name": m.get("Name") or Path(src).name,
                    "source": src,
                    "destination": dst,
                    "rw": bool(m.get("RW", True)),
                }
            )
        return valid

    def list_containers_and_stacks(self) -> dict[str, Any]:
        try:
            client = self._client()
            containers = client.containers.list(all=True)
        except DockerException as exc:
            return {"connected": False, "error": str(exc), "containers": [], "stacks": []}

        items: list[dict[str, Any]] = []
        stacks_map: dict[str, list[str]] = {}

        for c in containers:
            attrs = c.attrs
            labels = attrs.get("Config", {}).get("Labels") or {}
            stack_name = labels.get("com.docker.compose.project", "")
            mounts = self.extract_persistent_mounts(attrs)
            skipped = self.is_self_or_skipped(c)

            image_tags = c.image.tags if c.image and c.image.tags else [attrs.get("Config", {}).get("Image", "")]
            item = {
                "id": c.short_id,
                "name": c.name,
                "image": image_tags[0] if image_tags else "",
                "status": c.status,
                "stack": stack_name,
                "mounts": mounts,
                "mounts_count": len(mounts),
                "skipped": skipped,
                "pre_hook_label": labels.get("lanterna.pre_backup", ""),
            }
            items.append(item)
            if stack_name and not skipped:
                stacks_map.setdefault(stack_name, []).append(c.name)

        items.sort(key=lambda x: (x["stack"] or "zzzz", x["name"]))
        stacks = [
            {"name": k, "containers": sorted(v), "containers_count": len(v)}
            for k, v in sorted(stacks_map.items())
        ]
        return {"connected": True, "containers": items, "stacks": stacks}

    def resolve_target_containers(self, selection_mode: str, targets: list[str]) -> list[Any]:
        client = self._client()
        all_containers = client.containers.list(all=True)
        selected: list[Any] = []
        target_set = set(targets)

        for c in all_containers:
            if self.is_self_or_skipped(c):
                continue
            labels = c.attrs.get("Config", {}).get("Labels") or {}
            stack = labels.get("com.docker.compose.project", "")

            if selection_mode == "all":
                selected.append(c)
            elif selection_mode == "stacks" and stack in target_set:
                selected.append(c)
            elif selection_mode == "containers" and c.name in target_set:
                selected.append(c)

        return selected

    def run_container_hook(self, container: Any, cmd: str) -> str:
        if container.status != "running" or not cmd.strip():
            return ""
        exit_code, output = container.exec_run(["sh", "-c", cmd], demux=False)
        decoded = (output or b"").decode("utf-8", errors="replace").strip()
        if exit_code != 0:
            raise RuntimeError(f"Hook fallito su {container.name} (exit {exit_code}): {decoded}")
        return decoded

    def prepare_backup_sources(
        self,
        containers: list[Any],
        staging_job_dir: Path,
        log_lines: list[str],
    ) -> list[Path]:
        """Resolves persistent mounts via direct host_root mapping or Docker API archive fallback."""
        staging_job_dir.mkdir(parents=True, exist_ok=True)
        meta_dir = staging_job_dir / "_metadata"
        meta_dir.mkdir(parents=True, exist_ok=True)

        backup_paths: list[Path] = [meta_dir]
        seen_paths: set[str] = {str(meta_dir)}

        manifest: list[dict[str, Any]] = []

        for c in containers:
            c.reload()
            attrs = c.attrs
            mounts = self.extract_persistent_mounts(attrs)

            # Save full inspect metadata inside the encrypted Restic snapshot
            inspect_file = meta_dir / f"{_slugify(c.name)}.inspect.json"
            inspect_file.write_text(json.dumps(attrs, indent=2), encoding="utf-8")

            manifest.append(
                {
                    "name": c.name,
                    "id": c.short_id,
                    "image": attrs.get("Config", {}).get("Image", ""),
                    "stack": (attrs.get("Config", {}).get("Labels") or {}).get("com.docker.compose.project", ""),
                    "mounts": mounts,
                }
            )

            for m in mounts:
                src = m["source"]
                dst = m["destination"]
                host_mapped = self.host_root / src.lstrip("/")

                if host_mapped.exists() and os.access(host_mapped, os.R_OK):
                    resolved_str = str(host_mapped)
                    if resolved_str not in seen_paths:
                        seen_paths.add(resolved_str)
                        backup_paths.append(host_mapped)
                        log_lines.append(f"  [mount:direct] {c.name}:{dst} -> {host_mapped}")
                else:
                    # Fallback: stream archive directly via Docker Engine API
                    fallback_dir = staging_job_dir / "volumes" / _slugify(c.name) / _slugify(dst.strip("/") or "root")
                    fallback_dir.mkdir(parents=True, exist_ok=True)
                    stream, _ = c.get_archive(dst)
                    buf = io.BytesIO()
                    for chunk in stream:
                        buf.write(chunk)
                    buf.seek(0)
                    with tarfile.open(fileobj=buf, mode="r:*") as tf:
                        tf.extractall(path=fallback_dir, filter="fully_trusted")
                    resolved_str = str(fallback_dir)
                    if resolved_str not in seen_paths:
                        seen_paths.add(resolved_str)
                        backup_paths.append(fallback_dir)
                        log_lines.append(f"  [mount:archive] {c.name}:{dst} estratto in staging")

        (meta_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        return backup_paths
