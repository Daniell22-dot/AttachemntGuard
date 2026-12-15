from __future__ import annotations

import atexit
import configparser
import logging
import os
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

from .paths import user_data_dir

logger = logging.getLogger(__name__)
DEFAULT_CONFIG_PATH = Path("config.ini")


@dataclass(frozen=True)
class ClamAvConfig:
    enabled: bool = False
    clamd_path: str = "clamd"
    clamdscan_path: str = "clamdscan"
    clamscan_path: str = "clamscan"
    database_directory: str = ""
    prefer_daemon: bool = True
    managed_daemon: bool = False
    timeout_seconds: int = 60
    max_file_size_mb: int = 25


@dataclass(frozen=True)
class ClamAvResult:
    engine: str
    exit_code: int
    verdict: str
    signature: str | None
    raw_output: str
    timed_out: bool
    error: str | None = None


class ClamAvUnavailable(Exception):
    pass


def load_clamav_config(config_path: Path | None = None) -> ClamAvConfig:
    path = config_path if config_path is not None else DEFAULT_CONFIG_PATH
    config = configparser.ConfigParser()
    config.read(path)

    return ClamAvConfig(
        enabled=config.getboolean("clamav", "enabled", fallback=False),
        clamd_path=config.get("clamav", "clamd_path", fallback="clamd"),
        clamdscan_path=config.get("clamav", "clamdscan_path", fallback="clamdscan"),
        clamscan_path=config.get("clamav", "clamscan_path", fallback="clamscan"),
        database_directory=config.get("clamav", "database_directory", fallback=""),
        prefer_daemon=config.getboolean("clamav", "prefer_daemon", fallback=True),
        managed_daemon=config.getboolean("clamav", "managed_daemon", fallback=False),
        timeout_seconds=config.getint("clamav", "timeout_seconds", fallback=60),
        max_file_size_mb=config.getint("clamav", "max_file_size_mb", fallback=25),
    )


def resolve_executable(configured: str, executable_name: str) -> str:
    candidate = (configured or "").strip()
    if candidate:
        located = shutil.which(candidate)
        if located:
            return located
        direct = Path(candidate).expanduser()
        if direct.is_file():
            return str(direct.resolve())

    located = shutil.which(executable_name)
    if located:
        return located

    roots = []
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        value = os.environ.get(variable)
        if value:
            roots.append(Path(value))
    roots.extend((Path("C:/Program Files"), Path("C:/Program Files (x86)")))

    for root in roots:
        for directory in ("ClamAV", "clamav"):
            executable = root / directory / f"{executable_name}.exe"
            if executable.is_file():
                return str(executable)

    return candidate or executable_name


def build_clamav_service(
    config_path: Path | None = None,
    enabled: bool | None = None,
) -> ClamAvService | None:
    config = load_clamav_config(config_path)
    if enabled is not None:
        config = replace(config, enabled=enabled)
    if not config.enabled:
        return None

    return ClamAvService(
        replace(
            config,
            clamd_path=resolve_executable(config.clamd_path, "clamd"),
            clamdscan_path=resolve_executable(config.clamdscan_path, "clamdscan"),
            clamscan_path=resolve_executable(config.clamscan_path, "clamscan"),
        ),
        daemon_config_path=(
            (Path(config_path).parent if config_path else user_data_dir()) / "clamd.conf"
        ),
    )


class ClamAvService:
    def __init__(
        self,
        config: ClamAvConfig | None = None,
        *,
        daemon_config_path: Path | None = None,
    ):
        self.config = config or load_clamav_config()
        self.clamd_path = self.config.clamd_path
        self.clamdscan_path = self.config.clamdscan_path
        self.clamscan_path = self.config.clamscan_path
        self.prefer_daemon = self.config.prefer_daemon
        self.managed_daemon = self.config.managed_daemon
        self.timeout_seconds = self.config.timeout_seconds
        self.max_file_size = self.config.max_file_size_mb * 1024 * 1024
        self.daemon_config_path = Path(
            daemon_config_path or user_data_dir() / "clamd.conf"
        )
        self._daemon_lock = threading.Lock()
        self._daemon_process: subprocess.Popen | None = None
        self._daemon_port: int | None = None

    def scan(self, file_path: Path) -> ClamAvResult:
        file_path = Path(file_path)
        if not file_path.is_file():
            raise FileNotFoundError(file_path)

        if file_path.stat().st_size > self.max_file_size:
            message = "File exceeds configured ClamAV scan size limit"
            return ClamAvResult(
                engine="policy",
                exit_code=1,
                verdict="QUARANTINE",
                signature=None,
                raw_output=message,
                timed_out=False,
                error=message,
            )

        if self.prefer_daemon:
            if self.managed_daemon:
                self._ensure_managed_daemon()
            try:
                daemon_result = self._run(self.clamdscan_path, file_path, "clamdscan")
            except (ClamAvUnavailable, subprocess.TimeoutExpired):
                daemon_result = None
            if daemon_result is not None and not self._daemon_unreachable(daemon_result):
                return daemon_result

        return self._run(self.clamscan_path, file_path, "clamscan")

    def _ensure_managed_daemon(self) -> bool:
        with self._daemon_lock:
            if self._daemon_process is not None and self._daemon_process.poll() is None:
                return self._daemon_port is not None

            database = self._find_database_directory()
            if database is None or not Path(self.clamd_path).is_file():
                logger.warning("Managed ClamAV daemon is unavailable; using clamscan fallback")
                return False

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]

            try:
                self._write_daemon_config(database, port)
                self._daemon_process = subprocess.Popen(
                    [self.clamd_path, f"--config-file={self.daemon_config_path}"],
                    cwd=str(Path(self.clamd_path).parent),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as exc:
                logger.warning("Could not start managed ClamAV daemon: %s", type(exc).__name__)
                self._daemon_process = None
                return False

            self._daemon_port = port
            deadline = time.monotonic() + min(max(self.timeout_seconds, 15), 60)
            while time.monotonic() < deadline:
                if self._daemon_process.poll() is not None:
                    logger.warning("Managed ClamAV daemon exited during startup")
                    self._daemon_process = None
                    self._daemon_port = None
                    return False
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        atexit.register(self.close)
                        return True
                except OSError:
                    time.sleep(0.25)

            logger.warning("Managed ClamAV daemon startup timed out")
            self.close()
            return False

    def _find_database_directory(self) -> Path | None:
        candidates = [
            Path(self.config.database_directory).expanduser()
            if self.config.database_directory
            else None,
            Path(self.clamscan_path).parent / "database",
            Path(self.clamd_path).parent / "database",
        ]
        program_data = os.environ.get("ProgramData")
        if program_data:
            candidates.extend(
                Path(program_data) / "ClamAV" / name
                for name in ("database", "db")
            )

        for candidate in candidates:
            if candidate is None or not candidate.is_dir():
                continue
            if any(candidate.glob("*.cvd")) or any(candidate.glob("*.cld")):
                return candidate.resolve()
        return None

    def _write_daemon_config(self, database: Path, port: int) -> None:
        self.daemon_config_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            f'DatabaseDirectory "{database}"',
            f"TCPSocket {port}",
            "TCPAddr 127.0.0.1",
            "Foreground yes",
            "MaxThreads 2",
            "MaxQueue 8",
            "SelfCheck 600",
            f"StreamMaxLength {max(self.config.max_file_size_mb, 1)}M",
        ]
        certs = Path(self.clamd_path).parent / "certs"
        if certs.is_dir():
            lines.insert(1, f'CVDCertsDirectory "{certs}"')
        temp_path = self.daemon_config_path.with_suffix(".conf.tmp")
        temp_path.write_text("\n".join(lines) + "\n", encoding="ascii")
        temp_path.replace(self.daemon_config_path)

    def close(self) -> None:
        process = self._daemon_process
        port = self._daemon_port
        if process is None:
            return

        if process.poll() is None and port is not None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as client:
                    client.sendall(b"SHUTDOWN\n")
            except OSError:
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger.warning("Managed ClamAV daemon did not stop; terminating its owned process")
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.error("Managed ClamAV daemon process could not be stopped")

        self._daemon_process = None
        self._daemon_port = None

    def _run(
        self,
        executable: str,
        file_path: Path,
        engine: str,
    ) -> ClamAvResult:
        command = [executable, "--no-summary", str(file_path)]
        if engine == "clamdscan" and self.managed_daemon:
            command.insert(1, f"--config-file={self.daemon_config_path}")

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ClamAvUnavailable(
                f"ClamAV executable not found: {executable}"
            ) from exc
        except subprocess.TimeoutExpired:
            return ClamAvResult(
                engine=engine,
                exit_code=2,
                verdict="QUARANTINE",
                signature=None,
                raw_output="",
                timed_out=True,
                error="ClamAV scan timed out",
            )
        except OSError as exc:
            raise ClamAvUnavailable(
                f"Could not start ClamAV: {executable} ({type(exc).__name__})"
            ) from exc

        output = (completed.stdout + completed.stderr).strip()
        signature = self._extract_signature(output)

        if completed.returncode == 0:
            verdict = "ALLOW"
        elif completed.returncode == 1:
            verdict = "BLOCK"
        else:
            verdict = "QUARANTINE"

        error = None
        if verdict == "QUARANTINE":
            error = self._classify_error(output)

        return ClamAvResult(
            engine=engine,
            exit_code=completed.returncode,
            verdict=verdict,
            signature=signature,
            raw_output=output,
            timed_out=False,
            error=error,
        )

    @staticmethod
    def _daemon_unreachable(result: ClamAvResult) -> bool:
        if result.verdict != "QUARANTINE":
            return False
        lowered = result.raw_output.lower()
        return any(
            marker in lowered
            for marker in ("clamd", "could not connect", "connection refused")
        )

    @staticmethod
    def _extract_signature(output: str) -> str | None:
        for line in output.splitlines():
            if " FOUND" in line:
                return line.split(":")[-1].replace("FOUND", "").strip()
        return None

    @staticmethod
    def _classify_error(output: str) -> str:
        lowered = output.lower()
        if "database" in lowered and any(
            marker in lowered
            for marker in ("no such file", "not found", "missing", "can't get file status")
        ):
            return (
                "ClamAV signatures are missing; run freshclam to update "
                "the virus database"
            )
        return "ClamAV scanner error or inconclusive result"
