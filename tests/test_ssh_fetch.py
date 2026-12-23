"""Tests for SFTP range-reading behavior. Network calls are faked."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("SSH_HOST", "test.invalid")
os.environ.setdefault("SSH_USER", "test")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


class FakeSFTPFile:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def __enter__(self) -> FakeSFTPFile:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def seek(self, pos: int) -> None:
        self.pos = pos

    def read(self, n: int = -1) -> bytes:
        end = len(self.data) if n < 0 else min(len(self.data), self.pos + n)
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk


class FakeSFTP:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def stat(self, path: str) -> SimpleNamespace:
        return SimpleNamespace(st_size=len(self.data))

    def open(self, path: str, mode: str) -> FakeSFTPFile:
        return FakeSFTPFile(self.data)


def test_delta_fetch_keeps_first_new_line(monkeypatch):
    header = "#fields\tts\tuid\n"
    row1 = "1.0\tu1\n"
    row2 = "2.0\tu2\n"
    data = (header + row1 + row2).encode()
    from_offset = len((header + row1).encode())

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))

    _, body, size = main.ssh_fetch_log_delta("conn", from_offset)

    assert size == len(data)
    assert body == row2


def test_tail_fetch_keeps_row_when_window_starts_on_line_boundary(monkeypatch):
    header = "#fields\tts\tuid\n"
    row1 = "1.0\tu1\n"
    row2 = "2.0\tu2\n"
    data = (header + row1 + row2).encode()

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))

    _, body, size = main.ssh_fetch_log_blob("conn", len(row2.encode()))

    assert size == len(data)
    assert body == row2


def test_tail_fetch_drops_partial_first_row(monkeypatch):
    header = "#fields\tts\tuid\n"
    row1 = "1.0\tu1\n"
    row2 = "2.0\tu2\n"
    data = (header + row1 + row2).encode()

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))

    _, body, size = main.ssh_fetch_log_blob("conn", len(row2.encode()) + 3)

    assert size == len(data)
    assert body == row2


def test_delta_fetch_leaves_unfinished_last_line_for_next_poll(monkeypatch):
    header = "#fields\tts\tuid\n"
    row1 = "1.0\tu1\n"
    row2 = "2.0\tu2\n"
    data = (header + row1 + row2 + "3.0\tu").encode()
    from_offset = len((header + row1).encode())

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))

    _, body, end = main.ssh_fetch_log_delta("conn", from_offset)

    assert body == row2
    assert end == len((header + row1 + row2).encode())


def test_tail_fetch_leaves_unfinished_last_line(monkeypatch):
    header = "#fields\tts\tuid\n"
    row1 = "1.0\tu1\n"
    data = (header + row1 + "2.0\tu").encode()

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))

    _, body, end = main.ssh_fetch_log_blob("conn", 4096)

    assert body == header + row1
    assert end == len((header + row1).encode())


def test_log_name_rejects_trailing_newline():
    assert main.LOG_NAME_RE.match("conn")
    assert not main.LOG_NAME_RE.match("conn\n")
    assert not main.FIELD_NAME_RE.match("uid\n")


def test_delta_fetch_is_capped_and_resumes_on_a_line_boundary(monkeypatch):
    header = "#fields\tts\tuid\n"
    rows = [f"{i}.0\tu{i}\n" for i in range(1, 6)]
    data = (header + "".join(rows)).encode()
    from_offset = len(header.encode())

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))
    monkeypatch.setattr(main, "INGEST_MAX_DELTA_BYTES", len(rows[0]) * 2 + 3)

    _, body, end = main.ssh_fetch_log_delta("conn", from_offset)

    assert body == rows[0] + rows[1]
    assert end == from_offset + len(rows[0]) * 2

    _, body, end = main.ssh_fetch_log_delta("conn", end)
    assert body == rows[2] + rows[3]
    _, body, end = main.ssh_fetch_log_delta("conn", end)
    assert body == rows[4]
    assert end == len(data)


def test_delta_fetch_skips_an_overlong_line_instead_of_stalling(monkeypatch):
    header = "#fields\tts\n"
    data = (header + "x" * 50 + "\n1.0\n").encode()
    from_offset = len(header.encode())

    monkeypatch.setattr(main, "ZEEK_LOG_PATH", "/logs")
    monkeypatch.setattr(main, "_get_clients", lambda: (object(), FakeSFTP(data)))
    monkeypatch.setattr(main, "INGEST_MAX_DELTA_BYTES", 20)

    _, body, end = main.ssh_fetch_log_delta("conn", from_offset)

    assert body == ""
    assert end == from_offset + 20


def test_get_clients_sets_io_timeout_and_keepalive(monkeypatch):
    calls: dict[str, object] = {}

    class Chan:
        def settimeout(self, value: float) -> None:
            calls["timeout"] = value

    class Sftp:
        def get_channel(self) -> Chan:
            return Chan()

    class Transport:
        def set_keepalive(self, interval: int) -> None:
            calls["keepalive"] = interval

    class Ssh:
        def open_sftp(self) -> Sftp:
            return Sftp()

        def get_transport(self) -> Transport:
            return Transport()

    monkeypatch.setattr(main, "_ssh_client", None)
    monkeypatch.setattr(main, "_sftp_client", None)
    monkeypatch.setattr(main, "_conn_fail_until", 0.0)
    monkeypatch.setattr(main, "_build_client", lambda: Ssh())
    monkeypatch.setattr(main, "SSH_IO_TIMEOUT", 7.0)
    try:
        main._get_clients()
    finally:
        monkeypatch.setattr(main, "_ssh_client", None)
        monkeypatch.setattr(main, "_sftp_client", None)

    assert calls == {"timeout": 7.0, "keepalive": 15}
