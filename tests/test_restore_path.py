# -*- coding: utf-8 -*-
"""Имя файла внутри .sejf — недоверенные данные: расшифровка всегда пишет в папку самого .sejf."""
import os

import pytest

import sejf

FOLDER = os.path.join("some", "folder")
SEJF = os.path.join(FOLDER, "report.pdf.sejf")


def test_plain_name_is_kept():
    assert sejf.restore_path(FOLDER, "отчёт 2026.pdf".encode("utf-8"), SEJF) == os.path.join(FOLDER, "отчёт 2026.pdf")


@pytest.mark.parametrize("evil, expected", [
    (b"../../evil.txt", "evil.txt"),
    (b"..\\..\\Windows\\System32\\evil.dll", "evil.dll"),
    (b"C:\\Windows\\evil.dll", "evil.dll"),
    (b"C:evil.dll", "evil.dll"),
    (b"/etc/passwd", "passwd"),
    (b"\\\\server\\share\\x.txt", "x.txt"),
    (b"safe.txt:hidden", "hidden"),
    (b"a\x00b.txt", "ab.txt"),
])
def test_path_parts_and_drives_are_dropped(evil, expected):
    out = sejf.restore_path(FOLDER, evil, SEJF)
    assert out == os.path.join(FOLDER, expected)
    assert os.path.dirname(out) == FOLDER


@pytest.mark.parametrize("empty", [b"", b".", b"..", b"../", b"..\\..\\", b"\xff\xfe"])
def test_empty_or_dot_names_fall_back_to_the_sejf_name(empty):
    assert sejf.restore_path(FOLDER, empty, SEJF) == os.path.join(FOLDER, "report.pdf")


@pytest.mark.parametrize("device", [b"CON", b"nul.txt", b"COM1.log", b"lpt9"])
def test_windows_device_names_are_not_used(device):
    out = sejf.restore_path(FOLDER, device, SEJF)
    assert os.path.basename(out) == "_" + device.decode()


def test_roundtrip_name_goes_through_restore_path(monkeypatch):
    monkeypatch.setattr(sejf, "SCRYPT_N", 2 ** 10)
    blob = sejf.encrypt_bytes("pw", b"data", name=b"..\\..\\x.bin")
    name, data = sejf.decrypt_bytes("pw", blob)
    assert data == b"data"
    assert sejf.restore_path(FOLDER, name, SEJF) == os.path.join(FOLDER, "x.bin")
