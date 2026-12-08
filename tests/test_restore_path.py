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
    (b"safe.txt:hidden", "safe.txt_hidden"),
    (b"a\x00b.txt", "ab.txt"),
])
def test_path_parts_and_drives_are_dropped(evil, expected):
    out = sejf.restore_path(FOLDER, evil, SEJF)
    assert out == os.path.join(FOLDER, expected)
    assert os.path.dirname(out) == FOLDER


@pytest.mark.parametrize("empty", [b"", b".", b"..", b"...", b". .", b".. .", b"../", b"..\\..\\", b"\xff\xfe", b"  "])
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


@pytest.mark.parametrize("raw, expected", [
    (b"a<b>c|d?e*f.txt", "a_b_c_d_e_f.txt"),
    (b'quote".txt', "quote_.txt"),
    (b"line\nbreak.txt", "line_break.txt"),
    (b"trailing dot.", "trailing dot"),
    (b"trailing space.txt  ", "trailing space.txt"),
    (b"AUX.", "_AUX"),
    (b"CON .txt", "_CON .txt"),
])
def test_names_windows_cannot_create_are_cleaned(raw, expected):
    assert sejf.restore_path(FOLDER, raw, SEJF) == os.path.join(FOLDER, expected)


def test_long_names_are_cut_and_keep_the_extension():
    full = sejf.restore_path(FOLDER, b"x" * 300 + b".pdf", SEJF)
    out = os.path.basename(full)
    assert out.endswith(".pdf") and 32 <= len(out) <= 200
    assert len(os.path.abspath(full)) <= 236          # room for "_расшифровано_N" under Windows' 259


def test_every_cleaned_name_can_really_be_written(tmp_path):
    names = [b"...", b". .", b"a<b>.txt", b"AUX.", b"CON .txt", b"x" * 300, b"COM1", b"trailing.", b"ok.txt",
             b"..\\..\\x.bin", b"C:evil", b"safe.txt:stream", "отчёт 2026.pdf".encode("utf-8")]
    sejf_file = str(tmp_path / "report.pdf.sejf")
    for raw in names:
        out = sejf.free_path(sejf.restore_path(str(tmp_path), raw, sejf_file))
        assert os.path.dirname(out) == str(tmp_path), raw
        with open(out, "wb") as fh:
            fh.write(b"data")
        assert os.path.isfile(out), raw


def test_free_path_never_overwrites(tmp_path):
    first = str(tmp_path / "a.txt")
    seen = set()
    for _ in range(4):
        p = sejf.free_path(first)
        assert p not in seen and not os.path.exists(p)
        seen.add(p)
        open(p, "wb").close()
    assert {os.path.basename(p) for p in seen} == {"a.txt", "a_расшифровано.txt", "a_расшифровано_2.txt", "a_расшифровано_3.txt"}


def test_write_new_never_overwrites_and_counts_up(tmp_path):
    first = str(tmp_path / "a.txt")
    written = [sejf.write_new(first, b"%d" % i) for i in range(3)]
    assert [os.path.basename(p) for p in written] == ["a.txt", "a_расшифровано.txt", "a_расшифровано_2.txt"]
    assert [open(p, "rb").read() for p in written] == [b"0", b"1", b"2"]


def test_write_new_does_not_write_through_a_dangling_link(tmp_path):
    target = tmp_path / "elsewhere.txt"
    link = tmp_path / "a.txt"
    try:
        os.symlink(str(target), str(link))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    out = sejf.write_new(str(link), b"data")
    assert os.path.basename(out) == "a_расшифровано.txt"
    assert not target.exists()
