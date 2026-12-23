import os
import pathlib
import py_compile
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent / "deploy"


def test_deploy_scripts_syntax(tmp_path):
    r_sh = subprocess.run(["sh", "-n", str(ROOT / "kur.sh")], capture_output=True, text=True)
    assert r_sh.returncode == 0, r_sh.stderr

    pyc = tmp_path / "nexguard-engel.pyc"
    py_compile.compile(str(ROOT / "nexguard-engel"), cfile=str(pyc), doraise=True)
    assert pyc.exists()


def test_systemd_units_have_required_sections():
    units = list(ROOT.glob("nexguard-*.*"))
    assert units
    for unit in units:
        txt = unit.read_text(encoding="utf-8")
        if unit.suffix == ".service":
            assert "[Unit]" in txt and "[Service]" in txt, unit.name
        elif unit.suffix == ".path":
            assert "[Unit]" in txt and "[Path]" in txt and "[Install]" in txt, unit.name
        elif unit.suffix == ".timer":
            assert "[Unit]" in txt and "[Timer]" in txt and "[Install]" in txt, unit.name


def _deploy_copy(tmp_path):
    target = tmp_path / "deploy"
    shutil.copytree(ROOT, target)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log = tmp_path / "commands.log"
    for name in ("install", "systemctl"):
        script = fake_bin / name
        script.write_text(f'#!/bin/sh\nprintf "%s %s\\n" "{name}" "$*" >> "{log}"\n', encoding="utf-8")
        script.chmod(0o755)
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"}
    return target, log, env


def test_deploy_script_help_and_dry_run_do_not_mutate(tmp_path):
    target, log, env = _deploy_copy(tmp_path)

    help_run = subprocess.run(["sh", "kur.sh", "--help"], cwd=target, env=env, capture_output=True, text=True)
    assert help_run.returncode == 0, help_run.stderr
    assert "Usage: kur.sh" in help_run.stdout
    assert "--dry-run" in help_run.stdout

    for flag in ("--dry-run", "--check", "-n"):
        run = subprocess.run(["sh", "kur.sh", flag], cwd=target, env=env, capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
        assert "dry-run: install -m 0755 -o root -g root nexguard-engel /usr/local/sbin/nexguard-engel" in run.stdout
        assert "dry-run: systemctl daemon-reload" in run.stdout
        assert "dry-run: systemctl enable --now" in run.stdout
        assert "Kuruldu." not in run.stdout

    assert not log.exists()


def test_deploy_script_dry_run_checks_required_files(tmp_path):
    target, log, env = _deploy_copy(tmp_path)
    (target / "nexguard-tcptuzak.service").unlink()

    run = subprocess.run(["sh", "kur.sh", "--dry-run"], cwd=target, env=env, capture_output=True, text=True)
    assert run.returncode == 1
    assert "missing required file: nexguard-tcptuzak.service" in run.stderr
    assert not log.exists()


def test_deploy_script_rejects_unknown_option(tmp_path):
    target, log, env = _deploy_copy(tmp_path)

    run = subprocess.run(["sh", "kur.sh", "--bogus"], cwd=target, env=env, capture_output=True, text=True)
    assert run.returncode == 2
    assert "unknown option: --bogus" in run.stderr
    assert not log.exists()
