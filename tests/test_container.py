"""Container limits and mount construction using recording runtimes."""
import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from launcher_fixture import ROOT, LauncherTestCase, make_fake_runtime


class LimitTests(LauncherTestCase):
    """Default limits, forwarded overrides and guard environment."""

    def launch(self, runtime, *options, guarded=True):
        self.log.write_text("")
        env = dict(self.env, PIDS_LIMIT="9999", DNS_SERVER="9.9.9.9")
        guard = ["--guard=" + str(ROOT / "build/opencode-guard")] if guarded else ["--no-guard"]
        result = subprocess.run(
            ["bash", str(ROOT / "opencode-sandbox"),
             f"--runtime={runtime}", *guard, *options],
            cwd=self.project, env=env, input="y\n", text=True,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        runs = [call for call in calls if call[:1] == ["run"]]
        self.assertEqual(len(runs), 1)
        return result, runs[0]

    def values(self, args, name):
        values = []
        for i, arg in enumerate(args):
            if arg == name:
                values.append(args[i + 1])
            elif arg.startswith(name + "="):
                values.append(arg[len(name) + 1:])
        return values

    def test_no_network_omits_conflicting_podman_default_dns(self):
        for option in ("--no-network", "--container-network=none"):
            with self.subTest(option=option):
                _, args = self.launch("podman", option)
                self.assertEqual(self.values(args, "--dns"), [])
        _, args = self.launch("docker", "--no-network")
        self.assertEqual(self.values(args, "--dns"), ["1.1.1.1"])
        _, args = self.launch("podman", "--no-network", "--container-dns=9.9.9.9")
        self.assertEqual(self.values(args, "--dns"), ["9.9.9.9"])

    def test_unguarded_launch_omits_guard_environment(self):
        _, args = self.launch("docker", guarded=False)
        guard_env = [value for value in self.values(args, "--env")
                     if value.startswith("OPENCODE_GUARD_")]
        self.assertEqual(guard_env, [])

    def test_fixed_defaults_ignore_ambient_resource_variables(self):
        for runtime in ("docker", "podman"):
            with self.subTest(runtime=runtime):
                result, args = self.launch(runtime)
                for option, expected in (("--pids-limit", "1024"), ("--dns", "1.1.1.1")):
                    self.assertEqual(self.values(args, option), [expected])
                self.assertEqual(self.values(args, "--cpus"), [])
                self.assertEqual(self.values(args, "--memory"), [])
                self.assertEqual(self.values(args, "--memory-swap"), [])
                guard_env = self.values(args, "--env")
                self.assertFalse(any(value.startswith("OPENCODE_GUARD_CPUS=") for value in guard_env))
                self.assertIn("1024 processes", result.stdout)

    def test_repeated_overrides_and_forwarded_container_options(self):
        for runtime in ("docker", "podman"):
            with self.subTest(runtime=runtime):
                result, args = self.launch(runtime, "--container-memory=512m",
                    "--container-memory=1.5GB", "--container-cpus=0.5",
                    "--container-pids-limit=256", "--container-label=a",
                    "--container-label=b", "--container-dns=8.8.8.8", "--container-dns=9.9.9.9")
                self.assertEqual(self.values(args, "--memory"), ["512m", "1.5GB"])
                self.assertEqual(self.values(args, "--memory-swap"), [])
                self.assertEqual(self.values(args, "--cpus")[-1], "0.5")
                self.assertEqual(self.values(args, "--pids-limit")[-1], "256")
                self.assertEqual(self.values(args, "--dns"), ["8.8.8.8", "9.9.9.9"])
                self.assertEqual(self.values(args, "--label"), ["a", "b"])
                self.assertNotIn("OPENCODE_GUARD_CPUS=0.5", self.values(args, "--env"))
                self.assertIn("256 processes", result.stdout)

    def test_explicit_memory_swap_and_guard_cpu_override(self):
        for runtime in ("docker", "podman"):
            with self.subTest(runtime=runtime):
                _, args = self.launch(runtime, "--container-memory=512m",
                    "--container-memory-swap=1g", "--container-cpus=0.5",
                    "--container-env=OPENCODE_GUARD_CPUS=4")
                self.assertEqual(self.values(args, "--memory"), ["512m"])
                self.assertEqual(self.values(args, "--memory-swap"), ["1g"])
                guard_env = [value for value in self.values(args, "--env")
                             if value.startswith("OPENCODE_GUARD_CPUS=")]
                self.assertEqual(guard_env, ["OPENCODE_GUARD_CPUS=4"])


class MountTests(unittest.TestCase):
    """Exact source paths and HOME construction."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="mounts-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = self.base / 'home ,"*\n'
        self.home.mkdir()
        self.project = self.base / 'project ,"*\n'
        self.project.mkdir()
        self.state = self.base / 'external state ,"*\n'
        self.state.mkdir()
        (self.project / ".opencode-sandbox").symlink_to(self.state)
        self.guard = self.base / 'guard ,"*\n'
        self.guard.write_text("#!/bin/sh\nexit 0\n")
        self.guard.chmod(0o755)
        binaries = self.base / "bin"
        binaries.mkdir()
        for runtime in ("docker", "podman"):
            make_fake_runtime(binaries, runtime)
        self.log = self.base / "calls.jsonl"
        self.env = dict(os.environ, HOME=str(self.home),
                        PATH=str(binaries) + os.pathsep + os.environ["PATH"],
                        TEST_RUNTIME_LOG=str(self.log))
        self.env.pop("BASH_ENV", None)

    def launch(self, runtime, *options, rootless=True):
        self.log.write_text("")
        env = dict(self.env, TEST_DOCKER_SECURITY_OPTIONS='["name=rootless"]' if rootless else "[]",
                   TEST_PODMAN_ROOTLESS=str(rootless).lower())
        result = subprocess.run(
            ["bash", str(ROOT / "opencode-sandbox"), f"--runtime={runtime}",
             "--guard=" + os.path.relpath(self.guard, self.project), *options],
            cwd=self.project, env=env, input="y\n", text=True,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        runs = [call for call in calls if call[:1] == ["run"]]
        self.assertEqual(len(runs), 1)
        return result, runs[0]

    def mounts(self, args):
        # Decode recorded CSV fields, without emulating runtime validation.
        return [next(csv.reader([args[i + 1]])) for i, arg in enumerate(args) if arg == "--mount"]

    def test_exact_sources_and_first_run_config(self):
        for runtime in ("docker", "podman"):
            with self.subTest(runtime=runtime):
                result, args = self.launch(runtime)
                mounts = self.mounts(args)
                for source, target in (
                    (self.project, "/workspace"),
                    (self.state, "/root/.local/share/opencode"),
                    (self.home / ".config/opencode", "/root/.config/opencode"),
                    (self.guard, "/opt/opencode-sandbox/guard"),
                ):
                    mount = next(fields for fields in mounts if "dst=" + target in fields)
                    self.assertIn("src=" + str(source), mount)
                    self.assertNotIn("", mount)
                self.assertTrue((self.home / ".config/opencode").is_dir())
                self.assertEqual((self.home / ".config/opencode/.gitignore").read_text(),
                                 "node_modules\npackage.json\npackage-lock.json\nbun.lock\n.gitignore")
                self.assertIn(str(self.state), result.stdout)
                self.assertTrue(any("dst=/workspace/.opencode-sandbox" in fields for fields in mounts))

    def test_existing_config_gitignore_is_preserved(self):
        config = self.home / ".config/opencode"
        config.mkdir(parents=True)
        ignore = config / ".gitignore"
        ignore.write_text("custom-rule\n")
        self.launch("docker")
        self.assertEqual(ignore.read_text(), "custom-rule\n")

    def test_podman_proc_masks_only_apply_without_guard(self):
        for guarded in (True, False):
            with self.subTest(guarded=guarded):
                _, args = self.launch("podman", *([] if guarded else ["--no-guard"]))
                masks = [args[i + 1] for i, arg in enumerate(args)
                         if arg == "--security-opt" and args[i + 1].startswith("mask=")]
                self.assertEqual("--security-opt" in args, True)
                self.assertIn("mask=/proc/cmdline", masks)
                self.assertEqual("mask=/proc/cpuinfo" in masks, not guarded)
                self.assertEqual("mask=/proc/meminfo" in masks, not guarded)

    def test_config_mode_and_summary_agree(self):
        for runtime in ("docker", "podman"):
            for editable in (False, True):
                with self.subTest(runtime=runtime, editable=editable):
                    result, args = self.launch(runtime, *(["--edit-config"] if editable else []))
                    mount = next(fields for fields in self.mounts(args) if "dst=/root/.config/opencode" in fields)
                    self.assertEqual("readonly" in mount, not editable)
                    self.assertNotIn("", mount)
                    self.assertIn("Edit config:ON" if editable else "Edit config:OFF", result.stdout)

    def test_home_options_for_both_user_mappings(self):
        for runtime in ("docker", "podman"):
            for rootless in (False, True):
                with self.subTest(runtime=runtime, rootless=rootless):
                    _, args = self.launch(runtime, rootless=rootless)
                    mounts = self.mounts(args)
                    # A rootful uid cannot traverse the image's mode 700 /root, so
                    # it needs a writable tmpfs there. Rootless is uid 0 already and
                    # must keep the image's own HOME contents.
                    homes = [fields for fields in mounts if "tmpfs-mode=1777" in fields]
                    if rootless:
                        self.assertEqual(homes, [])
                    else:
                        self.assertEqual(len(homes), 1)
                        self.assertIn("dst=/root", homes[0])
                    self.assertEqual("--user" in args, not rootless)
                    self.assertEqual("XDG_STATE_HOME=/root/.state" in args, not rootless)
