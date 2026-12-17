"""Native-kernel guard regression tests (no container runtime needed).

Each test runs a snippet under build/opencode-guard on this host's kernel
using synthetic temporary files only — never host secrets. Docker-based
integration is a separate concern; these pin the supervisor's mechanism:
deny system-file content (including alias bypasses), keep normal I/O working,
and spoof uname.
"""
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "build/opencode-guard"


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="opencode-guard-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def guarded(self, code, *args, timeout=30, env_extra=None, placeholder=True, preexec_fn=None):
        binary_dir = self.base / "bin"
        binary_dir.mkdir(exist_ok=True)
        opencode = binary_dir / "opencode"
        opencode.write_text(
            f"#!{sys.executable}\n"
            + code
        )
        opencode.chmod(0o755)
        env = os.environ.copy()
        env.pop("OPENCODE_GUARD_CPUS", None)
        if env_extra:
            env.update(env_extra)
        env["PATH"] = f"{binary_dir}:{env['PATH']}"
        return subprocess.run(["/opt/opencode-sandbox/guard", *(["opencode"] if placeholder else []), *map(str, args)],
                              executable=str(GUARD), cwd=self.base, env=env,
                              text=True, capture_output=True, timeout=timeout, preexec_fn=preexec_fn)

    def test_arguments_preserve_boundaries(self):
        result = self.guarded("import sys\nassert sys.argv[1:] == ['space value', '', 'a=b', '--flag']\n",
                              "space value", "", "a=b", "--flag")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_placeholder_is_rejected(self):
        result = self.guarded("raise AssertionError('workload started')", placeholder=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing command placeholder", result.stderr)

    def test_signals_are_forwarded(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGWINCH):
            with self.subTest(signal=sig):
                result = self.guarded(f"""
import os, signal, time
def received(sig, frame):
    print(sig, flush=True)
    raise SystemExit(23)
signal.signal({int(sig)}, received)
os.kill(os.getppid(), {int(sig)})
while True:
    time.sleep(1)
""", timeout=5)
                self.assertEqual(result.returncode, 23, result.stderr)
                self.assertEqual(result.stdout.strip(), str(int(sig)))

    def test_direct_invocation_is_rejected(self):
        result = subprocess.run(
            [str(GUARD), "opencode"], text=True, capture_output=True, timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("run through opencode-sandbox", result.stderr)

    def test_host_metadata_and_aliases_denied(self):
        (self.base / "alias").symlink_to("/proc/cmdline")
        (self.base / "exe-alias").symlink_to("/proc/self/exe")
        (self.base / "net-alias").symlink_to("/sys/class/net")
        paths = ["/proc/cmdline", "/proc//cmdline", "/proc/./cmdline",
                 "/proc/partitions",
                 "/proc/diskstats", "/proc/modules", "/proc/version",
                 "/proc/loadavg",
                 "/proc/sys/kernel/random/boot_id", "/proc/self/mountinfo",
                 "/proc/self/mounts", "/proc/1/mountinfo",
                 "/proc/1/status", "/proc/1/maps", "/proc/1/environ",
                 "/proc/self/auxv", "/proc/self/wchan",
                 "/proc/thread-self/mountinfo", "/proc/mounts",
                 "/proc/self/root/proc/cmdline", str(self.base / "alias"),
                 str(self.base / "exe-alias"),
                 "/sys/class/net", "/sys/fs/cgroup",
                 "/sys/devices/virtual/net", str(self.base / "net-alias"),
                 "/sys/kernel/kexec_loaded", "/sys/power/state"]
        result = self.guarded('''import os, sys
for path in sys.argv[1:]:
    assert os.stat(path).st_mode, path
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as e:
        assert e.errno in (13, 1, 2, 40), (path, e)
    else:
        os.close(fd)
        raise AssertionError("metadata opened: " + path)
''', *paths)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_uptime_and_sysinfo_are_synthetic(self):
        result = self.guarded('''import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
buf = ctypes.create_string_buffer(128)
assert libc.sysinfo(buf) == 0
sys_uptime = ctypes.c_long.from_buffer(buf).value
fields = open('/proc/uptime').read().split()
assert len(fields) == 2, fields
proc_uptime = float(fields[0])
idle = float(fields[1])
assert abs(sys_uptime - proc_uptime) <= 2, (sys_uptime, proc_uptime)
count = len(os.sched_getaffinity(0))
assert abs(idle - proc_uptime * count) <= count * 2, (idle, proc_uptime, count)
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_stat_is_synthetic(self):
        result = self.guarded('''import os, time
lines = open('/proc/stat').read().splitlines()
count = len(os.sched_getaffinity(0))
cpu = [line for line in lines if line.startswith('cpu')]
assert len(cpu) == count + 1, cpu
for i in range(count):
    assert cpu[i + 1].split()[0] == 'cpu%d' % i, cpu[i + 1]
for line in cpu:
    assert len(line.split()) == 11, line
agg = list(map(int, cpu[0].split()[1:]))
assert agg[:3] == [0, 0, 0], agg
assert agg[3] == sum(int(line.split()[4]) for line in cpu[1:]), agg
fields = {line.split()[0]: line.split()[1:] for line in lines if not line.startswith('cpu')}
assert fields['intr'] == ['0'], fields
assert fields['ctxt'] == ['0'], fields
assert fields['processes'] == ['0'], fields
assert fields['procs_running'] == ['1'], fields
assert fields['procs_blocked'] == ['0'], fields
assert fields['softirq'] == ['0'] * 11, fields
uptime = float(open('/proc/uptime').read().split()[0])
assert abs(int(fields['btime'][0]) - (time.time() - uptime)) <= 2, fields['btime']
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_process_stat_is_synthetic(self):
        result = self.guarded('''import os
data = open('/proc/self/stat').read()
close = data.rfind(')')
assert close > 0, data
fields = data[close + 1:].split()
assert len(fields) >= 50, fields
starttime = int(fields[22 - 3])
processor = int(fields[39 - 3])
uptime = float(open('/proc/uptime').read().split()[0])
assert 0 <= starttime <= uptime * 100 + 100, (starttime, uptime)
assert processor == 0, processor
for field in (29, 30, 35):
    assert fields[field - 3] == '0', (field, fields[field - 3])
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_process_records_are_readable_for_guarded_tree(self):
        result = self.guarded('''import os, subprocess, sys
for path in ('/proc/self/stat', '/proc/%d/stat' % os.getpid(),
             '/proc/self/statm', '/proc/stat', '/proc/meminfo', '/proc/uptime'):
    assert open(path).read(), path
assert open('/proc/self/cmdline', 'rb').read()
child = "import os; p='/proc/%d/stat'; assert open(p).read()" % os.getpid()
subprocess.run([sys.executable, '-c', child], check=True)
try:
    open('/proc/%d/stat' % os.getppid())
except PermissionError:
    pass
else:
    raise AssertionError('supervisor metadata exposed')
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_guarded_process_environments_are_readable(self):
        result = self.guarded('''import os, subprocess, sys
marker = b'REA_TEST_OWNER=guarded-session'
assert marker in open('/proc/self/environ', 'rb').read().split(b'\\x00')
child = subprocess.Popen([sys.executable, '-c',
                          'import time; print("ready", flush=True); time.sleep(30)'],
                         stdout=subprocess.PIPE)
try:
    assert child.stdout.readline() == b'ready\\n'
    assert marker in open('/proc/%d/environ' % child.pid, 'rb').read().split(b'\\x00')
    try:
        open('/proc/%d/environ' % os.getppid(), 'rb')
    except PermissionError:
        pass
    else:
        raise AssertionError('supervisor environment exposed')
finally:
    child.terminate()
    child.wait()
    child.stdout.close()
''', env_extra={'REA_TEST_OWNER': 'guarded-session'})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_resolv_conf_is_synthetic_and_sealed(self):
        (self.base / 'resolv-alias').symlink_to('/etc/resolv.conf')
        result = self.guarded('''import os
for path in ('/etc/resolv.conf', 'resolv-alias'):
    with open(path) as f:
        assert f.read() == 'nameserver 9.9.9.9\\nnameserver 8.8.8.8\\n', path
        try:
            os.write(f.fileno(), b'changed')
        except OSError:
            pass
        else:
            raise AssertionError('synthetic file writable')
''', env_extra={"OPENCODE_GUARD_DNS": "nameserver 9.9.9.9\nnameserver 8.8.8.8\n"})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_placeholder_program_is_executed(self):
        env = os.environ.copy()
        env.pop("OPENCODE_GUARD_CPUS", None)
        result = subprocess.run(
            ["/opt/opencode-sandbox/guard", "sh", "-c", "printf prelaunch-ok"],
            executable=str(GUARD), cwd=self.base, env=env,
            text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "prelaunch-ok")

    def test_file_policy_when_direct_memory_reads_are_denied(self):
        def deny_memory_reads():
            import ctypes
            class Filter(ctypes.Structure):
                _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte),
                            ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint)]
            class Program(ctypes.Structure):
                _fields_ = [('length', ctypes.c_ushort), ('filter', ctypes.POINTER(Filter))]
            syscall = 310 if os.uname().machine == 'x86_64' else 270
            rules = (Filter * 4)(Filter(0x20, 0, 0, 0), Filter(0x15, 0, 1, syscall),
                                 Filter(0x06, 0, 0, 0x50001), Filter(0x06, 0, 0, 0x7fff0000))
            program = Program(4, rules)
            libc = ctypes.CDLL(None)
            assert libc.prctl(38, 1, 0, 0, 0) == 0
            assert libc.prctl(22, 2, ctypes.byref(program), 0, 0) == 0
        result = self.guarded('''import os
with open('ordinary-file', 'w') as f:
    f.write('allowed')
assert open('ordinary-file').read() == 'allowed'
os.symlink('/proc/cmdline', 'blocked-alias')
for path in ('/proc/cmdline', 'blocked-alias'):
    try:
        open(path)
    except PermissionError:
        pass
    else:
        raise AssertionError('protected file exposed: ' + path)
''', preexec_fn=deny_memory_reads)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_process_memory_statistics_are_readable(self):
        result = self.guarded('''import os
os.symlink('/proc/%d/statm' % os.getpid(), 'statm-alias')
for path in ('/proc/self/statm', 'statm-alias'):
    fields = list(map(int, open(path).read().split()))
    assert len(fields) == 7 and all(n >= 0 for n in fields), fields
try:
    open('/proc/%d/statm' % os.getppid())
except PermissionError:
    pass
else:
    raise AssertionError('supervisor memory statistics exposed')
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_open_arguments_on_protected_pages(self):
        result = self.guarded('''import ctypes, errno, mmap, os
libc = ctypes.CDLL(None, use_errno=True)
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.open.argtypes = [ctypes.c_void_p, ctypes.c_int]
page = mmap.mmap(-1, mmap.PAGESIZE)
address = ctypes.addressof(ctypes.c_char.from_buffer(page))
page[:10] = b'/dev/null\\0'
assert libc.mprotect(address, mmap.PAGESIZE, 0) == 0
try:
    fd = libc.open(address, os.O_RDONLY)
    assert fd >= 0, ctypes.get_errno()
    os.close(fd)
    assert libc.open(1, os.O_RDONLY) == -1
    assert ctypes.get_errno() == errno.EFAULT
finally:
    assert libc.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_sysfs_readlink_and_fd_aliases_denied(self):
        (self.base / 'sys-alias').symlink_to('/sys/class/net')
        (self.base / 'plain-link').symlink_to('plain-target')
        result = self.guarded('''import os
assert os.readlink('plain-link') == 'plain-target'
assert os.readlink('/proc/self') == str(os.getpid())
assert os.readlink('/proc/self/cwd') == os.getcwd()
open('regular-file', 'w').close()
try:
    os.readlink('regular-file')
except OSError as e:
    assert e.errno == 22, e
else:
    raise AssertionError('readlink accepted a regular file')
for path in ['/sys/class/net/lo', 'sys-alias/lo']:
    try:
        os.readlink(path)
    except OSError as e:
        assert e.errno in (1, 2, 13), e
    else:
        raise AssertionError('sysfs link leaked: ' + path)
if os.path.lexists('/sys/class/net/lo'):
    fd = os.open('/sys/class/net/lo', os.O_PATH | os.O_NOFOLLOW)
    try:
        os.readlink('', dir_fd=fd)
    except PermissionError:
        pass
    else:
        raise AssertionError('O_PATH link bypass')
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_relative_and_dirfd_opens_denied(self):
        (self.base / "alias").symlink_to("/proc/cmdline")
        result = self.guarded('''import os
directory = os.open(os.getcwd(), os.O_RDONLY | os.O_DIRECTORY)
os.chdir('/proc')
try:
    open('cmdline')
except PermissionError:
    pass
else:
    raise AssertionError('relative bypass')
try:
    os.open('alias', os.O_RDONLY, dir_fd=directory)
except PermissionError:
    pass
else:
    raise AssertionError('directory descriptor bypass')
finally:
    os.close(directory)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_normal_io_and_children_work_with_proc_sys_blocked(self):
        result = self.guarded('''import errno, os, subprocess, sys
with open('state', 'w') as f: f.write('persistent')
assert open('state').read() == 'persistent'
for path in ('/proc/self/status',
             '/proc/net/tcp', '/sys', '/sys/class/net', '/sys/fs/cgroup'):
    try:
        open(path)
    except OSError as e:
        assert e.errno in (errno.EACCES, errno.EPERM, errno.ENOENT, errno.ELOOP), (path, e)
    else:
        raise AssertionError('proc/sys path opened: ' + path)
child_code = "import os\\nwith open('child-state', 'w') as f: f.write('child ok')\\n"
open('child.py', 'w').write(child_code)
subprocess.run([sys.executable, '-B', 'child.py'], check=True)
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.base / "state").read_text(), "persistent")
        self.assertEqual((self.base / "child-state").read_text(), "child ok")

    def test_orphaned_descendants_are_adopted(self):
        result = self.guarded('''import os
result_r, result_w = os.pipe()
go_r, go_w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(result_r)
    os.close(go_w)
    if os.fork() == 0:
        os.read(go_r, 1)
        try:
            ok = bool(open('/proc/self/environ', 'rb').read(1))
        except OSError:
            ok = False
        os.write(result_w, b'1' if ok else b'0')
        os._exit(0)
    os._exit(0)
os.close(result_w)
os.close(go_r)
os.waitpid(pid, 0)
os.write(go_w, b'x')
os.close(go_w)
raise SystemExit(0 if os.read(result_r, 1) == b'1' else 1)
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_uname_is_synthetic(self):
        result = self.guarded('''import os
u = os.uname()
assert u.nodename == 'opencode', u
assert u.release == '6.1.0-sandbox', u
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_open_flags_umask_and_directory_descriptors(self):
        result = self.guarded('''import fcntl, os, stat
os.mkdir('sub')
directory = os.open('sub', os.O_RDONLY | os.O_DIRECTORY)
os.umask(0o077)
fd = os.open('private', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666, dir_fd=directory)
os.write(fd, b'hello')
os.close(fd)
assert stat.S_IMODE(os.stat('sub/private').st_mode) == 0o600
try:
    os.open('private', os.O_WRONLY | os.O_CREAT | os.O_EXCL, dir_fd=directory)
except FileExistsError:
    pass
else:
    raise AssertionError('O_EXCL lost')
os.symlink('private', 'sub/link')
try:
    os.open('link', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
except OSError:
    pass
else:
    raise AssertionError('O_NOFOLLOW lost')
fd = os.open('private', os.O_RDONLY | os.O_NONBLOCK, dir_fd=directory)
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
os.close(fd)
fd = os.open('private', os.O_RDONLY, dir_fd=directory)
assert not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
os.close(fd)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_proc_fd_magic_link_is_not_followed(self):
        result = self.guarded('''import errno, os
fd = os.open('regular-file', os.O_CREAT | os.O_RDWR, 0o600)
try:
    os.write(fd, b'allowed filesystem target')
    for path in (f'/proc/{os.getpid()}/fd/{fd}', f'/proc/self/fd/{fd}',
                 f'/proc/thread-self/fd/{fd}', f'/dev/fd/{fd}'):
        try:
            os.open(path, os.O_RDONLY)
        except OSError as e:
            # Self shortcuts resolve in the broker, where this fd may not exist.
            allowed = (errno.ELOOP, errno.EACCES)
            if path != f'/proc/{os.getpid()}/fd/{fd}':
                allowed += (errno.ENOENT,)
            assert e.errno in allowed, (path, e)
        else:
            raise AssertionError('proc fd magic link was followed: ' + path)
finally:
    os.close(fd)
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fifo_opens_follow_normal_semantics(self):
        result = self.guarded('''import errno, os
os.mkfifo('pipe')
fd = os.open('pipe', os.O_RDONLY | os.O_NONBLOCK)
os.close(fd)
try:
    os.open('pipe', os.O_WRONLY | os.O_NONBLOCK)
except OSError as e:
    assert e.errno == errno.ENXIO, e
else:
    raise AssertionError('FIFO write-only opened without a reader')
with open('normal', 'w') as f:
    f.write('still responsive')
assert open('normal').read() == 'still responsive'
''', timeout=8)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_openat2_resolve_flags_and_cloexec_are_preserved(self):
        result = self.guarded('''import ctypes, errno, os
class OpenHow(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64),
                ('resolve', ctypes.c_uint64)]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
os.mkdir('sub')
directory = os.open('sub', os.O_RDONLY | os.O_DIRECTORY)
how = OpenHow(os.O_CREAT | os.O_WRONLY | os.O_CLOEXEC, 0o600, 0x08)
fd = libc.syscall(437, directory, b'created', ctypes.byref(how), ctypes.sizeof(how))
assert fd >= 0, OSError(ctypes.get_errno(), 'openat2 create failed')
assert not os.get_inheritable(fd)
os.write(fd, b'created safely')
os.close(fd)
how.flags = os.O_RDONLY
how.mode = 0
fd = libc.syscall(437, directory, b'../outside', ctypes.byref(how), ctypes.sizeof(how))
assert fd == -1 and ctypes.get_errno() == errno.EXDEV, ctypes.get_errno()
os.close(directory)
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_openat2_in_root_uses_caller_directory(self):
        result = self.guarded('''import ctypes, errno, os
class OpenHow(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64),
                ('resolve', ctypes.c_uint64)]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
os.mkdir('root')
open('root/content', 'w').write('rooted')
os.symlink('/content', 'root/link')
directory = os.open('root', os.O_PATH | os.O_DIRECTORY)
how = OpenHow(os.O_RDONLY | os.O_CLOEXEC, 0, 0x10) # RESOLVE_IN_ROOT
def opened(base, path):
    return libc.syscall(437, base, path, ctypes.byref(how), ctypes.sizeof(how))
for path in (b'content', b'/content', b'../content', b'/../content', b'/link'):
    fd = opened(directory, path)
    assert fd >= 0, (path, ctypes.get_errno())
    assert os.read(fd, 32) == b'rooted'
    assert not os.get_inheritable(fd)
    os.close(fd)
assert opened(-1, b'/content') == -1 and ctypes.get_errno() == errno.EBADF
os.chdir('root')
fd = opened(-100, b'/content') # AT_FDCWD must use the caller's cwd
assert fd >= 0, ctypes.get_errno()
assert os.read(fd, 32) == b'rooted'
os.close(fd)
proc = os.open('/proc', os.O_PATH | os.O_DIRECTORY)
assert opened(proc, b'/cmdline') == -1 and ctypes.get_errno() == errno.EACCES
os.close(proc)
os.close(directory)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_opath_handles_allow_metadata_but_not_content(self):
        result = self.guarded('''import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
open('normal', 'w').write('unchanged')
paths = ('normal', '/proc/cmdline', '/sys', '/sys/fs/cgroup')
for path in paths:
    flags = os.O_PATH | os.O_CLOEXEC | os.O_RDWR | os.O_TRUNC
    # Exercise both legacy open (x86-64 only) and openat, without libc wrappers.
    calls = [(257 if os.uname().machine == 'x86_64' else 56,
              -100, os.fsencode(path), flags, 0)]
    if os.uname().machine == 'x86_64':
        calls.append((2, os.fsencode(path), flags, 0))
    for args in calls:
        fd = libc.syscall(*args)
        assert fd >= 0, (path, ctypes.get_errno())
        assert os.fstat(fd) == os.stat(path)
        assert not os.get_inheritable(fd)
        for operation in (lambda: os.read(fd, 1), lambda: os.write(fd, b'x')):
            try:
                operation()
            except OSError as e:
                assert e.errno == errno.EBADF, e
            else:
                raise AssertionError('O_PATH content access')
        os.close(fd)
assert open('normal').read() == 'unchanged'
for path, child in (('/proc', 'cmdline'), ('/sys', 'kernel'), ('/sys/fs/cgroup', '.')):
    directory = os.open(path, os.O_PATH | os.O_DIRECTORY)
    os.symlink(path, 'alias')
    for name, base in ((child, directory), ('alias/' + child, None),
                       (f'/proc/{os.getpid()}/fd/{directory}/' + child, None)):
        try:
            os.open(name, os.O_RDONLY, dir_fd=base)
        except OSError as e:
            assert e.errno in (errno.EACCES, errno.ELOOP), (name, e)
        else:
            raise AssertionError('O_PATH directory content bypass: ' + name)
    os.unlink('alias')
    os.close(directory)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_truncation_only_applies_to_regular_files(self):
        result = self.guarded('''import os, subprocess
fd = os.open('/dev/null', os.O_WRONLY | os.O_TRUNC)
os.write(fd, b'discarded')
os.close(fd)
subprocess.run(['sh', '-c', 'echo discarded >/dev/null'], check=True)
with open('regular', 'w') as f:
    f.write('content')
fd = os.open('regular', os.O_WRONLY | os.O_TRUNC)
assert os.fstat(fd).st_size == 0
os.close(fd)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_openat2_opath_reports_enosys_for_fallback(self):
        result = self.guarded('''import ctypes, errno, os
class OpenHow(ctypes.Structure):
    _fields_ = [('flags', ctypes.c_uint64), ('mode', ctypes.c_uint64),
                ('resolve', ctypes.c_uint64)]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
how = OpenHow(os.O_PATH | os.O_CLOEXEC, 0, 0)
for path in (b'.', b'/proc/cmdline'):
    fd = libc.syscall(437, -100, path, ctypes.byref(how), ctypes.sizeof(how))
    assert fd == -1 and ctypes.get_errno() == errno.ENOSYS, ctypes.get_errno()
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    assert os.fstat(fd)
    os.close(fd)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_later_seccomp_filter_is_denied(self):
        result = self.guarded('''import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(22, 2, 0, 0, 0) == -1
assert ctypes.get_errno() == errno.EPERM
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_i386_tls_setup_is_allowed(self):
        if os.uname().machine != "x86_64":
            self.skipTest("i386 ABI is x86-64 only")
        source = self.base / "i386-tls.c"
        source.write_text('''\
static unsigned desc[4] = {0xffffffffu, 0, 0xfffffu, 0x51u};
static int call(int nr, unsigned a, unsigned b, unsigned c) {
    int ret;
    __asm__ volatile("int $0x80" : "=a"(ret)
                     : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory");
    return ret;
}
__attribute__((noreturn)) void _start(void) {
    int tls = call(243, (unsigned)(unsigned long)desc, 0, 0);
    int pid = call(20, 0, 0, 0);
    if (tls == 0 && pid == -38)
        __asm__ volatile("int3");
    __asm__ volatile("ud2");
    __builtin_unreachable();
}
''')
        binary_dir = self.base / "bin"
        binary_dir.mkdir()
        binary = binary_dir / "opencode"
        build = subprocess.run(
            ["cc", "-m32", "-nostdlib", "-static", "-fno-pic", "-no-pie",
             "-fno-stack-protector", "-o", str(binary), str(source)],
            text=True, capture_output=True,
        )
        if build.returncode:
            self.skipTest("cannot build i386 test binary: " + build.stderr)
        env = os.environ.copy()
        env.pop("OPENCODE_GUARD_CPUS", None)
        env["PATH"] = f"{binary_dir}:{env['PATH']}"
        result = subprocess.run(
            ["/opt/opencode-sandbox/guard", "opencode"],
            executable=str(GUARD), cwd=self.base, env=env,
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 128 + signal.SIGTRAP,
                         result.stdout + result.stderr)

    def test_exit_status_propagates(self):
        for code in (0, 7):
            result = self.guarded("import sys; sys.exit(int(sys.argv[1]))", code,
                                  timeout=15)
            self.assertEqual(result.returncode, code, result.stderr)

    def test_affinity_is_synthetic(self):
        result = self.guarded('''import os, sys
assert os.sched_getaffinity(0) == set(range(int(sys.argv[1])))
try:
    os.sched_getaffinity(999999)
except ProcessLookupError:
    pass
else:
    raise AssertionError('invalid pid accepted')
try:
    os.sched_getaffinity(os.getppid())
except PermissionError:
    pass
else:
    raise AssertionError('supervisor pid accepted')
''', len(os.sched_getaffinity(0)))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_affinity_respects_optional_cpu_limit(self):
        available = len(os.sched_getaffinity(0))
        for limit, expected in (("0.5", 1), ("1.5", 2), ("0", available),
                                ("100000", available)):
            with self.subTest(limit=limit):
                result = self.guarded('''import os, sys
expected = int(sys.argv[1])
assert os.sched_getaffinity(0) == set(range(expected))
assert open('/proc/cpuinfo').read().count('processor') == expected
''', min(expected, available), env_extra={"OPENCODE_GUARD_CPUS": limit})
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_cpuinfo_is_synthetic_through_aliases(self):
        (self.base / 'cpu-alias').symlink_to('/proc/cpuinfo')
        result = self.guarded('''import os
expected = None
for path in ('/proc/cpuinfo', '/proc//./cpuinfo', 'cpu-alias'):
    content = open(path).read()
    assert 'Sandbox CPU' in content, content
    assert content.count('processor') == len(os.sched_getaffinity(0)), content
    if expected is not None:
        assert content == expected
    expected = content
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_own_proc_directory_and_executable_hashing(self):
        result = self.guarded('''import errno, hashlib, os
root = os.open('/proc/self', os.O_RDONLY | os.O_DIRECTORY)
assert 'exe' in os.listdir(root)
image = os.open('exe', os.O_RDONLY | os.O_CLOEXEC, dir_fd=root)
with os.fdopen(image, 'rb') as f:
    actual = hashlib.sha256(f.read()).digest()
with open(os.readlink('/proc/self/exe'), 'rb') as f:
    assert actual == hashlib.sha256(f.read()).digest()
with open('/proc/self/exe', 'rb') as f:
    assert actual == hashlib.sha256(f.read()).digest()
for path in ('status', 'mountinfo', 'auxv', 'uid_map'):
    try:
        os.open(path, os.O_RDONLY, dir_fd=root)
    except PermissionError:
        pass
    else:
        raise AssertionError('sensitive proc file opened: ' + path)
for path in ('root/etc/passwd', 'cwd', 'fd/0'):
    try:
        os.open(path, os.O_RDONLY, dir_fd=root)
    except OSError as e:
        assert e.errno in (errno.ELOOP, errno.EACCES, errno.ENOENT), e
    else:
        raise AssertionError('proc magic link opened: ' + path)
os.close(root)
''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_concurrent_file_opens(self):
        result = self.guarded('''import concurrent.futures
def worker(i):
    for _ in range(50):
        assert open('/etc/os-release').read()
        try:
            open('/proc/cmdline')
        except PermissionError:
            pass
        else:
            raise AssertionError('leak')
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    list(pool.map(worker, range(8)))
''', timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_sqlite_wal_persistence(self):
        result = self.guarded('''import sqlite3
for i in range(2):
    db = sqlite3.connect('sessions.db')
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('CREATE TABLE IF NOT EXISTS sessions (id INTEGER)')
    db.execute('INSERT INTO sessions VALUES (?)', (i,))
    db.commit()
    assert db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == i + 1
    db.close()
''')
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
