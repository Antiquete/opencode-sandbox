# OPENCODE SANDBOX

[![CI](https://github.com/Antiquete/opencode-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Antiquete/opencode-sandbox/actions/workflows/ci.yml)

<p align="center">
  <img src="icon.svg" alt="OpenCode Sandbox" width="128">
</p>

Worried about letting an agentic AI run rampant on your system, wreak havoc,
or steal your files? Worry not! The opencode-sandbox is here!

Let any agentic AI run wild, do anything, install packages, mess with the system, anything, everything. Whatever it does stays inside the sandbox.

All containers share config. No need to redo preferences, agents, skills, mcps, anything!

Session remains preserved, start where you left off. Only the container resets, not opencode data.

## REQUIREMENTS

- **Docker/Podman:** Main container runtime
- **Bash:** Launcher shell
- **gVisor (optional):** Kernel separation (`runsc` registered with Docker)

#### Development Tools

- **cc:** Compile the seccomp guard
- **make:** Build the seccomp guard
- **python3:** Tests

## INSTALL

#### Arch AUR

```sh
# Source build
yay -S opencode-sandbox-git
# Prebuilt package
yay -S opencode-sandbox-bin
```

#### Packages

```sh
# Debian/Ubuntu
sudo apt install ./opencode-sandbox_*_amd64.deb
# Fedora
sudo dnf install ./opencode-sandbox-*.rpm
# Arch
sudo pacman -U ./opencode-sandbox-*-x86_64.pkg.tar.zst
# Gentoo
sudo emerge opencode-sandbox
```

#### Manual

```sh
tar -xzf opencode-sandbox-*.tar.gz
cd opencode-sandbox-*/
mkdir -p ~/.local/bin/build
cp opencode-sandbox opencode-project-init ~/.local/bin/
cp build/opencode-guard ~/.local/bin/build/
```

- **Guard lookup:** `build/opencode-guard` beside the launcher, then `/usr/lib/opencode-sandbox/guard`
- **Custom guard:** `--guard=PATH`

## USAGE

```sh
cd ~/code/myproject
opencode-project-init
opencode-sandbox
opencode-sandbox --opencode-model=some-model
```

- **Terminal:** Interactive session required

#### Options

| Option | Effect |
| --- | --- |
| `-v1` | Use the `latest` tag (v1) |
| (default) | Use the newest published v2 image<br>↳ Falls back to `latest` if the registry cannot be reached<br>↳ With `--no-pull`: newest cached v2 image instead |
| `--edit-config` | Allow writes to shared host config<br>Default: Read-only |
| `--local-login` | Keep logins per project instead of sharing them<br>Default: Shared |
| `--no-pull` | Use the cached image<br>Default: Pull always |
| `--no-network` | Request no network<br>Default: Runtime default |
| `--offline[=NETWORK]` | Use an internal container network with no external route<br>Default: Off<br>↳ Requires the guard; overrides network options<br>↳ Uses `opencode-sandbox-internal` by default, auto-created if missing; named networks must already exist and be internal |
| `--no-guard` | Disable the guard<br>Default: Guard enabled unless using gVisor |
| `--runtime=docker` / `--runtime=podman` | Select the runtime<br>Default: Automatic<br>↳ Rootless: Podman → Docker<br>↳ Rootful: Docker + gVisor → Podman → Docker |
| `--guard=PATH` | Select the guard; empty uses automatic discovery<br>Default: Automatic discovery |
| `--gvisor` | Require Docker's registered `runsc` runtime; skip the guard<br>Default: Used with rootful Docker + runsc |
| `--container-key=value` | Forward `--key=value` to the runtime |
| `--opencode-key=value` | Forward `--key=value` to OpenCode |

#### Notes

- **Unrecognized arguments:** Rejected. Use `--opencode-` or `--container-` to set options

  ```sh
  opencode-sandbox --model=provider/model          # Rejected
  opencode-sandbox --opencode-model=provider/model # Passed to OpenCode
  ```

- **Container options:** Can change the sandbox's protections without those changes appearing in the confirmation prompt

  ```sh
  # Gives the container more host access
  opencode-sandbox --container-privileged=true
  ```

- **Rootless gVisor:** Add `--gvisor` to use it with rootless Docker; it is not selected automatically.
  The tested `runsc` needs `--ignore-cgroups` to start rootlessly; with that setting the requested
  requested limits are **not enforced** (a warning is printed). Rootful gVisor applies those limits.

  ```sh
  opencode-sandbox --runtime=docker --gvisor
  ```

- **Pre-launch script:** `.opencode-sandbox/prelaunch.sh` runs inside the container before OpenCode on every launch

  ```sh
  # .opencode-sandbox/prelaunch.sh
  # Install a runtime for local MCP servers
  apk add --no-cache nodejs npm
  ```

## DEFAULT SETTINGS

- Image: Newest published v2 tag, falling back to `latest`
- Project: Current directory, read/write
- Session data: `.opencode-sandbox/`, mounted at `/root/.local/share/opencode`
- Config: `$HOME/.config/opencode`, read-only unless `--edit-config` is given
- Requested limits: 1024 processes
- DNS: `1.1.1.1` (offline uses the runtime's internal resolver)

```sh
opencode-sandbox --container-memory=8g --container-cpus=4
opencode-sandbox --container-network=local-ai-net --container-dns=9.9.9.9
```

#### Notes

- **Named networks:** Create the network before using it
- **Session directory:** New directories use mode `0700` so only your user can access them. Existing permissions and directory symlinks are kept
- **Config setup:** Missing `.gitignore` is created for read-only startup. Plugin installation may require `--edit-config`

## SANDBOX PROTECTION

The launcher restricts container privileges, separates IPC and cgroup namespaces,
disables core dumps, and hides hardware information under `/sys`.

The guard blocks sensitive system files and system calls. It reports sandbox
identity, CPU, and resolver information instead of the host's, while allowing
basic file information checks.

## SECURITY MATRIX — CONTAINERIZER COMPARISON

| Surface | Docker + guard | Podman + guard | Docker+gVisor(runsc) |
| --- | --- | --- | --- |
| `*` (container isolation) | Container isolation | Container isolation | Container isolation |
| `/sys/class/dmi/id`<br>Board serial, UUID, vendor | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/sys/bus/pci`<br>GPU and PCI hardware | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/sys/block`<br>Disk model, size, type | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/sys/devices/virtual/block`<br>Device-mapper and encrypted disk details | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/sys/bus/usb`, `/sys/bus/scsi`<br>USB and SCSI hardware | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/sys/module`, `/sys/kernel`, `/sys/power`, `/sys/fs/pstore`<br>Kernel modules, power and persistent crash metadata | Blocked (tmpfs) | Blocked (tmpfs) | Blocked (tmpfs) |
| `/proc/cmdline`<br>Kernel boot options | Denied (guard) | Blocked (mask) | Synthetic (runsc) |
| `/proc/self/mountinfo`<br>Mount layout | Denied (guard) | Denied (guard) | Synthetic (runsc) |
| `/proc/version`<br>Kernel build information | Denied (guard) | Denied (guard) | Synthetic (runsc) |
| `/proc/sys/kernel/random/boot_id`<br>Host boot identifier | Denied (guard) | Denied (guard) | Synthetic (runsc) |
| `/proc/uptime`<br>System uptime | Synthetic (guard) | Synthetic (guard) | Synthetic (runsc) |
| `/proc/stat`<br>Boot time and CPU counters | Synthetic (guard) | Synthetic (guard) | Synthetic (runsc) |
| `/proc/cpuinfo`<br>CPU model and features | Synthetic (guard) | Synthetic (guard) | Partial (runsc)\* |
| `/proc/meminfo`<br>Memory budget and swap | Host** | Host** | Partial (runsc)\* |
| `/proc/self/stat`, process records<br>Start time, CPU number, kernel fields | Synthetic (guard) | Synthetic (guard) | Synthetic (runsc) |
| `/etc/resolv.conf`<br>Host resolver details | Synthetic (guard) | Synthetic (guard) | Partial (runsc) |
| Sysfs and cgroup symlink targets<br>Device and cgroup paths | Denied (guard) | Denied (guard) | Blocked (tmpfs) |
| `uname`<br>Kernel identity | Synthetic (guard) | Synthetic (guard) | Synthetic (runsc) |
| `sysinfo`<br>Memory capacity and load | Host** | Host** | Partial (runsc)\* |
| `sched_getaffinity`<br>Available CPUs | Host** | Host** | Exposed |
| `statfs`/`fstatfs`<br>Filesystem capacity and type | Host** | Host** | Synthetic (runsc) |
| `times`<br>Elapsed clock | Exposed | Exposed | Synthetic (runsc) |
| `CPUID`<br>CPU model, vendor, features | Exposed | Exposed | Exposed |
| vDSO clocks, `sched_getcpu`<br>Host uptime and CPU number | Exposed | Exposed | Exposed |

\* **gVisor notes (runsc, Systrap):**
- `/proc/cpuinfo`
  - **Visible:** `vendor_id`, `model`, `cpu MHz`, `flags` (partial), CPU count (rootless: `--ignore-cgroups`)
  - **Blocked(Synthetic):** `model name`, `stepping`
- `/proc/meminfo`
  - **Visible:** Host `MemTotal` (rootless: `--ignore-cgroups`)
  - **Blocked(Synthetic):** Host memory usage, host `SwapTotal`
- `sysinfo`
  - **Visible:** Host memory capacity (`MemTotal`), current host free RAM
  - **Blocked(Synthetic):** Uptime, swap, process count
- `/proc/sys/kernel/random/boot_id`
  - **Synthetic:** Fresh random value per sandbox; differs between runs and never matches the host

\*\* **Host values:** Not meaningful leaks; allowed for tool compatibility in the sandbox.

### Limitations

Container isolation is not hardware anonymity or a guarantee against escapes.

- **Shared files:** The agent can access the directory where you run the sandbox
  and its session data. Common OpenCode config is read-only unless you use `--edit-config`
- **Networking:** The network is reachable and your public IP is visible unless you use `--offline` (internal network only) or `--no-network`
- **Container options:** Direct `--container-` options can weaken or override sandbox protections

## DEVELOPMENT

- **Build:** `make` compiles the guard to `build/opencode-guard`
- **Tests:** `make test` builds the guard and runs the Python tests
- **Test coverage:** Launcher argument handling, guard behavior, project initialization and package contents
- **Package tests:** Missing package tools skip locally but are required in CI

Shell scripts use `shfmt`. Enable the formatting hook with:

```sh
git config core.hooksPath .githooks
```

## PLANNED FEATURES

- **Kata VM:** VM-backed container isolation, hide CPUID and vDSO clocks, support running ptrace
- **Multiple harness support:** support for running harnesses other than opencode
- **Selective permissions for guard**
- **Windows support**

## LICENSE

GPL-3.0-or-later — see [LICENSE](LICENSE).
