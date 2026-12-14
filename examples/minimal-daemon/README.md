# Minimal Headless Daemon Example (`omarchy_minimal_daemon`)

Demonstrates consuming the headless `OmarchyKit::AgentMesh` target via `find_package(OmarchyKit 0.3 REQUIRED CONFIG COMPONENTS Core Dbus Crypto AgentMesh)` without linking `Qt6::Gui` or `Qt6::Quick`, and querying a running `omarchy-meshd` broker via `MeshClient::status()`.

## Build & Run

Ensure OmarchyKit `0.3.x` is installed into a prefix (for example `~/.local` via `./scripts/install.sh` or `/usr`):

```bash
cmake -S examples/minimal-daemon -B build-minimal-daemon -G Ninja \
  -DCMAKE_PREFIX_PATH="$HOME/.local"
cmake --build build-minimal-daemon -j

# Verify zero GUI linkage
ldd build-minimal-daemon/minimal-daemon | grep -E 'libQt6(Gui|Quick)\.so' && exit 1 || echo "Headless OK"

# Query a running omarchy-meshd socket
./build-minimal-daemon/minimal-daemon
./build-minimal-daemon/minimal-daemon --socket /run/user/"$(id -u)"/omarchy/mesh.sock
```
