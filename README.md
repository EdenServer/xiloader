# xiloader

FFXI Server Emulator Boot Loader -- Launches client without PlayOnline.

## Build

```sh
mkdir build
cmake -S . -B build -A Win32
cmake --build build
```

## DAT overlays (XIPivot)

The loader can overlay a server's DATs. It hooks their file opens with [XIPivot](https://github.com/HealsCodes/XIPivot)'s core. `--pivot` is the only required value for DAT overlays, without it the loader behaves as normal.

| Argument | Description | Required |
|---|---|---|
| `--pivot <name>[,<name>]` | Overlay folder(s) under the overlay root, highest priority first. Can be repeated. | Yes |
| `--pivot-root <dir>` | Folder holding the overlays. Default: `DATs` next to `xiloader.exe`. | No |
| `--pivot-debug` | Log every redirected file (use with `--show`). | No |

## Release notes

### Windows

Requires VC2022 redist, included in https://aka.ms/vs/17/release/vc_redist.x86.exe

### Linux (through Wine)

Requires `winetricks vcrun2022`
