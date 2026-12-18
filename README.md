# NetTools

LAN scanner shell tools for NewTerm 3 on jailbroken, rootless iOS. The package
ID is `com.nerdword.nettools`.

Run `nethelp` after installing to see every command. Most commands need root,
because nmap uses raw sockets. Scan results are written to
`/var/mobile/Documents/NetTools`.

NetTools does not contain any network addresses, MAC addresses, device names,
or other device-specific identifiers. It detects those at runtime. It assumes
the standard rootless iOS paths (`/var/jb`, `/var/mobile`) and that Wi-Fi is
the `en0` interface, as is standard on iOS.

## Features

- Scan the whole local network with `scannet [ports] [-OS]`, or one device
  quickly with `portscan x.x.x.x [ports]`.
- Scan all ports and detect the OS on one target with `scanip x.x.x.x`;
  detect operating systems across the network with `scanos`.
- Get alerts for new devices with `newdevices`.
- Identify services with `lookup`, `webid`, `ssdp`, and `trace`.
- Capture traffic with `sniff`, test latency with `pingtool`, and inspect your
  network with `netinfo`.

## New in 1.1.5

- Added `portscan x.x.x.x [ports]` for a fast, single-device scan without OS
  detection. The port argument works like `scannet`: a port, list, range,
  `top1000`, or `all`.
- Fixed this device's own ports being left out of range and all-port `scannet`
  results, and stopped top-N scans from adding unrelated local listeners.
- NetTools now gets its displayed version from the package's `control` file at
  build time, so there is only one version to bump.

## Requirements

- A jailbroken iOS device using a rootless jailbreak layout (`/var/jb`).
- NewTerm 3, preferably running as root for scans.
- `nmap`, `curl`, `netcat`, `coreutils`, and either `zsh` or `bash`.
- Recommended: `inetutils` and `tcpdump`.

## Install

Download the `.deb` from the [latest release](https://github.com/TTVNerdWord/NetTools/releases/latest),
copy it to your device, and install it from a root NewTerm:

```sh
dpkg -i /path/to/com.nerdword.nettools_1.1.5_iphoneos-arm64.deb
```

You can also open the `.deb` in Filza. After installing, run `nethelp`. Use
NetTools only on networks you own or have permission to test.

## Build with Theos

```sh
export THEOS=~/theos
export PATH="$THEOS/bin:$PATH"
cd NetTools
make clean package FINALPACKAGE=1
```

The rootless `.deb` is written to `packages/`. Check it with:

```sh
dpkg-deb -I packages/com.nerdword.nettools_*_iphoneos-arm64.deb
dpkg-deb -c packages/com.nerdword.nettools_*_iphoneos-arm64.deb
```

If Theos reports bad permissions for `postinst`, run
`chmod 755 layout/DEBIAN/postinst` and build again.

## Test

```sh
bash tests/run.sh
zsh tests/run.sh
```

The tests use fake iOS commands and a fake nmap, so they do not require a
rootless device or touch a real network.

Developer notes are in [HANDOFF.md](HANDOFF.md).

## License

MIT. See [LICENSE](LICENSE).
