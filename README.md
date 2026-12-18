# NetTools

LAN scanner shell tools for NewTerm 3 on jailbroken, rootless iOS. The package
ID is `com.nerdword.nettools`.

Run `nethelp` after installing to see every command. Most commands need root,
because nmap uses raw sockets. Scan results are written to
`/var/mobile/Documents/NetTools`.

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

App developed by Claude Sonnet 5.5 and Deepseek 4.1 Flash 1214. Name was decided by me and is unrelated to the Linux NetTools I just found out exists.
