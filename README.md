# NetTools

Rootless LAN scanner shell tools for NewTerm 3 on jailbroken iOS.

**Download:** [Latest .deb release](https://github.com/TTVNerdWord/NetTools/releases/latest)  
**Releases:** <https://github.com/TTVNerdWord/NetTools/releases>  
**Package ID:** `com.nerdword.nettools`

## Install

1. On a rootless jailbreak (`/var/jb`), install `nmap`, `curl`, `netcat`, `coreutils`, and either `zsh` or `bash`. `inetutils` and `tcpdump` are recommended.
2. Download `com.nerdword.nettools_1.1.5_iphoneos-arm64.deb` from the latest release and copy it to your device.
3. Install it from a root NewTerm with `dpkg -i /path/to/com.nerdword.nettools_1.1.5_iphoneos-arm64.deb`, or open the `.deb` in Filza.
4. Run `nethelp` to see every command and its arguments.

## Use

Run scans as root in NewTerm 3. `nethelp` is the only command that does not require root. Use NetTools only on networks you own or have permission to test.

| Command | What it does |
| --- | --- |
| `scannet [ports] [-OS]` | Scan ports on every device on the local network. Ports can be one port, a list, a range, `topN`, or `all`. |
| `portscan x.x.x.x [ports]` | Scan chosen ports on one device without OS detection. |
| `scanip x.x.x.x` | Scan all ports on one device and detect its OS. |
| `scanos` | Detect the OS of every device on the network. |
| `newdevices` | Alert on devices that are new since the last check. |
| `lookup x.x.x.x` | Find a device's hostname through DNS, mDNS, and NetBIOS. |
| `webid x.x.x.x` | Show a web device's server type and login brand. |
| `ssdp` | List devices that announce themselves through UPnP/SSDP or AirPlay-style mDNS. |
| `trace x.x.x.x` | Show the route traffic takes to a device. |
| `pingtool [count] x.x.x.x` | Ping a device, ten times by default. |
| `sniff [secs] ["bpf filter"]` | Capture packets, optionally filtered, to a `.pcap` file. |
| `netinfo` | Show the current IP, gateway, subnet, and DNS details. |
| `updateoui` | Refresh the bundled MAC vendor list. |

Scan results are saved in `/var/mobile/Documents/NetTools`. Settings live in `/var/jb/etc/nettools.conf`; edit that file to tune timeouts and probe speeds.

## Why?

One day I wondered "is there an easy way to view every local webpage on a network?" I searched it up and made a few small scripts, then I decided "you know what, lets just make a tweak." That is how this tool came to be. Its mostly a wrapper for other tools made by far smarter people, but it presents everything in an easy to understand way, which I like.

## License

MIT. See [LICENSE](LICENSE).
