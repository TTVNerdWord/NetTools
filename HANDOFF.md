# NetTools (com.nerdword.nettools) - project notes

Rootless LAN scanner shell tools for NewTerm 3 on jailbroken, rootless arm64 iOS.
Package ID com.nerdword.nettools, name NetTools, published as NerdWord, section Networking.
Current version: 1.1.5 (continued from the shipped 1.1.4 package).
License: MIT (see LICENSE).

## Layout
- Makefile                       Theos null project (no compiling). Stages the files below into /var/jb and creates the command symlinks.
- control                        Package control file. Version is read from here by the Makefile.
- layout/DEBIAN/postinst         Runs after install (cleans old rc lines, creates /var/jb/etc/nettools.conf, renames old rate keys).
- payload/nettools.sh            All the commands, as shell functions (the real code).
- payload/nettools-run           Launcher. Every command in /var/jb/usr/bin is a symlink to it. Checks for root, finds zsh or bash, sources nettools.sh and runs the function named after the command.
- payload/settings.default       Default config, copied to /var/jb/etc/nettools.conf on first install.
- payload/oui.txt                Bundled OUI vendor list.
- tests/run.sh                   Bash/zsh smoke tests using fake nmap and other fake tools.

Commands (symlinks): lookup nethelp netinfo nettools newdevices pingtool portscan scanip scannet scanos sniff ssdp trace updateoui webid
Adding a new command means: add the function to nettools.sh and add its name to CMDS in the Makefile.

## Build
    make clean package FINALPACKAGE=1
Check the result: dpkg-deb -c packages/*.deb  (paths should start with ./var/jb/usr/...)
Deps in control: nmap, curl, netcat, coreutils, zsh | bash. Recommends: inetutils, tcpdump.

In WSL:
    export THEOS=~/theos
    export PATH="$THEOS/bin:$PATH"
    cd NetTools
    make clean package FINALPACKAGE=1

Theos requires layout/DEBIAN/postinst to be executable. Files copied through a Windows
filesystem can show up as 744 in WSL; if packaging complains about bad permissions, run
chmod 755 layout/DEBIAN/postinst.
Stage files under $(THEOS_STAGING_DIR)/usr/... (without /var/jb): the rootless scheme
adds that prefix during packaging. Prefixing it in the Makefile produces a double
./var/jb/var/jb path in the .deb.

## Test
    bash tests/run.sh
    zsh tests/run.sh
The tests use fake iOS commands (including fake nmap) and do not touch a real network.

## Rules for this project
- Version scheme: build 1 = 1.1.0, each new build bumps the last number (1.1.1, 1.1.2 ...). Hitting 10 rolls the middle number (1.1.10 means 1.2.0). Only edit Version in control.
- The Makefile stamps control's Version into NT_VERSION in the staged nettools.sh.
- control: Author and Maintainer are NerdWord <nerdwordtwitch@gmail.com>. Description stays three plain sentences: what it does; commands work with no setup and nethelp lists them; root is required except nethelp, plus the results path. No build or fix notes in the description.
- Command names: scannet (one command, ports arg: a port, a list, topN like top1000, or all), portscan (same port args on one target), scanos (also usable with scannet via -OS), scanip, newdevices, ssdp, webid, sniff, pingtool, trace, netinfo, lookup, updateoui, nethelp.
- Results save to /var/mobile/Documents/NetTools.
- nethelp is grouped by type (scan, help/util, pull). Titles are ALL CAPS in === ... === form. Placeholders are lowercase x.x.x.x (e.g. "webid x.x.x.x"). webid keeps its "Fingerprinting" text.
- SSH detection must not be limited to port 22 (devices use many ports). The SSH tag only shows on the device's SSH service, not its HTTP services.
- Every _nt_* helper that is used must be defined.
- Real nmap is not available in the old sandbox, so test with a fake nmap on PATH.
- Keep line endings as LF (shell scripts break with CRLF), including after copying through Windows.
