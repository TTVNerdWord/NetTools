# nettools.sh - LAN scanner for iOS (NewTerm 3, rootless jailbreak)

export PATH="/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:$PATH"

# The Makefile replaces this with the Version from control when packaging.
NT_VERSION="dev"
NT_CONF="/var/jb/etc/nettools.conf"
NT_CONF_DEFAULT="/var/jb/usr/local/share/nettools/settings.default"
NT_KNOWN="$HOME/.nettools_known.txt"
NT_OUI="$HOME/.nettools_oui.txt"
NT_PORTS="22,80,443,3000,5000,8000,8080,8081,8443,8888,9000"
NT_OSPORTS="7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157,62078"
ESC=$(printf '\033')

_nt_red()    { printf '\033[1;31m%s\033[0m\n' "$*"; }
_nt_blue()   { printf '\033[1;34m%s\033[0m\n' "$*"; }
_nt_yellow() { printf '\033[0;33m%s\033[0m\n' "$*"; }
_nt_header() { printf '\033[1;36m=== %s ===\033[0m\n' "$*"; }
_nt_plain()  { sed "s/${ESC}\[[0-9;]*m//g"; }

_nt_myip()   { ifconfig en0 2>/dev/null | awk '/inet / {print $2; exit}'; }
_nt_mymac()  { ifconfig en0 2>/dev/null | awk '/ether / {print tolower($2); exit}'; }
_nt_gateway() { netstat -rn 2>/dev/null | awk '$1 == "default" && $2 ~ /^[0-9.]+$/ {print $2; exit}'; }

_nt_prefix() {
    local mask n bits=0 a b c d
    mask=$(ifconfig en0 2>/dev/null | awk '/inet / {print $4; exit}')
    case "$mask" in
        0x*) n=$((mask)) ;;
        *.*.*.*) IFS=. read -r a b c d <<< "$mask"; n=$(( (a << 24) | (b << 16) | (c << 8) | d )) ;;
        *) echo 24; return ;;
    esac
    while [ "$n" -gt 0 ]; do
        bits=$((bits + (n & 1)))
        n=$((n >> 1))
    done
    [ "$bits" -lt 16 ] && bits=16
    echo "$bits"
}

_nt_netaddr() {
    local a b c d ip mask net
    IFS=. read -r a b c d <<< "$1"
    ip=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    mask=$(( (0xffffffff << (32 - $2)) & 0xffffffff ))
    net=$(( ip & mask ))
    echo "$(( (net >> 24) & 255 )).$(( (net >> 16) & 255 )).$(( (net >> 8) & 255 )).$(( net & 255 ))"
}

_nt_oui() {
    local f
    for f in "$NT_OUI" /var/jb/usr/local/share/nettools/oui.txt /var/jb/usr/share/nmap/nmap-mac-prefixes /var/jb/usr/local/share/nmap/nmap-mac-prefixes /usr/share/nmap/nmap-mac-prefixes; do
        [ -s "$f" ] && { echo "$f"; return; }
    done
}

_nt_need() {
    command -v "$1" >/dev/null 2>&1 && return 0
    _nt_red "[!] $1 not found. Run: apt install ${2:-$1}"
    return 1
}

_nt_conf_get() {
    local v
    v=$(sed -n "s/^ *$1 *= *\([0-9][0-9]*\).*$/\1/p" "$NT_CONF" 2>/dev/null | tail -1)
    if [ -z "$v" ] || [ "$v" -lt "$3" ] 2>/dev/null; then v="$2"; fi
    echo "$v"
}

_nt_load_conf() {
    [ -f "$NT_CONF" ] || cp "$NT_CONF_DEFAULT" "$NT_CONF" 2>/dev/null
    NT_RTT=$(_nt_conf_get timeout_ms 600 1)
    NT_RETRIES=$(_nt_conf_get retries 2 0)
    NT_RATE_NET=$(_nt_conf_get rate_scannet 500 1)
    NT_RATE_MORE=$(_nt_conf_get rate_scannet_more 1500 1)
    NT_RATE_ALL=$(_nt_conf_get rate_scannet_all 3000 1)
    NT_RATE_IP=$(_nt_conf_get rate_scanip 3000 1)
    NT_RATE_OS=$(_nt_conf_get rate_scanos 1000 1)
    NT_HT_MORE=$(_nt_conf_get hosttimeout_scannet_more 300 1)
    NT_HT_ALL=$(_nt_conf_get hosttimeout_scannet_all 600 1)
}

_nt_check() {
    _nt_load_conf
    NT_IP=$(_nt_myip)
    if [ -z "$NT_IP" ]; then
        _nt_red "[!] Could not detect Wi-Fi (en0) IP. Are you on Wi-Fi?"
        return 1
    fi
    _nt_need nmap || return 1
    command -v arp >/dev/null 2>&1 || _nt_yellow "[!] arp not found (apt install network-cmds). MAC and vendor info will be missing."
    local bits
    bits=$(_nt_prefix)
    NT_BITS="$bits"
    NT_NET="$(_nt_netaddr "$NT_IP" "$bits")/$bits"
    NT_MAC=$(_nt_mymac)
    local gw
    gw=$(_nt_gateway)
    NT_GW="$gw"
    NT_DNS="${gw:+$gw,}1.1.1.1"
    if [ -z "$(_nt_oui)" ]; then
        _nt_yellow "[!] No MAC vendor list found. Run: updateoui"
    fi
    return 0
}

_nt_dns() {
    local d
    d=$(scutil --dns 2>/dev/null | awk '/nameserver\[0\]/ {print $3; exit}')
    [ -n "$d" ] && { echo "$d"; return; }
    awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf 2>/dev/null
}

_nt_maskdots() {
    local mask
    mask=$(( (0xffffffff << (32 - $1)) & 0xffffffff ))
    echo "$(( (mask >> 24) & 255 )).$(( (mask >> 16) & 255 )).$(( (mask >> 8) & 255 )).$(( mask & 255 ))"
}

_nt_dhcp() {
    if command -v ipconfig >/dev/null 2>&1 && ipconfig getpacket en0 2>/dev/null | grep -q 'yiaddr'; then
        echo "Enabled"
        return
    fi
    if [ -d /private/var/db/dhcpclient/leases ] && ls /private/var/db/dhcpclient/leases 2>/dev/null | grep -q '^en0'; then
        echo "Enabled"
        return
    fi
    echo "Unknown"
}

_nt_netblock() {
    local dns dhcp
    dns=$(_nt_dns)
    dhcp=$(_nt_dhcp)
    printf '\033[1;36m=== NETWORK INFORMATION ===\033[0m\n\n'
    printf '  %-15s : %s\n' "Interface" "Wi-Fi"
    printf '  %-15s : %s\n' "Local IPv4" "$NT_IP"
    printf '  %-15s : %s\n' "Gateway" "${NT_GW:-Unknown}"
    printf '  %-15s : %s\n' "Subnet" "$(_nt_maskdots "$NT_BITS")"
    printf '  %-15s : %s\n' "Network" "$NT_NET"
    printf '  %-15s : %s\n' "DNS Server" "${dns:-Unknown}"
    printf '  %-15s : %s\n' "DHCP" "$dhcp"
}

_nt_outdir() {
    local d="/var/mobile/Documents/NetTools"
    mkdir -p "$d" 2>/dev/null || d="$HOME"
    [ "$(id -u)" = "0" ] && chown mobile:mobile "$d" 2>/dev/null
    echo "$d"
}

_nt_save() {
    local f
    f="$(_nt_outdir)/$1_$(date +%Y-%m-%d_%H%M).txt"
    printf '%s\n' "$2" | _nt_plain > "$f"
    _nt_blue "[*] Saved: $f"
}

_nt_clean() {
    tr -d '\000-\010\013-\037\177'
}

_nt_title() {
    tr -d '\r\n' | grep -io '<title[^>]*>[^<]*' | head -1 | sed 's/<[^>]*>//;s/^ *//;s/ *$//' | _nt_clean
}

_nt_xml() {
    printf '%s\n' "$1" | grep -io "<$2>[^<]*" | head -1 | sed 's/<[^>]*>//' | _nt_clean
}

_nt_ctags() {
    awk '{
        s = $0; o = ""
        while (match(s, /\[[A-Za-z0-9 :]+\]/) && RLENGTH > 0) {
            t = substr(s, RSTART, RLENGTH)
            c = "1;32"
            if (t == "[Router]") c = "1;31"
            else if (t == "[This Device]") c = "1;35"
            else if (t == "[HTTP Service]" || t == "[HTTPS Service]") c = "1;33"
            else if (t == "[Private MAC]") c = "0;90"
            o = o substr(s, 1, RSTART - 1) "\033[" c "m" t "\033[0m"
            s = substr(s, RSTART + RLENGTH)
        }
        print o s
    }'
}

_nt_arp() {
    arp -an 2>/dev/null | awk '
        match($0, /\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\)/) {
            ip = substr($0, RSTART + 1, RLENGTH - 2)
            mac = ""
            for (i = 1; i < NF; i++) if ($i == "at") { mac = tolower($(i + 1)); break }
            n = split(mac, m, ":")
            if (n != 6) next
            out = ""
            for (j = 1; j <= 6; j++) {
                if (length(m[j]) == 1) m[j] = "0" m[j]
                out = out (j > 1 ? ":" : "") m[j]
            }
            if (out != "ff:ff:ff:ff:ff:ff") print ip, out
        }'
}

_nt_hdr() {
    tr -d '\r' < "$1" | awk -F: -v h="$2" 'tolower($1) == h {sub(/^[^:]*: */, ""); print; exit}' | _nt_clean
}

_nt_probe() {
    local u="$1" rest="$2" tmp="$3" t ms code ctype server loc auth title
    rm -f "$tmp.h" "$tmp.b"
    t=$(curl -sk -m 3 --connect-timeout 2 -D "$tmp.h" -o "$tmp.b" -w '%{time_total}' "$u" 2>/dev/null </dev/null)
    printf '\033[1;37m%s\033[0m' "${u#*://}"
    [ -n "$rest" ] && printf '  %s' "$(printf '%s' "$rest" | _nt_ctags)"
    echo
    case "$u" in
        https://*) printf '  %-12s : %s\n' "Service" "HTTPS" ;;
        *)         printf '  %-12s : %s\n' "Service" "HTTP" ;;
    esac
    if [ ! -s "$tmp.h" ]; then
        printf '  %-12s : %s\n\n' "Status" "No response"
        return 0
    fi
    code=$(tr -d '\r' < "$tmp.h" | awk 'NR == 1 {sub(/^HTTP\/[0-9.]+ */, ""); print; exit}')
    code=$(printf '%s' "$code" | _nt_clean)
    ctype=$(_nt_hdr "$tmp.h" content-type | sed 's/;.*//')
    server=$(_nt_hdr "$tmp.h" server)
    loc=$(_nt_hdr "$tmp.h" location)
    auth=$(_nt_hdr "$tmp.h" www-authenticate)
    title=$(head -c 8192 "$tmp.b" | _nt_title)
    printf '  %-12s : %s\n' "Status" "${code:-Unknown}"
    printf '  %-12s : %s\n' "Title" "${title:-Unknown}"
    printf '  %-12s : %s\n' "Content-Type" "${ctype:-Unknown}"
    [ -n "$server" ] && printf '  %-12s : %s\n' "Server" "$server"
    [ -n "$loc" ] && printf '  %-12s : %s\n' "Redirect" "$loc"
    [ -n "$auth" ] && printf '  %-12s : %s\n' "Auth" "$auth"
    if [ -n "$t" ]; then
        ms=$(awk -v t="$t" 'BEGIN { printf "%d", t * 1000 }')
        printf '  %-12s : %sms\n' "Response" "$ms"
    fi
    echo
}

_nt_http_code() {
    curl -sk -m 3 --connect-timeout 2 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null </dev/null
}

_nt_probe_pair() {
    local proto="$1" ip="$2" port="$3" rest="$4" tmp="$5" alt c1 c2
    alt=https
    [ "$proto" = "https" ] && alt=http
    case "$port" in
        80|443) _nt_probe "$proto://$ip:$port" "$rest" "$tmp"; return 0 ;;
    esac
    c2=$(_nt_http_code "$alt://$ip:$port")
    if [ -z "$c2" ] || [ "$c2" = "000" ]; then
        _nt_probe "$proto://$ip:$port" "$rest" "$tmp"
        return 0
    fi
    c1=$(_nt_http_code "$proto://$ip:$port")
    if [ -n "$c1" ] && [ "$c1" != "000" ]; then
        _nt_probe "$proto://$ip:$port" "$rest" "$tmp"
    fi
    if [ -z "$c1" ] || [ "$c1" = "000" ] || [ "$c2" != "400" ]; then
        _nt_probe "$alt://$ip:$port" "$rest" "$tmp"
    fi
    return 0
}

_nt_probe_ssh() {
    local ip="$1" rest="$2" port="${3:-22}" ncbin banner
    printf '\033[1;37m%s:%s\033[0m' "$ip" "$port"
    [ -n "$rest" ] && printf '  %s' "$(printf '%s' "$rest" | _nt_ctags)"
    echo
    printf '  %-12s : %s\n' "Service" "SSH"
    ncbin=$(command -v nc || command -v netcat)
    if [ -n "$ncbin" ] && command -v timeout >/dev/null 2>&1; then
        banner=$(timeout -s KILL 3 "$ncbin" -w 2 "$ip" "$port" </dev/null 2>/dev/null | head -1 | _nt_clean)
    fi
    printf '  %-12s : %s\n\n' "Banner" "${banner:-Unknown}"
}

_nt_services() {
    local ip port proto rest list total d i
    printf '\033[1;36m=== SERVICES ===\033[0m\n\n'
    list=$(printf '%s\n' "$1" | _nt_plain | awk '
        function key(ip, port,    o) {
            split(ip, o, ".")
            return sprintf("%03d%03d%03d%03d%05d", o[1], o[2], o[3], o[4], port)
        }
        /^  -> / {
            rest = ""
            for (i = 3; i <= NF; i++) rest = rest " " $i
            split($2, a, "://")
            n = split(a[2], b, ":")
            print key(b[1], b[n]), b[1], b[n], a[1], rest
        }
        $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && /\[SSH/ {
            tags = ""; ports = ""; s = $0
            while (match(s, /\[[A-Za-z0-9 :]+\]/) && RLENGTH > 0) {
                t = substr(s, RSTART, RLENGTH)
                if (t ~ /^\[SSH:[0-9]+\]$/) ports = ports " " substr(t, 6, length(t) - 6)
                else if (t !~ /^\[HTTPS? Service\]$/ && t !~ /^\[Ports: [0-9]+\]$/) tags = tags " " t
                s = substr(s, RSTART + RLENGTH)
            }
            m = split(ports, pp, " ")
            for (i = 1; i <= m; i++) print key($1, pp[i]), $1, pp[i], "ssh", tags " [SSH:" pp[i] "]"
        }' | sort | sed 's/^[0-9]* //')
    if [ -z "$list" ]; then
        echo "  None found"
        return 0
    fi
    command -v curl >/dev/null 2>&1 || { echo "  (install curl for details: apt install curl)"; return 0; }
    total=$(printf '%s\n' "$list" | grep -c .)
    d=$(mktemp -d 2>/dev/null || { mkdir -p "/tmp/nt_sv.$$" && echo "/tmp/nt_sv.$$"; })
    printf '%s\n' "$list" | {
        i=0
        while read -r ip port proto rest; do
            i=$((i + 1))
            (
                case "$proto" in
                    ssh) _nt_probe_ssh "$ip" "$rest" "$port" ;;
                    *)   _nt_probe_pair "$proto" "$ip" "$port" "$rest" "$d/$i" ;;
                esac
            ) > "$d/$i.out" 2>&1 < /dev/null &
            if [ $((i % 8)) -eq 0 ]; then
                wait
                _nt_status "Probing services... $i/$total"
            fi
        done
        wait
    }
    _nt_status_clear
    i=1
    while [ "$i" -le "$total" ]; do
        cat "$d/$i.out" 2>/dev/null
        i=$((i + 1))
    done
    rm -rf "$d"
}

_nt_finish() {
    local tmp
    tmp=$(mktemp 2>/dev/null || echo "/tmp/nt_fin.$$")
    _nt_services "$2" | tee "$tmp"
    _nt_save "$1" "$2

$(cat "$tmp")"
    rm -f "$tmp"
}

_parse_nmap() {
    local subnet="$1" myip="$2" mymac="$3" gw="$4" ports="$5" osm="${6:-0}" oui raw arpf ouif=""
    oui=$(_nt_oui)

    raw=$(cat)
    arpf=$(mktemp 2>/dev/null || echo "/tmp/nt_arp.$$")
    _nt_arp > "$arpf"
    [ -n "$oui" ] && ouif=$(_nt_ouisub "$arpf" "$mymac" "$oui")

    printf '%s\n' "$raw" | awk -v subnet="$subnet" -v myip="$myip" -v mymac="$mymac" -v gw="$gw" -v ports_scanned="$ports" -v osmode="$osm" -v ouifile="$ouif" -v arpfile="$arpf" '
    BEGIN {
        url_count = 0
        split(subnet, sn, "/")
        sbits = sn[2] + 0
        if (sbits < 1 || sbits > 32) sbits = 24
        blk = 2 ^ (32 - sbits)
        snet = int(ip2n(sn[1]) / blk)
        if (ouifile != "") {
            while ((getline line < ouifile) > 0) {
                if (line !~ /^#/ && length(line) > 7) oui[tolower(substr(line, 1, 6))] = substr(line, 8)
            }
            close(ouifile)
        }
        while ((getline line < arpfile) > 0) {
            split(line, p, " ")
            macs[p[1]] = p[2]
        }
        close(arpfile)
        if (mymac != "") macs[myip] = mymac
    }

    function ip2n(s,    o) {
        split(s, o, ".")
        return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
    }

    function in_net(s) {
        return int(ip2n(s) / blk) == snet
    }

    function is_random(mac,    second) {
        if (mac == "") return 0
        second = substr(mac, 2, 1)
        return (second == "2" || second == "6" || second == "a" || second == "e")
    }

    function get_vendor(mac,    clean, pref) {
        if (mac == "") return "Unknown Vendor"
        clean = mac; gsub(/:/, "", clean)
        pref = substr(clean, 1, 6)
        if (pref in oui) return oui[pref]
        if (is_random(mac)) return "Private/Randomized MAC"
        return "Unknown Vendor"
    }

    function has_port(ip, p) {
        return index(" " open_ports[ip] " ", " " p " ") > 0
    }

    function addtag(t, label) {
        return t " \033[1;32m[" label "]\033[0m"
    }

    function os_of(ip,    mac, v) {
        if ((ip in osd) && osd[ip] != "") return osd[ip]
        if (ip == myip) return "iOS (this device)"
        if (has_port(ip, 62078)) return "iOS/iPadOS (guess)"
        mac = (ip in macs) ? macs[ip] : ""
        v = tolower(get_vendor(mac))
        if (v ~ /raspberry/) return "Linux (guess)"
        if (v ~ /espressif/) return "Embedded/ESP (guess)"
        if (v ~ /sony interactive/) return "PlayStation (guess)"
        if (v ~ /nintendo/) return "Nintendo (guess)"
        if (v ~ /roku/) return "Roku OS (guess)"
        if (v ~ /apple/) return "Apple device (guess)"
        return "Unknown"
    }

    function osshort(s) {
        if (length(s) > 28) s = substr(s, 1, 26) ".."
        return s
    }

    function tags(ip, withweb,    t, mac, v, n, sp, k, np, pl) {
        t = ""
        if (ip == gw) t = t " \033[1;31m[Router]\033[0m"
        if (ip == myip) t = t " \033[1;35m[This Device]\033[0m"
        if (withweb && (ip in open_ports)) {
            np = split(open_ports[ip], pl, " ")
            if (np > 0) t = t " \033[0;36m[Ports: " np "]\033[0m"
        }
        if (withweb && (ip in web_http)) t = t " \033[1;33m[HTTP Service]\033[0m"
        if (withweb && (ip in web_https)) t = t " \033[1;33m[HTTPS Service]\033[0m"
        mac = (ip in macs) ? macs[ip] : ""
        if (is_random(mac)) {
            t = t " \033[0;90m[Private MAC]\033[0m"
        } else {
            v = tolower(get_vendor(mac))
            if (v ~ /raspberry/) t = addtag(t, "Raspberry Pi")
            if (v ~ /espressif|tuya/) t = addtag(t, "IoT")
            if (v ~ /sony interactive/) t = addtag(t, "PlayStation")
            if (v ~ /nintendo/) t = addtag(t, "Nintendo")
            if (v ~ /roku/) t = addtag(t, "Roku")
            if (v ~ /vmware|pcs systems/) t = addtag(t, "VM")
        }
        if (withweb) {
            n = split(ssh_ports[ip], sp, " ")
            for (k = 1; k <= n; k++) t = addtag(t, "SSH:" sp[k])
        }
        if (has_port(ip, 445) || has_port(ip, 139) || has_port(ip, 548)) t = addtag(t, "File Share")
        if (has_port(ip, 9100) || has_port(ip, 631) || has_port(ip, 515)) t = addtag(t, "Printer")
        if (has_port(ip, 554)) t = addtag(t, "RTSP")
        if (has_port(ip, 8009)) t = addtag(t, "Cast")
        if (has_port(ip, 62078)) t = addtag(t, "iOS")
        if (has_port(ip, 32400)) t = addtag(t, "Plex")
        if (has_port(ip, 8096)) t = addtag(t, "Jellyfin")
        if (has_port(ip, 3389)) t = addtag(t, "RDP")
        if (has_port(ip, 5900)) t = addtag(t, "VNC")
        if (has_port(ip, 1883)) t = addtag(t, "MQTT")
        if (has_port(ip, 53)) t = addtag(t, "DNS")
        return t
    }

    function probe_count(line,    n, c, s) {
        c = line
        n = gsub(/[0-9]+\/[a-z|]+\/(tcp|udp|sctp)\//, "&", c)
        if (match(line, /Ignored State: [a-z|]+ \([0-9]+\)/)) {
            s = substr(line, RSTART, RLENGTH)
            sub(/.*\(/, "", s); sub(/\)/, "", s)
            n += s
        }
        return n
    }

    function commafy(s,    out) {
        s = s ""
        out = ""
        while (length(s) > 3) { out = "," substr(s, length(s) - 2) out; s = substr(s, 1, length(s) - 3) }
        return s out
    }

    /^# NT-SELFPROBES/ { probes += $3 }
    /^# NT-RAW / { rawsent = $3 }
    /^# NT-OS / {
        oip = $3
        d = $0
        sub(/^# NT-OS [^ ]+ /, "", d)
        osd[oip] = d
    }

    /^Host:/ {
        probes += probe_count($0)
        ip = $2
        host = ($3 != "()") ? $3 : ""
        gsub(/[()]/, "", host)
        gsub(/[^A-Za-z0-9._-]/, "", host)
        if ($0 ~ /Status: Up/ || $0 ~ /Ports:/) up_hosts[ip] = host
        if ($0 ~ /Ports:/) {
            for (i = 5; i <= NF; i++) {
                if ($i ~ /\/open\//) {
                    split($i, a, "/")
                    port = a[1]; svc = a[5]
                    open_ports[ip] = open_ports[ip] " " port
                    if (port == "22" || svc ~ /^ssh/) ssh_ports[ip] = ssh_ports[ip] " " port
                    if (port == "80" || port == "443" || port == "3000" || port == "5000" || port == "8000" ||
                        port == "8080" || port == "8081" || port == "8443" || port == "8888" || port == "9000" ||
                        svc ~ /http|https|ssl|www/) {
                        proto = (port == "443" || port == "8443" || svc ~ /https|ssl/) ? "https" : "http"
                        urls[url_count] = proto "://" ip ":" port (host != "" ? "  (" host ")" : "")
                        url_ip[url_count] = ip
                        url_count++
                        if (proto == "https") web_https[ip] = 1
                        else web_http[ip] = 1
                    }
                }
            }
        }
    }

    /^# Nmap done/ {
        if (match($0, /in [0-9.]+ seconds/)) duration = substr($0, RSTART + 3, RLENGTH - 3)
    }

    END {
        for (ip in macs) {
            if (in_net(ip) && !(ip in up_hosts)) up_hosts[ip] = ""
        }
        if (myip != "" && !(myip in up_hosts)) up_hosts[myip] = ""

        if (osmode != "only") {
            print "\033[1;36m=== LOCAL WEBSITES ===\033[0m"
            if (url_count == 0) print "  None found"
            else for (i = 0; i < url_count; i++) print "  \033[1;32m->\033[0m " urls[i] tags(url_ip[i], 0)
            print "\n\033[1;36m=== DEVICES CONNECTED TO NETWORK ===\033[0m"
        } else {
            print "\033[1;36m=== OPERATING SYSTEMS ===\033[0m"
        }
        dev_count = 0
        for (ip in up_hosts) {
            split(ip, o, ".")
            key = sprintf("%03d%03d%03d%03d", o[1], o[2], o[3], o[4])
            mac = (ip in macs) ? macs[ip] : "no-mac"
            vendor = (ip in macs) ? get_vendor(macs[ip]) : ""
            hname = (up_hosts[ip] != "") ? " (" up_hosts[ip] ")" : ""
            keys[dev_count] = key
            if (osmode != "0")
                lines[key] = sprintf("  \033[1;37m%-15s\033[0m \033[0;33m%-28s\033[0m %-17s \033[0;36m%-22s\033[0m%s%s", ip, osshort(os_of(ip)), mac, vendor, hname, tags(ip, 1))
            else
                lines[key] = sprintf("  \033[1;37m%-15s\033[0m %-17s \033[0;36m%-22s\033[0m%s%s", ip, mac, vendor, hname, tags(ip, 1))
            dev_count++
        }
        for (i = 1; i < dev_count; i++) {
            k = keys[i]; j = i - 1
            while (j >= 0 && (keys[j] "") > (k "")) { keys[j + 1] = keys[j]; j-- }
            keys[j + 1] = k
        }
        for (i = 0; i < dev_count; i++) print lines[keys[i]]
        if (dev_count == 0) print "  None detected"

        if (osmode != "only") {
            print "\n\033[1;36m=== VENDORS ===\033[0m"
            vcount = 0
            for (ip in up_hosts) {
                mac = (ip in macs) ? macs[ip] : ""
                v = get_vendor(mac)
                if (!(v in vseen)) { vseen[v] = 1; vlist[vcount++] = v }
                vtotal[v]++
            }
            for (i = 1; i < vcount; i++) {
                k = vlist[i]; j = i - 1
                while (j >= 0 && vtotal[vlist[j]] < vtotal[k]) { vlist[j + 1] = vlist[j]; j-- }
                vlist[j + 1] = k
            }
            if (vcount == 0) print "  None detected"
            else for (i = 0; i < vcount; i++) printf "  %-28s: %d Device%s\n", vlist[i], vtotal[vlist[i]], (vtotal[vlist[i]] == 1 ? "" : "s")
        }

        sent = (rawsent + 0 > 0) ? rawsent + 0 : probes + 0
        print "\n\033[1;36m=== OTHER STATS ===\033[0m"
        printf "  Subnet Scanned : %s\n", subnet
        printf "  Ports Scanned  : %s\n", ports_scanned
        printf "  Probes Sent    : %s%s\n", commafy(sent), (rawsent + 0 > 0 ? "" : " (est.)")
        if (duration + 0 > 0) printf "  Probes/Sec     : %s\n", commafy(int(sent / (duration + 0)))
        printf "  Your Device IP : %s (%s)\n", myip, (mymac != "" ? mymac : "unknown")
        printf "  Devices Online : %d\n", dev_count
        if (osmode != "only") printf "  Web Services   : %d\n", url_count
        if (duration != "") printf "  Scan Time      : %s\n", duration
    }'

    rm -f "$arpf" "$ouif"
}

_nt_selfscan() {
    local flag="$1" spec="$2" rawports ports entries ncbin checks p svc b
    # netstat catches listeners bound only to the Wi-Fi IP, but only use it
    # for -p specs (or all ports), where we can tell whether a port was scanned.
    rawports=""
    if [ "$flag" = "-p" ]; then
        rawports=$(netstat -an 2>/dev/null | awk -v ip="$NT_IP" '
            $1 ~ /^tcp/ && $NF == "LISTEN" && match($4, /[.:][0-9]+$/) {
                port = substr($4, RSTART + 1)
                host = substr($4, 1, RSTART - 1)
                if (host == "*" || host == ip || host == "0.0.0.0" || host == "::" || host == "") print port
            }')
        if [ "$spec" != "-" ]; then
            rawports=$(printf '%s\n' "$rawports" | while read -r p; do
                _nt_portinspec "$p" "$spec" && echo "$p"
            done)
        fi
    fi
    ports=$(
        {
            printf '%s\n' "$rawports"
            nmap -sT -T4 -n "$flag" "$spec" -oG - 127.0.0.1 2>/dev/null | grep '^Host:.*Ports:' | grep -o '[0-9]*/open/' | sed 's#/open/##'
        } | grep . | sort -un
    )
    [ -z "$ports" ] && return 0
    ncbin=$(command -v nc || command -v netcat)
    checks=0
    entries=$(printf '%s\n' "$ports" | while read -r p; do
        svc=""
        case "$p" in
            22) svc="ssh" ;;
            53|80|443|3000|5000|8000|8080|8081|8443|8888|9000|62078) ;;
            *)
                if [ "$checks" -lt 12 ] && [ -n "$ncbin" ] && command -v timeout >/dev/null 2>&1; then
                    checks=$((checks + 1))
                    b=$(timeout -s KILL 2 "$ncbin" -w 1 127.0.0.1 "$p" </dev/null 2>/dev/null | head -c 4)
                    [ "$b" = "SSH-" ] && svc="ssh"
                fi
                ;;
        esac
        printf '%s/open/tcp//%s///, ' "$p" "$svc"
    done)
    entries=${entries%, }
    printf 'Host: %s ()\tStatus: Up\n' "$NT_IP"
    printf 'Host: %s ()\tPorts: %s\n' "$NT_IP" "$entries"
}

# _nt_portinspec PORT SPEC  exits 0 when PORT is in a comma-separated -p spec.
_nt_portinspec() {
    printf '%s\n' "$2" | awk -v p="$1" -F, '
        BEGIN { wanted = p + 0; ok = 0 }
        {
            for (i = 1; i <= NF; i++) {
                if ($i == "-") ok = 1
                else if ($i ~ /^[0-9]+$/) { if (wanted == $i + 0) ok = 1 }
                else if ($i ~ /^[0-9]+-[0-9]+$/) {
                    split($i, r, "-")
                    if (wanted >= r[1] + 0 && wanted <= r[2] + 0) ok = 1
                }
            }
        }
        END { exit (ok ? 0 : 1) }'
}

_nt_portcount() {
    printf '%s' "$1" | awk -F, '
        {
            n = 0; bad = 0
            for (i = 1; i <= NF; i++) {
                t = $i
                if (t ~ /^[0-9]+$/) { if (t + 0 < 1 || t + 0 > 65535) bad = 1; else n++ }
                else if (t ~ /^[0-9]+-[0-9]+$/) {
                    split(t, r, "-")
                    if (r[1] + 0 < 1 || r[2] + 0 > 65535 || r[1] + 0 > r[2] + 0) bad = 1; else n += r[2] - r[1] + 1
                } else bad = 1
            }
            if (!bad && n > 0) print n
        }'
}

# _nt_nmap [-N] nmap-args...  runs nmap with a live "probes sent | probes/s | seconds" line.
# nmap only prints its own progress to a terminal, so the live count comes from the Wi-Fi packet counter.
# Prints the greppable results (or, with -N, the normal results) plus nmap's real packet count when it finishes.
_nt_nmap() {
    local fmt="G" d start tick base raw
    [ "$1" = "-N" ] && { fmt="N"; shift; }
    d=$(mktemp -d 2>/dev/null || { mkdir -p "/tmp/nt.$$" && echo "/tmp/nt.$$"; })
    : > "$d/flag"
    base=$(_nt_opkts)
    start=$(date +%s)
    (
        prev="$base"
        while [ -e "$d/flag" ] && kill -0 $$ 2>/dev/null; do
            sleep 1
            [ -e "$d/flag" ] || break
            el=$(( $(date +%s) - start ))
            cur=$(_nt_opkts)
            if [ -n "$base" ] && [ -n "$cur" ]; then
                sent=$(( cur - base )); [ "$sent" -lt 0 ] && sent=0
                rate=$(( cur - prev )); [ "$rate" -lt 0 ] && rate=0
                prev="$cur"
                printf '\r\033[K  %s probes sent | %s probes/s | %ds' "$(_nt_commas "$sent")" "$(_nt_commas "$rate")" "$el" >&2
            else
                printf '\r\033[K  Scanning... %ds' "$el" >&2
            fi
        done
        kill -0 $$ 2>/dev/null || rm -rf "$d"
    ) &
    tick=$!
    nmap "$@" -v -oN "$d/n" -oG "$d/g" >"$d/o" 2>&1
    rm -f "$d/flag"
    kill "$tick" 2>/dev/null
    wait "$tick" 2>/dev/null
    printf '\r\033[K' >&2
    if ! grep -q '^# Nmap done' "$d/g" 2>/dev/null; then
        _nt_red "[!] nmap did not finish. It said:" >&2
        sed 's/^/    /' "$d/o" >&2
    fi
    raw=$(sed -n 's/.*Raw packets sent: \([0-9][0-9]*\).*/\1/p' "$d/o" 2>/dev/null | tail -1)
    if [ "$fmt" = "N" ]; then
        cat "$d/n" 2>/dev/null
        [ -n "$raw" ] && echo "Raw packets sent: $raw"
    else
        cat "$d/g" 2>/dev/null
        [ -n "$raw" ] && echo "# NT-RAW $raw"
        awk '
            /^Nmap scan report for/ { cur = $NF; gsub(/[()]/, "", cur); next }
            /^OS details:/ && !(cur in seen) { d = $0; sub(/^OS details: */, "", d); gsub(/[][]/, "", d); print "# NT-OS " cur " " d; seen[cur] = 1; next }
            /^Aggressive OS guesses:/ && !(cur in seen) {
                d = $0; sub(/^Aggressive OS guesses: */, "", d)
                if (match(d, /\([0-9]+%\)/)) d = substr(d, 1, RSTART + RLENGTH - 1)
                gsub(/[][]/, "", d)
                print "# NT-OS " cur " " d; seen[cur] = 1
            }' "$d/n" 2>/dev/null
    fi
    rm -rf "$d"
}

_nt_probe_stats() {
    local ports="$1" probes="$2" secs="$3" est="${4:-}"
    printf '\n'
    _nt_header "OTHER STATS"
    printf '  %-14s : %s\n' "Ports Scanned" "$ports"
    printf '  %-14s : %s%s\n' "Probes Sent" "$(_nt_commas "$probes")" "${est:+ (est.)}"
    [ -n "$secs" ] && awk -v p="$probes" -v s="$secs" '
        function c(s,    o) { o = ""; while (length(s) > 3) { o = "," substr(s, length(s) - 2) o; s = substr(s, 1, length(s) - 3) } return s o }
        BEGIN { gsub(/,/, "", p); if (s + 0 > 0) printf "  %-14s : %s\n  %-14s : %s seconds\n", "Probes/Sec", c(int(p / s) ""), "Scan Time", s }'
}

_nt_hosts() {
    {
        nmap -sn -n --min-rate 1000 -oG - "$NT_NET" 2>/dev/null | awk '/Status: Up/ {print $2}'
        _nt_arp | awk '{print $1}'
    } | sort -u
}

_nt_scan() {
    local all hosts n total pn="-Pn" t0 dnsf="" dpid="" raw
    t0=$(date +%s)
    _nt_status "Finding devices on $NT_NET..."
    all=$(_nt_hosts)
    _nt_status_clear
    total=$(printf '%s\n' "$all" | grep -c .)
    hosts=$(printf '%s\n' "$all" | grep -vxF "$NT_IP" | grep .)
    n=$(printf '%s\n' "$hosts" | grep -c .)
    if [ "$total" -eq 0 ]; then
        _nt_blue "[*] No devices answered discovery, scanning the whole subnet..." >&2
        hosts="$NT_NET"
        pn=""
        n=$(( (1 << (32 - NT_BITS)) - 2 ))
    else
        _nt_blue "[*] Found $total devices in $(( $(date +%s) - t0 ))s, scanning their ports..." >&2
    fi
    if [ "$total" -gt 0 ] && [ "$n" -gt 0 ]; then
        dnsf=$(mktemp 2>/dev/null || echo "/tmp/nt_dns.$$")
        printf '%s\n' "$hosts" | _nt_to 10 nmap -sL -R --dns-servers "$NT_DNS" -iL - -oG "$dnsf" >/dev/null 2>&1 &
        dpid=$!
    fi
    if [ "$n" -gt 0 ]; then
        raw=$(printf '%s\n' "$hosts" | _nt_nmap -sS -T4 -n $pn --max-retries "$NT_RETRIES" --max-rtt-timeout "${NT_RTT}ms" "$@" -iL -)
    fi
    if [ -n "$dpid" ]; then
        kill -0 "$dpid" 2>/dev/null && _nt_status "Resolving device names..."
        wait "$dpid" 2>/dev/null
        _nt_status_clear
    fi
    printf '%s\n' "$raw" | awk -v me="$NT_IP" -v dnsf="$dnsf" '
        function probe_count(line,    n, c, s) {
            c = line
            n = gsub(/[0-9]+\/[a-z|]+\/(tcp|udp|sctp)\//, "&", c)
            if (match(line, /Ignored State: [a-z|]+ \([0-9]+\)/)) {
                s = substr(line, RSTART, RLENGTH)
                sub(/.*\(/, "", s); sub(/\)/, "", s)
                n += s
            }
            return n
        }
        BEGIN {
            if (dnsf != "") while ((getline line < dnsf) > 0) {
                if (line ~ /^Host: /) {
                    split(line, p, " ")
                    nm = p[3]; gsub(/[()]/, "", nm)
                    if (nm != "") names[p[2]] = nm
                }
            }
        }
        index($0, "Host: " me " ") == 1 { own += probe_count($0); next }
        /^Host: / && $3 == "()" && ($2 in names) {
            k = index($0, " ()")
            $0 = substr($0, 1, k - 1) " (" names[$2] ")" substr($0, k + 3)
        }
        { print }
        END { if (own > 0) print "# NT-SELFPROBES " own }'
    rm -f "$dnsf"

    _nt_status "Checking this device's own ports..."
    _nt_selfscan "$NT_PFLAG" "$NT_PVAL"
    _nt_status_clear
}

scannet() {
    local a l spec="" os=0 usage="[!] Usage: scannet [ports] [-OS]  e.g. scannet 8080, scannet 22,80,443, scannet top1000, scannet all, scannet top100 -OS" how tag
    for a in "$@"; do
        l=$(printf '%s' "$a" | tr 'A-Z' 'a-z')
        case "$l" in
            -os) os=1 ;;
            -*|"") _nt_red "$usage"; return 1 ;;
            *) [ -n "$spec" ] && { _nt_red "$usage"; return 1; }; spec="$l" ;;
        esac
    done
    _nt_check || return 1
    _nt_portspec "$spec" || { _nt_red "$usage"; return 1; }
    NT_RATE="$NT_RATE_NET"
    NT_HT=""
    how="takes a little time"
    if [ "$NT_PCOUNT" -gt 10000 ]; then
        NT_RATE="$NT_RATE_ALL"; NT_HT="$NT_HT_ALL"; how="takes the longest"
    elif [ "$NT_PCOUNT" -gt 100 ]; then
        NT_RATE="$NT_RATE_MORE"; NT_HT="$NT_HT_MORE"; how="takes longer"
    fi
    tag="$NT_PTAG"
    if [ "$os" = "1" ]; then
        _nt_blue "[*] Scanning $NT_PMSG and detecting operating systems on $NT_NET..."
        tag="${tag}_os"
    else
        _nt_blue "[*] Scanning $NT_PMSG on $NT_NET..."
    fi
    _nt_yellow "    ($how$([ "$os" = "1" ] && echo ", OS detection adds more"))"
    [ "$NT_PCOUNT" -gt 10000 ] && _nt_yellow "    (Most intense scan. Keep NewTerm open, it will drain battery.)"
    echo
    _nt_netscan "$tag" "$os"
}



scanip() {
    case "$1" in
        ""|*[!0-9.]*) _nt_red "[!] Usage: scanip x.x.x.x"; return 1 ;;
    esac
    _nt_need nmap || return 1
    _nt_load_conf
    local out secs raw stats
    _nt_blue "[*] Scanning ALL ports on $1 and detecting its OS..."; echo
    out=$(_nt_nmap -N -sS -O --osscan-guess -T4 -Pn --max-retries "$NT_RETRIES" --max-rtt-timeout "${NT_RTT}ms" --min-rate "$NT_RATE_IP" -p- "$1")
    printf '%s\n' "$out" | grep -E 'Nmap scan report|open|MAC Address|Running|OS details|Aggressive OS|Device type' | grep -v '^Discovered'
    secs=$(printf '%s\n' "$out" | sed -n 's/.*scanned in \([0-9.]*\) seconds.*/\1/p' | tail -1)
    raw=$(printf '%s\n' "$out" | sed -n 's/^Raw packets sent: \([0-9]*\).*/\1/p' | tail -1)
    if [ -n "$raw" ]; then
        stats=$(_nt_probe_stats "1-65535" "$raw" "$secs")
    else
        stats=$(_nt_probe_stats "1-65535" 65535 "$secs" est)
    fi
    printf '%s\n' "$stats"
    _nt_save "scanip_${1//./-}" "$out

$(printf '%s\n' "$stats" | _nt_plain)"
}

portscan() {
    local target spec out secs raw stats rate ht
    if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
        _nt_red "[!] Usage: portscan x.x.x.x [ports]  e.g. portscan 192.168.1.50, portscan 192.168.1.50 22,80,443, portscan 192.168.1.50 top1000"
        return 1
    fi
    target="$1"
    case "$target" in
        ""|*[!0-9.]*|.*|*.|*..*) _nt_red "[!] Usage: portscan x.x.x.x [ports]"; return 1 ;;
    esac
    spec=$(printf '%s' "${2:-}" | tr 'A-Z' 'a-z')
    case "$spec" in -* ) _nt_red "[!] Usage: portscan x.x.x.x [ports]"; return 1 ;; esac
    _nt_check || return 1
    _nt_portspec "$spec" || return 1
    rate="$NT_RATE_NET"
    ht=""
    if [ "$NT_PCOUNT" -gt 10000 ]; then
        rate="$NT_RATE_ALL"; ht="$NT_HT_ALL"
    elif [ "$NT_PCOUNT" -gt 100 ]; then
        rate="$NT_RATE_MORE"; ht="$NT_HT_MORE"
    fi
    _nt_blue "[*] Scanning $NT_PMSG on $target..."
    echo
    set -- -sS -T4 -n -Pn --max-retries "$NT_RETRIES" --max-rtt-timeout "${NT_RTT}ms" --min-rate "$rate"
    [ -n "$ht" ] && set -- "$@" --host-timeout "${ht}s"
    set -- "$@" "$NT_PFLAG" "$NT_PVAL" "$target"
    out=$(_nt_nmap -N "$@")
    printf '%s\n' "$out" | grep -v '^Raw packets sent: '
    secs=$(printf '%s\n' "$out" | sed -n 's/.*scanned in \([0-9.]*\) seconds.*/\1/p' | tail -1)
    raw=$(printf '%s\n' "$out" | sed -n 's/^Raw packets sent: \([0-9]*\).*/\1/p' | tail -1)
    if [ -n "$raw" ]; then
        stats=$(_nt_probe_stats "$NT_PLABEL" "$raw" "$secs")
    else
        stats=$(_nt_probe_stats "$NT_PLABEL" "$NT_PCOUNT" "$secs" est)
    fi
    printf '%s\n' "$stats"
    _nt_save "portscan_${target//./-}" "$out

$(printf '%s\n' "$stats" | _nt_plain)"
}

scanos() {
    [ -n "$1" ] && { _nt_red "[!] Usage: scanos   (or add -OS to scannet to see each OS next to its IP)"; return 1; }
    _nt_check || return 1
    NT_PFLAG="-p"
    NT_PVAL="$NT_OSPORTS"
    NT_PCOUNT=$(_nt_portcount "$NT_OSPORTS")
    NT_PLABEL="$NT_PCOUNT common ports"
    NT_RATE="$NT_RATE_OS"
    NT_HT=""
    _nt_blue "[*] Detecting operating systems on $NT_NET..."
    _nt_yellow "    (takes longer)"
    echo
    _nt_netscan "scanos" "only"
}

trace() {
    case "$1" in
        ""|*[!0-9.]*) _nt_red "[!] Usage: trace x.x.x.x"; return 1 ;;
    esac
    local dst="$1" src out errs="" e
    _nt_private "$dst" || _nt_internet x trace || return 1
    src=$(_nt_myip)
    _nt_blue "[*] Tracing route to $dst..."
    if command -v traceroute >/dev/null 2>&1; then
        for try in 1 2 3; do
            case "$try" in
                1) lbl="(default)"; set -- ;;
                2) [ -n "$src" ] || continue; lbl="from $src"; set -- -s "$src" ;;
                3) lbl="on en0"; set -- -i en0 ;;
            esac
            _nt_status "Trying traceroute $lbl..."
            out=$(_nt_to 25 traceroute -n -w 1 "$@" "$dst" 2>&1 < /dev/null)
            _nt_status_clear
            if _nt_trace_ok "$out"; then printf '%s\n' "$out" | _nt_clean; return 0; fi
            e=$(_nt_trace_err "$out")
            errs="$errs
    traceroute $lbl:
${e:-      (no output)}"
        done
        _nt_yellow "[*] traceroute could not send probes, trying nmap..."
    else
        errs="
    traceroute is not installed"
    fi
    if command -v nmap >/dev/null 2>&1; then
        _nt_status "Trying nmap..."
        out=$(_nt_to 40 nmap -sn -Pn -n -e en0 --traceroute "$dst" 2>&1 < /dev/null)
        _nt_status_clear
        if printf '%s\n' "$out" | grep -Eq '^[0-9]+ +[0-9.]+ ms +[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'; then
            printf '%s\n' "$out" | sed -n '/^TRACEROUTE/,/^$/p' | _nt_clean
            return 0
        fi
        e=$(printf '%s\n' "$out" | _nt_clean | grep -i -E 'error|fail|warning|requires|quitting' | head -2 | cut -c1-90 | sed 's/^/      /')
        errs="$errs
    nmap:
${e:-      (no hops answered)}"
        _nt_yellow "[*] nmap could not trace it either, trying ping..."
    fi
    if command -v ping >/dev/null 2>&1; then
        out=$(_nt_trace_ping "$dst") && { printf '%s\n' "$out"; return 0; }
        errs="$errs
    ping:
      (no hops answered)"
    fi
    _nt_red "[!] Could not trace the route to $dst. What each method said:"
    printf '%s\n' "$errs"
    return 1
}

newdevices() {
    _nt_check || return 1
    NT_KNOWN="$HOME/.nettools_known_${NT_NET//[\/.]/_}.txt"
    local now new
    _nt_blue "[*] Looking for devices on $NT_NET..."
    nmap -sn "$NT_NET" >/dev/null 2>&1
    now=$(_nt_arp | sort -u)
    if [ -z "$now" ]; then
        _nt_red "[!] No devices found. Is arp installed? (apt install network-cmds)"
        return 1
    fi

    if [ ! -f "$NT_KNOWN" ] || head -1 "$NT_KNOWN" | grep -q '\.'; then
        printf '%s\n' "$now" | awk '{print $2}' | sort -u > "$NT_KNOWN"
        _nt_blue "[*] First run. Saved $(grep -c . "$NT_KNOWN") devices as known."
        return 0
    fi

    new=$(printf '%s\n' "$now" | while read -r ip mac; do
        grep -qxF "$mac" "$NT_KNOWN" || echo "$ip  $mac"
    done)

    if [ -z "$new" ]; then
        _nt_yellow "[*] No new devices. Known devices: $(grep -c . "$NT_KNOWN")"
    else
        _nt_red "[!] NEW devices:"
        printf '%s\n' "$new" | sed 's/^/  /'
        printf '%s\n' "$new" | awk '{print $2}' >> "$NT_KNOWN"
    fi
}

ssdp() {
    _nt_check || return 1
    _nt_need curl || return 1
    _nt_need timeout coreutils || return 1
    local ncbin res
    ncbin=$(command -v nc || command -v netcat)
    if [ -z "$ncbin" ]; then
        _nt_red "[!] netcat not found. Run: apt install netcat"
        return 1
    fi
    _nt_blue "[*] Listening for UPnP/SSDP devices..."
    res=$(printf 'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n' \
        | timeout -s KILL 6 "$ncbin" -u -w 5 239.255.255.250 1900 2>/dev/null \
        | tr -d '\r' | grep -i '^LOCATION:' | awk '{print $2}' | sort -u -t/ -k3,3 | while read -r u; do
            info=$(curl -s -m 1 --connect-timeout 1 "$u" 2>/dev/null)
            name=$(_nt_xml "$info" friendlyName)
            model=$(_nt_xml "$info" modelName)
            maker=$(_nt_xml "$info" manufacturer)
            printf '  %-28s %-18s %s\n' "${maker:-?}" "${model:-?}" "${name:-$u}"
        done)
    if [ -z "$res" ]; then
        _nt_yellow "[*] No SSDP devices answered."
    else
        printf '%s\n' "$res" | _nt_clean | sort -u
    fi

    echo
    _nt_blue "[*] Checking for Bonjour/mDNS services (AirPlay, Companion Link, AirDrop)..."
    local svcs svc found mres
    svcs="_services._dns-sd._udp _airplay._tcp _raop._tcp _companion-link._tcp _airdrop._tcp _device-info._tcp"
    found=""
    for svc in $svcs; do
        if command -v dns-sd >/dev/null 2>&1; then
            mres=$(timeout -s KILL 3 dns-sd -B "$svc" local 2>/dev/null | awk '/Add|Rmv/ {n=$7; for(i=8;i<=NF;i++) n=n" "$i; print n}')
        else
            mres=$(_nt_mdns_pkt "$svc.local" | timeout -s KILL 4 "$ncbin" -u -w 2 224.0.0.251 5353 2>/dev/null \
                | tr -c '[:print:]' '\n' | grep -E '.{4,}' | grep -Ev '^(local|_tcp|_udp|_[a-z0-9-]+)$' | sort -u)
        fi
        [ -n "$mres" ] && { found=1; printf '%s\n' "$mres" | sed "s/^/  [$svc] /"; }
    done
    [ -z "$found" ] && _nt_yellow "[*] No mDNS services answered."
}

_nt_mdns_pkt() {
    local lbl
    lbl=$(printf '%s' "$1" | awk -F. '{for (i = 1; i <= NF; i++) printf "\\%03o%s", length($i), $i}')
    printf "\\022\\064\\000\\000\\000\\001\\000\\000\\000\\000\\000\\000${lbl}\\000\\000\\014\\000\\001"
}

webid() {
    [ -z "$1" ] && { _nt_red "[!] Usage: webid x.x.x.x"; return 1; }
    _nt_need curl || return 1
    local url="$1" tmp t
    case "$url" in
        http://*|https://*) ;;
        *) url="http://$url" ;;
    esac
    tmp=$(mktemp 2>/dev/null || echo "/tmp/nt_webid.$$")
    _nt_blue "[*] Fingerprinting $url"
    if ! curl -sk -m 3 -D "$tmp.h" -o "$tmp.b" "$url" 2>/dev/null; then
        _nt_red "[!] Could not connect to $url"
        rm -f "$tmp" "$tmp.h" "$tmp.b"
        return 1
    fi
    tr -d '\r' < "$tmp.h" | grep -iE '^(HTTP/|server:|www-authenticate:|location:|x-powered-by:)' | _nt_clean | sed 's/^/  /'
    t=$(head -c 4096 "$tmp.b" | _nt_title)
    [ -n "$t" ] && printf '  Title: %s\n' "$t"
    rm -f "$tmp" "$tmp.h" "$tmp.b"
    return 0
}

updateoui() {
    _nt_need curl || return 1
    _nt_internet x updateoui || return 1
    local tmp="$NT_OUI.tmp"
    _nt_blue "[*] Downloading MAC vendor list..."
    if curl -fsL -m 60 -o "$tmp" "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes" && [ "$(grep -c . "$tmp")" -gt 1000 ]; then
        mv "$tmp" "$NT_OUI"
        _nt_blue "[*] Saved $(grep -c . "$NT_OUI") vendors to $NT_OUI"
    else
        rm -f "$tmp"
        _nt_red "[!] Download failed. Check your connection and try again."
        return 1
    fi
}

netinfo() {
    _nt_check || return 1
    _nt_netblock
}

sniff() {
    _nt_check || return 1
    _nt_need tcpdump || return 1
    local secs="${1:-30}" f err
    case "$secs" in *[!0-9]*) _nt_red "[!] Usage: sniff [secs] [\"bpf filter\"]"; return 1 ;; esac
    shift 2>/dev/null
    f="$(_nt_outdir)/sniff_$(date +%Y-%m-%d_%H%M).pcap"
    err=$(mktemp 2>/dev/null || echo "/tmp/nt_sniff.$$")
    _nt_blue "[*] Capturing on en0 for ${secs}s to $f..."
    timeout -s INT "$secs" tcpdump -i en0 -s 0 -U -w "$f" "$@" >/dev/null 2>"$err"
    if [ ! -s "$f" ]; then
        _nt_red "[!] Nothing captured. tcpdump said:"
        sed 's/^/    /' "$err"
        rm -f "$f" "$err"
        return 1
    fi
    rm -f "$err"
    _nt_blue "[*] Saved: $f"
    echo
    _nt_header "TOP TALKERS"
    tcpdump -nn -r "$f" 2>/dev/null | awk '{print $3}' | sed 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head -10 | sed 's/^/  /'
}

pingtool() {
    local count=10 host
    case "$1" in
        ''|*[!0-9]*) host="$1" ;;
        *) count="$1"; host="$2" ;;
    esac
    [ -z "$host" ] && { _nt_red "[!] Usage: pingtool [count] x.x.x.x  e.g. pingtool 5 192.168.1.1"; return 1; }
    case "$host" in
        *[!0-9.]*) _nt_internet x pingtool || return 1 ;;
        *) _nt_private "$host" || _nt_internet x pingtool || return 1 ;;
    esac
    ping -c "$count" "$host"
}

lookup() {
    _nt_check || return 1
    local ip="$1" ncbin dns mdns rev nb
    case "$ip" in
        *[!0-9.]*|'') _nt_red "[!] Usage: lookup x.x.x.x"; return 1 ;;
    esac
    _nt_blue "[*] Looking up names for $ip..."
    dns=$(nmap -sL -R --dns-servers "$NT_DNS" "$ip" 2>/dev/null | awk '/^Nmap scan report for/ && NF >= 6 {print $5; exit}')
    printf '  %-12s : %s\n' "DNS" "${dns:-no reverse DNS record}"
    ncbin=$(command -v nc || command -v netcat)
    if [ -n "$ncbin" ] && command -v timeout >/dev/null 2>&1; then
        rev=$(printf '%s' "$ip" | awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}')
        mdns=$(_nt_mdns_pkt "$rev" | timeout -s KILL 4 "$ncbin" -u -w 2 "$ip" 5353 2>/dev/null \
            | tr -c '[:print:]' '\n' | grep -E '.{3,}' | grep -Ev '^(local|arpa|in-addr|[0-9.]+)$' | sort -u | head -3 | tr '\n' ' ')
        printf '  %-12s : %s\n' "mDNS" "${mdns:-no answer}"
    fi
    nb=$(timeout -s KILL 8 nmap -sU -p137 -n --script nbstat "$ip" 2>/dev/null | grep -o 'NetBIOS name: [^,]*' | head -1 | sed 's/NetBIOS name: //')
    printf '  %-12s : %s\n' "NetBIOS" "${nb:-no answer}"
}

_nt_cmd() {
    printf '  \033[1m%s\033[0m\n      %s\n' "$1" "$2"
}

nethelp() {
    _nt_header "NETTOOLS $NT_VERSION COMMANDS"
    _nt_yellow "  Root is required to run every command except nethelp."
    echo
    _nt_header "SCAN"
    _nt_cmd "scannet [ports] [-OS]" "scan ports on all devices (takes a little time, more ports take longer)"
    _nt_note "[ports] is one port, a list, a range, topN or all; leave it empty for SSH and the common web ports"
    _nt_note "scannet 8080  |  scannet 22,80,443  |  scannet 1-1024"
    _nt_note "scannet top1000  scans the 1,000 most common ports (top# goes up to about 8,000 ports nmap ranks)"
    _nt_note "scannet all  scans all 65,535 ports (takes the longest)"
    _nt_note "-OS  also detects each device's operating system and shows it next to its IP"
    _nt_cmd "scanos"           "detect the operating system of every device (takes longer)"
    _nt_cmd "portscan x.x.x.x [ports]" "scan chosen ports on one device, without the OS detection (faster)"
    _nt_note "[ports] works like scannet: a port, list, range, topN or all; the default is the common SSH/web list"
    _nt_cmd "scanip x.x.x.x"   "scan all ports on one device and detect its OS (takes longer)"
    _nt_cmd "newdevices"       "alert on devices new since last check"
    echo
    _nt_header "PULL"
    _nt_cmd "lookup x.x.x.x"   "find a device's hostname from its IP (DNS, mDNS and NetBIOS)"
    _nt_cmd "webid x.x.x.x"    "show a web device's server type and login brand"
    _nt_cmd "ssdp"             "list devices that announce themselves: UPnP/SSDP plus AirPlay-style mDNS"
    _nt_cmd "trace x.x.x.x"    "show the route your traffic takes to a device"
    _nt_cmd "pingtool [count] x.x.x.x" "ping a device (default 10 times), e.g. pingtool 5 192.168.1.1"
    _nt_cmd "sniff [secs] [\"bpf filter\"]" "capture packets, optionally filtered, saved as a .pcap file"
    echo
    _nt_header "HELP / UTIL"
    _nt_cmd "nethelp"          "show this list"
    _nt_cmd "netinfo"          "show your network details (IP, gateway, subnet, DNS)"
    _nt_cmd "updateoui"        "refresh the bundled MAC vendor list"
    echo
    echo "  Results save to: $(_nt_outdir)"
    echo "  Settings file:   $NT_CONF"
    echo "                   (open this file to tune timeouts and probe speeds)"
}

_nt_commas() {
    awk -v n="$1" 'BEGIN { s = n ""; o = ""; while (length(s) > 3) { o = "," substr(s, length(s) - 2) o; s = substr(s, 1, length(s) - 3) } print s o }'
}

_nt_status() {
    printf '\r\033[K  %s' "$*" >&2
}

_nt_status_clear() {
    printf '\r\033[K' >&2
}

_nt_to() {
    local s="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout -s KILL "$s" "$@"
    else
        "$@"
    fi
}

_nt_opkts() {
    netstat -ib 2>/dev/null | awk '
        NR == 1 { for (i = 1; i <= NF; i++) if ($i == "Opkts") back = NF - i; next }
        $1 == "en0" && $3 ~ /^<Link/ && back != "" && !done { v = $(NF - back); if (v ~ /^[0-9]+$/) { print v; done = 1 } }'
}

_nt_ouisub() {
    local pf out
    pf=$(mktemp 2>/dev/null || echo "/tmp/nt_pf.$$")
    out=$(mktemp 2>/dev/null || echo "/tmp/nt_ouis.$$")
    { awk '{print $2}' "$1"; [ -n "$2" ] && echo "$2"; } | tr -d ':' | cut -c1-6 | sort -u | sed 's/.*/^& /' > "$pf"
    grep -i -f "$pf" "$3" > "$out" 2>/dev/null
    rm -f "$pf"
    echo "$out"
}

# _nt_portspec [spec]  turns a scannet ports argument into NT_PFLAG/NT_PVAL (nmap args), NT_PCOUNT, NT_PTAG, NT_PMSG, NT_PLABEL.
_nt_portspec() {
    local a="$1" n
    NT_PFLAG="-p"
    case "$a" in
        "")
            NT_PVAL="$NT_PORTS"
            NT_PCOUNT=$(_nt_portcount "$NT_PORTS")
            NT_PTAG="scannet"
            NT_PMSG="port(s) $NT_PORTS"
            NT_PLABEL="$NT_PORTS"
            ;;
        all)
            NT_PVAL="-"
            NT_PCOUNT=65535
            NT_PTAG="scannet_all"
            NT_PMSG="ALL 65,535 ports"
            NT_PLABEL="1-65535"
            ;;
        top*)
            n="${a#top}"
            case "$n" in
                ""|*[!0-9]*) _nt_red "[!] Use top followed by a number, e.g. top1000"; return 1 ;;
            esac
            n=$(printf '%s' "$n" | sed 's/^0*//')
            if [ -z "$n" ] || [ "${#n}" -gt 5 ] || [ "$n" -gt 65535 ]; then
                _nt_red "[!] top# must be a number from 1 to 65535"
                return 1
            fi
            NT_PFLAG="--top-ports"
            NT_PVAL="$n"
            NT_PCOUNT="$n"
            [ "$NT_PCOUNT" -gt 8300 ] && NT_PCOUNT=8300
            NT_PTAG="scannet_top$n"
            NT_PMSG="the $(_nt_commas "$n") most common ports"
            NT_PLABEL="top $n"
            ;;
        *)
            NT_PCOUNT=$(_nt_portcount "$a")
            if [ -z "$NT_PCOUNT" ]; then
                _nt_red "[!] Ports must be numbers from 1 to 65535, e.g. 8080, 22,80,443 or 1-1024"
                return 1
            fi
            NT_PVAL="$a"
            NT_PTAG="scannet_port${a//,/_}"
            NT_PMSG="port(s) $a"
            NT_PLABEL="$a"
            ;;
    esac
    return 0
}

# _nt_netscan tag osmode  osmode: 0 = ports only, 1 = ports plus OS next to each IP, only = OS table
_nt_netscan() {
    local tag="$1" osm="$2" out
    NT_PORTCOUNT="$NT_PCOUNT"
    set -- "$NT_PFLAG" "$NT_PVAL" --min-rate "$NT_RATE"
    [ -n "$NT_HT" ] && set -- "$@" --host-timeout "${NT_HT}s"
    [ "$osm" != "0" ] && set -- "$@" -O --osscan-guess --max-os-tries 1
    out=$(_nt_scan "$@" | _parse_nmap "$NT_NET" "$NT_IP" "$NT_MAC" "$NT_GW" "$NT_PLABEL" "$osm")
    printf '%s\n\n' "$out"
    if [ "$osm" = "only" ]; then
        _nt_save "$tag" "$out"
    else
        _nt_finish "$tag" "$out"
    fi
}

_nt_trace_ok() {
    printf '%s\n' "$1" | grep -Eq '^ *[0-9]+  *[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'
}

_nt_trace_ping() {
    local dst="$1" ttl=1 out hop line found=1
    printf 'traceroute to %s, 20 hops max (via ping)\n' "$dst"
    while [ "$ttl" -le 20 ]; do
        out=$(_nt_to 4 ping -c 1 -t 2 -m "$ttl" "$dst" 2>&1 < /dev/null)
        hop=$(printf '%s\n' "$out" | grep -i -E 'from|exceeded' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        if [ -n "$hop" ]; then
            printf '%2d  %s\n' "$ttl" "$hop"
            found=0
            [ "$hop" = "$dst" ] && break
        else
            printf '%2d  *\n' "$ttl"
        fi
        ttl=$((ttl + 1))
    done
    return "$found"
}

_nt_note() {
    printf '      %s\n' "$*"
}

_nt_trace_err() {
    printf '%s\n' "$1" | _nt_clean | grep -v -E '^traceroute to|^ *[0-9]+ +[0-9]+\.[0-9]+\.|^ *[0-9]+ +\*' | grep . | head -3 | cut -c1-90 | sed 's/^/      /'
}

_nt_private() {
    case "$1" in
        10.*|192.168.*|127.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    esac
    return 1
}

_nt_internet() {
    local c
    command -v curl >/dev/null 2>&1 || return 0
    c=$(curl -s -m 3 --connect-timeout 2 -o /dev/null -w '%{http_code}' https://1.1.1.1 2>/dev/null </dev/null)
    [ -n "$c" ] && [ "$c" != "000" ] && return 0
    _nt_red "[!] No internet connection. $2 needs internet. Check your Wi-Fi or cellular and try again."
    return 1
}
