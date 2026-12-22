#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
fail(){ echo "ERROR: $*" >&2; exit 1; }
[[ $(id -u) == 0 ]] || fail "Run as root"
for c in python3 openssl ss ip systemctl openvpn; do command -v "$c" >/dev/null || fail "Missing $c"; done
[[ $(uname -m) == x86_64 ]] || fail "Linux amd64 required"
for p in /etc/openvpn-control /var/lib/openvpn-control /usr/local/bin/openvpn-control /etc/systemd/system/openvpn-control.service; do [[ ! -e "$p" ]] || fail "Existing panel: $p"; done
base=/etc/openvpn/server
installer=/root/openvpn-install.sh
[[ -f "$base/server.conf" && -x "$base/easy-rsa/easyrsa" && -f "$base/easy-rsa/pki/index.txt" && -f "$base/easy-rsa/pki/private/ca.key" ]] || fail "Supported EasyRSA installation not found"
systemctl is-active --quiet openvpn-server@server.service || fail "OpenVPN inactive"
dir=$(cd "$(dirname "$0")" && pwd)
bin="$dir/bin/openvpn-control-linux-amd64"
[[ -x "$bin" ]] || fail "Build using bash build.sh or place CI binary in bin/"
[[ -z $(ss -Hlnt "sport = :8989") ]] || fail "TCP 8989 occupied"
mapfile -t settings < <(python3 - "$base" <<'PYCODE'
import pathlib,sys,ipaddress,re,stat,subprocess,ssl
b=pathlib.Path(sys.argv[1])
def rows(p): return [l.split() for l in p.read_text().splitlines() if l.strip() and not l.lstrip().startswith(("#",";"))]
def one(rows,key):
    a=[r[1:] for r in rows if r[0]==key]
    if len(a)!=1: raise ValueError("Expected one "+key)
    return a[0]
def tls_cert(path):
    return ssl.PEM_cert_to_DER_cert(re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",path.read_text(),re.S)[0])
def trusted(path):
    # All executed EasyRSA/installer code and PKI state must remain root controlled.
    st=path.lstat()
    if stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022: raise ValueError("Unsafe ownership or permissions: "+str(path))
s=rows(b/"server.conf")
for p in (b,b/"server.conf",b/"easy-rsa",b/"easy-rsa/easyrsa",b/"easy-rsa/pki",b/"easy-rsa/pki/index.txt",b/"easy-rsa/pki/private",b/"easy-rsa/pki/private/ca.key",b/"easy-rsa/pki/issued",b/"easy-rsa/pki/reqs",b/"ca.crt",b/"easy-rsa/pki/ca.crt"): trusted(p)
if tls_cert(b/"ca.crt")!=tls_cert(b/"easy-rsa/pki/ca.crt"): raise ValueError("Server and PKI CA differ")
proto=one(s,"proto")[0]
if proto not in ("tcp","tcp-server","udp","udp4","tcp4-server"): raise ValueError("Unsupported protocol")
if any(r[0] in ("auth-user-pass-verify","plugin","management-client-auth","verify-client-cert","client-cert-not-required","config","peer-fingerprint") for r in s): raise ValueError("Unsupported authentication or configuration")
mode=b/"easy-rsa/AUTH_MODE_GENERATED"
if mode.exists() and mode.read_text().strip()!="pki": raise ValueError("PKI required")
if one(s,"ca")!=["ca.crt"] or one(s,"crl-verify")!=["crl.pem"]: raise ValueError("Unsupported CA or CRL location")
# Distinguish Nyr by the running configuration and template, not by leftover installer files.
nyr=(b/"client-common.txt").is_file() and any(r==["tls-crypt","tc.key"] for r in s)
if nyr:
    backend="nyr"; template=b/"client-common.txt"; socket="-"
    for p in (template,b/"tc.key"): trusted(p)
    if any(r[0] in ("tls-auth","tls-crypt-v2") for r in s): raise ValueError("Mixed TLS key configuration")
    if one(s,"tls-crypt")!=["tc.key"]: raise ValueError("Unexpected TLS-Crypt key")
    for r in rows(template):
        if r[0] in ("ca","cert","key","tls-crypt","tls-auth","tls-crypt-v2","auth-user-pass","pkcs12","config") or r[0].startswith("<"): raise ValueError("Unsupported client template")
    if not any(r==["client"] for r in rows(template)) or not any(r==["remote-cert-tls","server"] for r in rows(template)): raise ValueError("Missing client TLS directives")
    crl=b/"crl.pem"; st=crl.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022: raise ValueError("Unsafe CRL destination")
    # Nyr's standard systemd unit passes --status and --status-version 2.
    status="/run/openvpn-server/status-server.log"
    pid=int(subprocess.check_output(["systemctl","show","-p","MainPID","--value","openvpn-server@server.service"],text=True))
    if pid<=1: raise ValueError("OpenVPN PID missing")
    args=pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
    if "--status" not in args or args[args.index("--status")+1]!=status or "--status-version" not in args or args[args.index("--status-version")+1]!="2": raise ValueError("Supported systemd status file not found")
    if any(r[0]=="status" and (len(r)<2 or r[1]!=status) for r in s) or any(r[0]=="status-version" and r[1:]!=["2"] for r in s): raise ValueError("Conflicting status configuration")
    st=pathlib.Path(status).lstat()
    if not stat.S_ISREG(st.st_mode): raise ValueError("Status file missing")
    raw=pathlib.Path(status).read_text()
    if not any(l.startswith("HEADER,CLIENT_LIST,") for l in raw.splitlines()) or not raw.rstrip().endswith("END"): raise ValueError("Incomplete status file; retry after next status update")
    # Check that the unencrypted CA private key really matches the live CA.
    ca_pub=subprocess.check_output(["openssl","x509","-in",str(b/"ca.crt"),"-pubkey","-noout"],stderr=subprocess.DEVNULL)
    key_pub=subprocess.check_output(["openssl","pkey","-in",str(b/"easy-rsa/pki/private/ca.key"),"-passin","pass:","-pubout"],stderr=subprocess.DEVNULL)
    if ca_pub!=key_pub: raise ValueError("CA key does not match server CA")
else:
    backend="angristan"; template=b/"client-template.txt"; status="-"
    trusted(template)
    m=one(s,"management")
    if len(m)!=2 or m[1]!="unix" or not m[0].startswith("/"): raise ValueError("Passwordless UNIX socket required")
    socket=m[0]
    if not stat.S_ISSOCK(pathlib.Path(socket).stat().st_mode): raise ValueError("Management socket missing")
remote=one(rows(template),"remote")
if len(remote)!=2 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",remote[0]): raise ValueError("Unsupported remote")
external=int(remote[1]); port=int(one(s,"port")[0]); net=ipaddress.IPv4Network("/".join(one(s,"server")))
if not (1<=external<=65535 and 1<=port<=65535): raise ValueError("Invalid port")
for value in (backend,socket,status,remote[0],external,"tcp" if proto.startswith("tcp") else "udp",port,net): print(value)
PYCODE
)
[[ ${#settings[@]} == 8 ]] || fail "Unsupported configuration"
backend=${settings[0]}
socket=${settings[1]}
status=${settings[2]}
if [[ "$backend" = angristan ]]; then
    [[ -f "$installer" && ! -L "$installer" ]] || fail "Angristan installer missing"
    python3 - "$installer" <<'PYCODE'
import os,sys,stat
s=os.lstat(sys.argv[1])
if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode & 0o022: sys.exit("Unsafe installer ownership or permissions")
PYCODE
    grep -q "github.com/angristan/openvpn-install" "$installer" || fail "Unsupported installer"
    bash "$installer" client add --help | grep -- "--output" >/dev/null || fail "Unsupported CLI"
    bash "$installer" client revoke --help | grep -- "--force" >/dev/null || fail "Unsupported CLI"
else
    installer=""
fi
echo "Detected backend: $backend. Existing VPN and firewall will remain unchanged."
read -r -p "Directories containing .ovpn files (colon-separated, blank to skip): " source_dir </dev/tty
read -r -p "Panel bind IPv4 (blank for localhost; LAN address if desired): " bind </dev/tty
bind=${bind:-127.0.0.1}
python3 - "$bind" <<'PYCODE'
import ipaddress,sys,subprocess,json
addr=ipaddress.IPv4Address(sys.argv[1])
interfaces=json.loads(subprocess.check_output(["ip","-j","-4","addr","show"],text=True))
if addr.is_unspecified or not any(str(addr)==a.get("local") for i in interfaces for a in i.get("addr_info",[])): sys.exit("Bind IP must be a local assigned IPv4 address")
PYCODE
if [[ "$bind" != 127.0.0.1 ]]; then echo "Only use a trusted LAN address; do not forward TCP/8989 from the internet."; fi
read_admin_password() {
    local LC_ALL=C.UTF-8 pass again
    while true; do
        IFS= read -r -s -p "Panel admin password (minimum 8 characters): " pass </dev/tty || fail "Input interrupted"
        echo
        if (( ${#pass} < 8 )); then
            echo "Password too short. Enter at least 8 characters. Try again." >&2
            continue
        fi
        if (( $(printf "%s" "$pass" | wc -c) > 4096 )); then
            echo "Password exceeds 4096 bytes. Try again." >&2
            continue
        fi
        IFS= read -r -s -p "Repeat password: " again </dev/tty || fail "Input interrupted"
        echo
        if [[ "$pass" != "$again" ]]; then
            echo "Passwords differ. Try again." >&2
            continue
        fi
        hash=$(printf "%s" "$pass" | "$bin" hash-password)
        break
    done
}
read_admin_password
read -r -p "Install panel only? [y/N] " confirm </dev/tty
[[ "$confirm" == y || "$confirm" == Y ]] || fail "Cancelled"
install -d -m 0700 /etc/openvpn-control /etc/openvpn-control/tls /var/lib/openvpn-control /var/lib/openvpn-control/profiles
install -m 0755 "$bin" /usr/local/bin/openvpn-control
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:$bind" -keyout /etc/openvpn-control/tls/server.key -out /etc/openvpn-control/tls/server.crt >/dev/null 2>&1
python3 - "$source_dir" "$base" <<'PY'
import pathlib,sys,re,ssl,os,stat
source,base=sys.argv[1:]
for directory in filter(None,source.split(":")):
    for f in pathlib.Path(directory).glob("*.ovpn"):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}",f.stem): continue
        st=f.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size>1048576: continue
        issued=pathlib.Path(base)/"easy-rsa/pki/issued"/(f.stem+".crt")
        if not issued.is_file(): continue
        a=re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",issued.read_text(),re.S)
        body=f.read_text()
        b=re.search(r"<cert>\s*(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)\s*</cert>",body,re.S)
        if not a or not b or ssl.PEM_cert_to_DER_cert(a[0])!=ssl.PEM_cert_to_DER_cert(b[1]): continue
        dest=pathlib.Path("/var/lib/openvpn-control/profiles")/f.name
        if dest.exists(): continue
        with os.fdopen(os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as out: out.write(body)
PY
HASH="$hash" python3 - "$backend" "$installer" "$socket" "$status" "$bind" "${settings[3]}" "${settings[4]}" "${settings[5]}" "${settings[6]}" "${settings[7]}" <<'PY'
import os,sys,json
backend,installer,socket,status,bind,host,external,proto,port,net=sys.argv[1:]
cfg=dict(backend=backend,installer=installer,management_socket="" if socket=="-" else socket,status_file="" if status=="-" else status,profile_dir="/var/lib/openvpn-control/profiles",bind_ip=bind,port=8989,vpn_port=int(port),vpn_proto=proto,vpn_host=host,vpn_net=net,admin_hash=os.environ["HASH"],cert_file="/etc/openvpn-control/tls/server.crt",key_file="/etc/openvpn-control/tls/server.key")
with open("/etc/openvpn-control/config.json","w") as f: json.dump(cfg,f)
with open("/var/lib/openvpn-control/profile-settings.json","w") as f: json.dump(dict(external_host=host,external_port=int(external),verb=3),f)
PY
unset hash
cat >/etc/systemd/system/openvpn-control.service <<'UNIT'
[Unit]
Description=OpenVPN Control (Attach Mode)
After=network.target openvpn-server@server.service
[Service]
Type=simple
ExecStart=/usr/local/bin/openvpn-control
Restart=on-failure
UMask=0077
PrivateTmp=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now openvpn-control.service
systemctl is-active --quiet openvpn-control.service || fail "Panel failed; inspect journalctl -u openvpn-control"
if [[ "$bind" = 127.0.0.1 ]]; then
    echo "Panel installed. From workstation: ssh -L 8989:127.0.0.1:8989 user@server"
else
    echo "Panel installed. Open https://$bind:8989 from the trusted LAN."
fi
echo "Login: admin. No VPN restart performed."
openssl x509 -in /etc/openvpn-control/tls/server.crt -noout -fingerprint -sha256

