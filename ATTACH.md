# Attach Mode — experimental

Supports existing Linux amd64 OpenVPN instances using one of these layouts:

- **Angristan**: `/etc/openvpn/server/client-template.txt`, the supported root-owned CLI installer, EasyRSA PKI, passwordless UNIX management socket. TLS-Crypt v2 is preserved by deferring profile creation to the original installer.
- **Nyr**: `/etc/openvpn/server/client-common.txt`, `tls-crypt tc.key`, EasyRSA PKI, and the systemd `openvpn-server@server.service` version-2 status file at `/run/openvpn-server/status-server.log`. The panel creates client certificates directly through existing EasyRSA and assembles profiles from the existing template and credentials. It does not run other installer scripts found on the machine.

The installer checks the live instance and PKI, imports existing profiles when their embedded certificate matches the issued certificate, and asks for the panel's IPv4 bind address. It makes no VPN configuration, routing, firewall or listener changes and does not restart OpenVPN. Existing management-socket permissions are unchanged. The panel runs as root to manage the PKI. Choose a trusted LAN address only if needed; never forward panel TCP/8989 to the internet. Loopback and an SSH tunnel are the default. Verify the self-signed HTTPS certificate fingerprint shown by the installer.

## Install a tested release

Run in a root shell. Download the two release assets, verify, and extract in a temporary directory:

```bash
work=$(mktemp -d)
cd "$work"
release=https://github.com/MusMat17/OpenVPN-UI-server/releases/download/v0.2.0-attach.2
wget "$release/attach-linux-amd64.tar.gz" "$release/attach-linux-amd64.tar.gz.sha256"
sha256sum -c attach-linux-amd64.tar.gz.sha256 && tar -xzf attach-linux-amd64.tar.gz && sha256sum -c SHA256SUMS && bash attach-ui.sh
```

Enter the directory or colon-separated directories containing existing `.ovpn` profiles (for example `/home/vpnadmin:/root`), then the assigned local IPv4 bind address (blank defaults to loopback), and an admin password of at least 8 characters. Short or mismatched passwords repeat only the password prompts. For loopback, use `ssh -L 8989:127.0.0.1:8989 user@192.168.1.100` and open `https://localhost:8989`. For a LAN bind address, use `https://192.168.1.100:8989` as an example.

To build from source, install Go 1.23 or later, run `bash build.sh`, then `sudo bash attach-ui.sh`. Do not use the native main-branch updater on the experimental Attach build.

## Limitations and maintenance

Only currently valid client-auth certificates are shown. Existing profiles must be imported to download them; the panel does not silently reconstruct missing client credentials. With Nyr, status is updated by OpenVPN (normally every 60 seconds). Last-connected times are recorded from observations made while the panel is running; short unobserved connections and older history are unavailable. A missing, incomplete or stale status file is reported as unavailable. Revocation updates the existing CRL and preserves its owner and permissions. Existing sessions may remain connected until their next authentication; immediate disconnect, temporary blocking and certificate renewal are not supported. The CRL is regenerated for 3650 days in the Nyr backend, matching the upstream installer. If revocation reports failure after modifying the PKI, inspect the index and regenerate/deploy the CRL before retrying; do not assume the client is blocked. Back up the entire existing VPN/PKI privately before write operations. Do not run external PKI tools concurrently with panel writes. No real deployment information is included in examples.
