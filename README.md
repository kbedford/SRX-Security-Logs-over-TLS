# SRX-Security-Logs-over-TLS
SRX Security Logs over TLS to a CentOS Syslog Collector

---

# Sending SRX Security Logs over TLS to a CentOS Syslog Collector

## Why Syslog over TLS?

Traditional syslog over UDP/TCP is clear-text and easy to sniff or tamper with. Syslog over TLS provides:

* **Authentication** (the SRX can validate it’s talking to the right collector),
* **Encryption** (logs aren’t readable on the wire),
* **Integrity** (detects tampering). ([Juniper Networks][1])

Junos supports syslog/TLS for both control-plane logs (`system syslog`) and data-plane/security logs (`security log`). For SRX security logs, TLS is used in **stream mode** and sent as **structured syslog (sd-syslog)**. ([Juniper Networks][2])

---

## Lab Topology

* **SRX (log source)**: 15.15.15.1
* **CentOS collector**: 15.15.15.2 (collector IP shown establishing TCP sessions)
* **TLS syslog port**: 5514 in your config (6514 is the IANA-registered default, but any TCP port works if both sides match). ([Juniper Networks][2])

---

## 1. SRX Configuration (Security Logs over TLS)

You already have the correct baseline for TLS security log streaming. This matches Juniper’s recommended structure. ([Juniper Networks][2])

```set
set security log mode stream
set security log source-interface ge-0/0/3.904

set security log transport protocol tls
set security log transport tls-profile tls-syslog

set security log stream tls-syslog-stream format sd-syslog
set security log stream tls-syslog-stream category all
set security log stream tls-syslog-stream host 10.133.3.14
set security log stream tls-syslog-stream host port 5514

set services ssl initiation profile tls-syslog protocol-version all
set services ssl initiation profile tls-syslog actions ignore-server-auth-failure
set services ssl initiation profile tls-syslog actions crl disable

set security log traceoptions file stream-debug
set security log traceoptions flag all
```

### What each block does

* `mode stream` — SRX sends security events off-box in real time (required for TLS syslog). ([Juniper Networks][2])
* `source-interface` — pins the TLS client source IP.
* `transport protocol tls` — enables TLS for the stream.
* `tls-profile tls-syslog` — ties the stream to an SSL initiation profile (cipher/TLS version/CA trust). ([Juniper Networks][2])
* `stream ... format sd-syslog` — sends RFC5424 structured syslog. ([Juniper Networks][2])
* `host port 5514` — remote collector TCP port.
* `services ssl initiation profile ...` — defines TLS behavior and trust handling for the *client-initiated* TLS connection. ([Juniper Networks][2])
* `traceoptions` — full debug for handshake/streaming.

### Certificates on SRX (quick notes)

TLS syslog relies on PKI. At minimum, the SRX must trust the CA that signed the syslog server cert; for mutual auth, SRX also presents a client cert. ([Juniper Networks][2])
In labs, people often start with:

* a CA cert installed on SRX,
* server cert+key on CentOS,
* `ignore-server-auth-failure` to get initial connectivity, then tighten later.

---

## 2. CentOS Collector Setup (rsyslog with TLS)

Your `netstat` shows the box is listening on **514**, and you’re seeing **garbled #000#034…** payloads in `/var/log/messages`. That’s a classic sign that the server is **not doing TLS** on the port SRX is connecting to, so rsyslog is writing encrypted bytes as if they were plaintext. Fix is to enable a TLS listener on the same port (5514). ([Medium][3])

### 2.1 Install packages

```bash
sudo yum install -y rsyslog rsyslog-gnutls gnutls-utils
```

`rsyslog-gnutls` provides the `gtls` TLS stream driver. ([Medium][3])

### 2.2 Create CA + server cert (self-signed lab example)

```bash
sudo mkdir -p /etc/rsyslog.d/keys
cd /etc/rsyslog.d/keys

# CA key + cert
sudo certtool --generate-privkey --outfile ca-key.pem
sudo chmod 400 ca-key.pem
sudo certtool --generate-self-signed --load-privkey ca-key.pem --outfile ca.pem

# Server key + cert signed by CA
sudo certtool --generate-privkey --outfile server-key.pem
sudo certtool --generate-request --load-privkey server-key.pem --outfile request.pem
sudo certtool --generate-certificate \
  --load-request request.pem \
  --load-ca-certificate ca.pem \
  --load-ca-key ca-key.pem \
  --outfile server-cert.pem
```

These are the same primitives widely used on RHEL/CentOS TLS syslog setups. ([Medium][3])

Copy `ca.pem` to the SRX PKI store (as a trusted CA).

### 2.3 Configure rsyslog TLS listener

Create `/etc/rsyslog.d/rsyslog-tls.conf`:

```conf
# Use gtls and point to certs
global(
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/keys/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/keys/server-cert.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/keys/server-key.pem"
)

# TLS TCP input (use imtcp/gtls)
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.Authmode="anon")

# Listen on the SAME port SRX targets
input(type="imtcp" port="5514")
```

Notes:

* `StreamDriver.Mode="1"` enables TLS.
* `Authmode="anon"` is okay for first bring-up (server presents cert, client doesn’t have to). Tighten to `x509/name` later if you want mutual auth. ([Medium][3])
* If you prefer the standard port, change both SRX and CentOS to **6514**. ([Medium][3])

Restart rsyslog:

```bash
sudo systemctl restart rsyslog
sudo systemctl status rsyslog
```

Open firewall (if enabled):

```bash
sudo firewall-cmd --add-port=5514/tcp --permanent
sudo firewall-cmd --reload
```

---

## 3. Verification

### On CentOS

Check listener:

```bash
ss -lntp | grep 5514
```

Watch incoming logs:

```bash
tail -f /var/log/messages
```

Optional packet check (should show TLS handshake, not plaintext syslog):

```bash
sudo tcpdump -nn -vv tcp port 5514
```

([Medium][3])

### On SRX

Confirm config:

```bash
show security log
show configuration services ssl initiation
```

([Juniper Networks][2])

Useful runtime views:

```bash
show log stream-debug
show security log statistics
```

---

## 4. Troubleshooting (based on your lab output)

### 4.1 “Garbled” logs on CentOS

Example you showed:

```
15.15.15.1 #000#034#000#032#000#027 ...
```

Cause: rsyslog is receiving **TLS ciphertext** on a **non-TLS** listener (often UDP/TCP 514).
Fix: enable TLS listener with `gtls` on the SRX target port (5514) as shown above. ([Medium][3])

### 4.2 SRX “connection busy state CONNECTING… abort”

You saw:

```
RTLOG_CONN_ERROR: connection in busy state CONNECTING for 30 seconds, abort
```

Common causes:

1. **Port mismatch** (SRX uses 5514, server listens only on 514).
2. **Firewall/SELinux dropping 5514/tcp**.
3. **TLS failure** due to missing CA trust or cert mismatch.

Bring-up approach:

* First get the TLS socket established (port + firewall).
* Temporarily keep:

  * `ignore-server-auth-failure`
  * `protocol-version all`
* Then harden (remove ignore, restrict TLS versions/ciphers). ([Juniper Networks][2])

### 4.3 Certificate/CA issues

If the SRX doesn’t trust the server cert:

* The handshake fails, SRX retries, and you’ll see rapid connect/close in `stream-debug`.
* Ensure `ca.pem` is installed on SRX and referenced by the SSL-I profile. ([Juniper Networks][2])

### 4.4 Still no logs?

Checklist:

* `show security log statistics` increasing on SRX.
* `tcpdump` shows TLS handshake on CentOS.
* `ss -lntp` confirms listener on correct port.
* No NAT between SRX source-interface and collector.
* If using mutual auth later, ensure SRX has a client cert/key and rsyslog is set to verify it. ([Juniper Networks][2])

---

## Wrap-up

With `security log mode stream` + `transport protocol tls`, SRX can export high-value security events securely to a Linux collector. The key is aligning **port**, 

**TLS listener**, and **CA trust**. Once the CentOS side is truly TLS-enabled, the encrypted “#000#…” noise disappears and you get clean structured syslog ready for SIEM or Logstash ingestion. ([Juniper Networks][2])

[1]: https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/tls.html "tls | Junos OS | Juniper Networks"
[2]: https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/syslog-over-tls.html "Configure Syslog over TLS | Junos OS | Juniper Networks"
[3]: https://medium.com/%40aranajayavihan/rsyslog-v8-tls-configuration-73716b448b8b "RSYSLOG v8 TLS Configuration | by Arana Jayavihan | Medium"
