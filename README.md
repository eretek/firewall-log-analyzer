# Firewall Log Analyzer

Paste firewall logs: allow/deny counts, top blocked sources and ports, port-scan and brute-force suspects, and allowed traffic from the internet to risky ports. iptables, UFW, FortiGate, Sophos, Cisco ASA, pfSense, Windows. In your browser.

## Try it live

- [Türkçe](https://siberguvenlik.eretek.com/araclar/firewall-log-analizi)
- [English](https://siberguvenlik.eretek.com/en/tools/firewall-log-analyzer)
- [Deutsch](https://siberguvenlik.eretek.com/de/werkzeuge/firewall-log-analyse)
- Demo on GitHub Pages: <https://eretek.github.io/firewall-log-analyzer/>

![Firewall Log Analyzer: the worked example in the English interface](docs/screenshot.png)

## What it does

Summarises thousands of firewall log lines in seconds and surfaces the events that need attention.

Firewall logs are the first source for troubleshooting and incident review, but raw lines are unreadable: vendors use different formats and the important event is buried among hundreds of repeats. The tool recognises mixed formats in a single paste: iptables/nftables and UFW kernel logs, FortiGate and Sophos key=value logs, Cisco ASA/FTD syslog messages, pfSense/OPNsense filterlog, Windows Defender Firewall pfirewall.log and simple CSV.

The result shows allow and deny counts, the most blocked sources, the most targeted ports (with service names), the protocol breakdown and three kinds of findings: a source probing 10 or more different ports (port scan), 20 or more denied attempts from one source against SSH, RDP, SMB or database ports (brute force), and allowed connections from public IPs to risky ports such as RDP, SMB or databases. Logs are processed in the browser; no IP data is sent anywhere.

## Where it helps

Use it for first-pass triage in incident response, checking what a new rule blocks, weekly firewall reviews, quickly reading logs from small devices that do not feed a SIEM, and preparing audit evidence. Long-term monitoring and correlation need a SIEM.

## How to use it

1. Paste the logs (up to 50,000 lines); lines from different devices can be mixed.
2. Optionally choose how many rows the top lists show and the default action for iptables lines without one.
3. Press Run; start with the red findings and download the normalised events as CSV.

### Fields

| Field | Description |
|---|---|
| Firewall logs | iptables/UFW, FortiGate, Sophos, Cisco ASA, pfSense, Windows pfirewall.log, CSV. |
| Top N | Number of rows in the top lists. |
| iptables lines without action | Action assumed when the log prefix has no DROP/ACCEPT. |

## Example input

Press **Fill in example** in the tool to load this input.

| Input | Value |
|---|---|
| Top N | `10` |
| iptables lines without action | `Count as denied` |

**Firewall logs**

```text
Dec 19 10:00:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40000 DPT=21 WINDOW=1024 SYN
Dec 19 10:01:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40001 DPT=22 WINDOW=1024 SYN
Dec 19 10:02:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40002 DPT=23 WINDOW=1024 SYN
Dec 19 10:03:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40003 DPT=25 WINDOW=1024 SYN
Dec 19 10:04:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40004 DPT=80 WINDOW=1024 SYN
Dec 19 10:05:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40005 DPT=110 WINDOW=1024 SYN
Dec 19 10:06:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40006 DPT=139 WINDOW=1024 SYN
Dec 19 10:07:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40007 DPT=443 WINDOW=1024 SYN
Dec 19 10:08:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40008 DPT=445 WINDOW=1024 SYN
Dec 19 10:09:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40009 DPT=1433 WINDOW=1024 SYN
Dec 19 10:10:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40010 DPT=3306 WINDOW=1024 SYN
Dec 19 10:11:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.66 DST=203.0.113.20 LEN=44 TTL=241 PROTO=TCP SPT=40011 DPT=3389 WINDOW=1024 SYN
date=2026-12-19 time=10:15:00 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51000 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:01 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51001 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:02 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51002 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:03 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51003 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:04 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51004 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:05 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51005 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:06 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51006 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:07 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51007 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:08 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51008 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:09 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51009 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:10 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51010 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:11 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51011 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:12 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51012 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:13 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51013 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:14 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51014 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:15 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51015 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:16 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51016 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:17 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51017 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:18 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51018 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:19 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51019 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:20 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51020 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
date=2026-12-19 time=10:15:21 devname="FG-HQ" devid="FG100F0000000000" type="traffic" subtype="forward" action="deny" srcip=192.0.2.44 srcport=51021 dstip=203.0.113.20 dstport=22 proto=6 service="SSH"
Dec 19 10:20:11 asa01 : %ASA-6-302013: Built inbound TCP connection 88123 for outside:203.0.113.99/53211 (203.0.113.99/53211) to inside:10.10.5.20/3389 (203.0.113.21/3389)
Dec 19 10:20:12 asa01 : %ASA-4-106023: Deny tcp src outside:203.0.113.77/41000 dst inside:10.10.5.20/445 by access-group "OUTSIDE_IN" [0x0, 0x0]
Dec 19 10:21:00 pfsense filterlog[123]: 5,,,1000000103,igb0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.150,203.0.113.20,50123,443,0,S,123,,64240,,mss
Dec 19 10:21:01 pfsense filterlog[123]: 5,,,1000000103,igb0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.151,203.0.113.20,50124,443,0,S,123,,64240,,mss
Dec 19 10:21:05 pfsense filterlog[123]: 7,,,1000000105,igb0,match,block,in,4,0x0,,240,0,0,none,17,udp,40,198.51.100.9,203.0.113.20,5353,161,20
2026-12-19 10:22:00 DROP UDP 10.10.5.31 10.10.5.255 137 137 78 - - - - - - - RECEIVE
2026-12-19 10:22:03 ALLOW TCP 10.10.5.31 10.10.5.10 52100 445 0 - 0 0 0 - - - SEND
bu satır tanınmayan bir biçimde
```

**Expected result:** 41 events (5 formats): 37 denied, 4 allowed. 198.51.100.66 probed 12 different ports (port-scan suspect); 192.0.2.44 was denied 22 times on SSH (brute-force suspect); an allowed connection from 203.0.113.99 to 10.10.5.20:3389 (RDP) is red. One line was not recognised.

## Method and assumptions

Each line is parsed by its format signature (filterlog CSV field order, %ASA message ID, SRC=/DST= keys, pfirewall.log columns, keys such as srcip/src_ip/dstport) and normalised to action, source, destination, protocol, source and destination port. ASA 302013 'Built' messages count as allowed, 106023/106001/106015 as denied.

Port scan: 10 or more distinct destination ports in denied traffic from one source. Brute force: 20 or more denies from one source against FTP, SSH, Telnet, SMTP, POP3, IMAP, SMB, MSSQL, MySQL, RDP or VNC. Risky permit: an allowed connection from a public IP to a port that is actively exploited on the internet (see the TCP/UDP Port Reference).

## Limits and common mistakes

- Timestamps and session durations are not analysed; thresholds are fixed. Palo Alto CSV, Check Point and custom formats are read only if they match the generic key=value pattern. Post-NAT addresses are assessed as written in the log.

## FAQ

### How do I read a UFW BLOCK log line?

SRC is the source IP, DST the destination IP, PROTO the protocol, SPT the source port and DPT the destination port. IN=eth0 is the inbound interface. [UFW BLOCK] means the packet was blocked by a rule or the default policy.

### What is the difference between action=close and action=deny in FortiGate?

deny: blocked by policy. close / timeout / server-rst / client-rst: how an allowed session ended. The tool counts those values as allowed.

### What does Cisco ASA message 106023 mean?

A packet was denied by the ACL bound with access-group; the line contains source and destination interface:address/port and the ACL name. 302013 reports that a new permitted TCP connection was built.

### How do I spot a port scan in firewall logs?

Many connections from the same source to many different destination ports in a short time, most of them denied, is a typical scan. Every internet-facing IP receives thousands of scans a day; what matters are allowed and unexpected connections.

### Are my logs sent to your server?

No. Parsing and summarising happen entirely in your browser with JavaScript; the page sends no request containing log content. On shared computers, close the page when you are done.

## Related tools

- [Open Port Risk Analyzer](https://siberguvenlik.eretek.com/en/tools/open-port-risk-analyzer)
- [All 109 Eretek IT tools](https://eretek.com/en/tools)

## Run it locally

The tool is plain HTML, CSS and JavaScript with no build step and no dependencies.

```bash
git clone https://github.com/eretek/firewall-log-analyzer.git
cd firewall-log-analyzer
node scripts/serve.js        # or: python3 -m http.server 8080
```

Open <http://127.0.0.1:8080/>. Add `?lang=tr` or `?lang=de` for Turkish or German; without it the page follows the browser language and falls back to English. You can also open `index.html` directly from disk.

Run the tests (Node.js 18 or later):

```bash
node test/run.js    # or: npm test
```

The tests run the tool's own fixtures and the worked examples in all three languages without a browser.

## How it works

All processing happens in your browser. The tool makes no network requests, uses no cookies or browser storage, and does not upload anything you paste.

No server-side component is needed. The version on the Eretek website renders the same page through a private WordPress plugin; that plugin only produces the page markup and is not part of this repository.

| Path | Purpose |
|---|---|
| `index.html` | Page shell |
| `src/app.js` | Builds the page in Turkish, English or German from `src/data.js` |
| `src/data.js` | Field definitions, examples and all texts in three languages |
| `src/core.js` | Shared runtime: validation, number formats, result rendering, CSV/ICS export |
| `src/tool.js` | The calculation or analysis for this tool |
| `docs/screenshot.png` | Screenshot used in this README |
| `src/lib/ip.js` | IPv4/IPv6 library (BigInt) |
| `src/lib/ports.js` | TCP/UDP port knowledge base and exposure verdicts |
| `src/tools.css`, `src/page.css` | Styles |
| `test/run.js`, `test/cases.json` | Headless tests |

## License and attribution

This tool is released under the [Eretek Website Attribution License](LICENSE). You may use, modify and redistribute it, including commercially. If you make it available on a website or web application, show a visible, clickable credit linking to https://eretek.com/ on every page where the tool is available, for example:

```html
<a href="https://eretek.com/">Powered by Eretek</a>
```

You may add `rel="nofollow"` to the link. Keep the copyright notice and license text in copies and redistributions.
