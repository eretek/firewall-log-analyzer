/*! Eretek IT Admin Tools #107 — Firewall Log Analyzer */
ERT.def('107', {
	run: function (v, c) {
		var P = ERT.ports, I = ERT.ip, lines = c.lines(v.log, 50000, 'log'), ev = [], bad = 0, fmt = {};
		var PN = { 1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'icmpv6', 47: 'gre', 50: 'esp' };
		var proto = function (p) { p = String(p || '').toLowerCase().replace(/"/g, ''); return PN[p] || p || '?'; };
		var act = function (a) {
			a = String(a || '').toLowerCase();
			if (/(deny|drop|block|reject|denied|blocked|dropped|teardown-deny|discard|refuse)/.test(a)) { return 'deny'; }
			if (/(allow|accept|pass|permit|built|allowed|accepted|close|start|server-rst|client-rst|timeout)/.test(a)) { return 'allow'; }
			return null;
		};
		var kvp = function (l) { var o = {}, re = /([A-Za-z_][\w.-]*)=("[^"]*"|\S*)/g, m; while ((m = re.exec(l))) { o[m[1].toLowerCase()] = m[2].replace(/^"|"$/g, ''); } return o; };
		var push = function (f, a, s, d, p, sp, dp) {
			a = act(a); if (!a || !I.parse(s) || !I.parse(d)) { bad++; return; }
			fmt[f] = (fmt[f] || 0) + 1; ev.push({ a: a, s: I.fmt(I.parse(s).fam, I.parse(s).v), d: I.fmt(I.parse(d).fam, I.parse(d).v), p: proto(p), sp: sp ? +sp : null, dp: dp ? +dp : null });
		};
		lines.forEach(function (l) {
			var m, o;
			// pfSense / OPNsense filterlog CSV
			if ((m = /filterlog(?:\[\d+\])?:\s*(.*)$/.exec(l))) {
				var f = m[1].split(','), ipv = f[8], off = ipv === '4' ? 0 : (ipv === '6' ? -1 : null);
				if (off === null) { bad++; return; }
				var pr = ipv === '4' ? f[16] : f[12], sIp = ipv === '4' ? f[18] : f[15], dIp = ipv === '4' ? f[19] : f[16], rest = ipv === '4' ? 20 : 17;
				push('pfsense', f[6], sIp, dIp, pr, /tcp|udp/.test(pr) ? f[rest] : null, /tcp|udp/.test(pr) ? f[rest + 1] : null); return;
			}
			// Cisco ASA / FTD
			if ((m = /%(?:ASA|FTD)-\d-(\d{6}):\s*(.*)$/.exec(l))) {
				var x = m[2], q;
				if ((q = /^(Deny|Permit)ted?\s+(\w+)\s+src\s+\S+?:([\da-f.:]+)\/(\d+)\s+dst\s+\S+?:([\da-f.:]+)\/(\d+)/i.exec(x))) { push('asa', q[1], q[3], q[5], q[2], q[4], q[6]); return; }
				if ((q = /^(Deny|Permit)\s+(\w+)\s+src\s+\S+?:([\da-f.:]+)\/(\d+)\s+dst\s+\S+?:([\da-f.:]+)\/(\d+)/i.exec(x))) { push('asa', q[1], q[3], q[5], q[2], q[4], q[6]); return; }
				if ((q = /^access-list\s+\S+\s+(permitted|denied)\s+(\w+)\s+\S+?\/([\da-f.:]+)\((\d+)\)\s*->\s*\S+?\/([\da-f.:]+)\((\d+)\)/i.exec(x))) { push('asa', q[1], q[3], q[5], q[2], q[4], q[6]); return; }
				if ((q = /^Deny\s+(\w+)\s+src\s+\S+?:([\da-f.:]+)\s+dst\s+\S+?:([\da-f.:]+)/i.exec(x))) { push('asa', 'deny', q[2], q[3], q[1]); return; }
				if ((q = /^Built\s+(?:inbound|outbound)\s+(TCP|UDP)\s+connection\s+\d+\s+for\s+\S+?:([\da-f.:]+)\/(\d+).*?\s+to\s+\S+?:([\da-f.:]+)\/(\d+)/i.exec(x))) { push('asa', 'built', q[2], q[4], q[1], q[3], q[5]); return; }
				bad++; return;
			}
			// iptables / nftables / UFW (çekirdek günlüğü)
			if (/\bSRC=[\da-f.:]+\s.*\bDST=/.test(l)) {
				o = kvp(l); var pre = (/\[(UFW [A-Z]+)\]/.exec(l) || [])[1] || (/(DROP|REJECT|BLOCK|DENY|ACCEPT|ALLOW)/i.exec(l.split('SRC=')[0]) || [])[1] || (v.defact === 'allow' ? 'allow' : 'deny');
				push(/UFW/.test(l) ? 'ufw' : 'iptables', pre, o.src, o.dst, o.proto, o.spt, o.dpt); return;
			}
			// Windows Defender Firewall (pfirewall.log)
			if ((m = /^\d{4}-\d{2}-\d{2}\s+[\d:]+\s+(ALLOW|DROP)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/i.exec(l))) { push('windows', m[1], m[3], m[4], m[2], m[5] === '-' ? null : m[5], m[6] === '-' ? null : m[6]); return; }
			// key=value (FortiGate, Sophos, Check Point, genel)
			if (/=/.test(l)) {
				o = kvp(l);
				var s = o.srcip || o.src_ip || o.src || o.source || o.sip, d = o.dstip || o.dst_ip || o.dst || o.destination || o.dip;
				var a = o.action || o.log_subtype || o.act || o.disposition || o.status || o.fw_action;
				if (s && d && a) {
					var dp = o.dstport || o.dst_port || o.dpt || o.dport || o.destination_port || o.service_port, sp = o.srcport || o.src_port || o.spt || o.sport;
					push(o.devid || o.logid ? 'fortigate' : (o.log_component || o.device_name ? 'sophos' : 'kv'), a, s, d, o.proto || o.protocol || o.ip_protocol, sp, dp); return;
				}
			}
			// CSV (başlıksız): action,src,dst,proto,dport
			if ((m = /^(allow|deny|drop|accept|block|permit|reject)[,;\t]\s*([\da-f.:]+)[,;\t]\s*([\da-f.:]+)[,;\t]\s*(\w+)[,;\t]\s*(\d+)?/i.exec(l))) { push('csv', m[1], m[2], m[3], m[4], null, m[5]); return; }
			bad++;
		});
		if (!ev.length) { throw c.fe('log', 'none'); }
		var den = ev.filter(function (e) { return e.a === 'deny'; }), alw = ev.filter(function (e) { return e.a === 'allow'; });
		var isPub = function (a) { var x = I.parse(a), p = x.fam === 4 ? ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255/32', '0.0.0.0/8'] : ['fc00::/7', 'fe80::/10', '::1/128', 'ff00::/8'];
			return !p.some(function (q) { var n = I.parseCidr(q); return n.fam === x.fam && x.v >= n.net && x.v <= n.last; }); };
		var top = function (arr, key, n) { var m = {}; arr.forEach(function (e) { var k = key(e); if (k !== null) { m[k] = (m[k] || 0) + 1; } }); return Object.keys(m).map(function (k) { return [k, m[k]]; }).sort(function (a, b) { return b[1] - a[1] || (a[0] < b[0] ? -1 : 1); }).slice(0, n); };
		var svc = function (port, p) { var e = P.find(+port, p === 'udp' ? 'udp' : 'tcp')[0]; return e ? e.name : '–'; };
		var N = +v.top || 10;
		// Bulgular: port taraması, kaba kuvvet, riskli porta izin
		var scans = [], brute = [], risky = [], bySrc = {};
		den.forEach(function (e) { var b = bySrc[e.s] = bySrc[e.s] || { ports: {}, dst: {}, n: 0 }; b.n++; if (e.dp !== null) { b.ports[e.dp] = (b.ports[e.dp] || 0) + 1; } b.dst[e.d] = 1; });
		Object.keys(bySrc).forEach(function (s) {
			var b = bySrc[s], np = Object.keys(b.ports).length, nd = Object.keys(b.dst).length;
			if (np >= 10) { scans.push([s, np, nd, b.n]); }
			Object.keys(b.ports).forEach(function (p) { if (b.ports[p] >= 20 && { 21: 1, 22: 1, 23: 1, 25: 1, 110: 1, 143: 1, 445: 1, 1433: 1, 3306: 1, 3389: 1, 5900: 1 }[p]) { brute.push([s, p + ' (' + svc(p, 'tcp') + ')', b.ports[p]]); } });
		});
		var rk = {};
		alw.forEach(function (e) { if (e.dp !== null && P.crit[e.dp] && isPub(e.s)) { var k = e.s + '→' + e.d + ':' + e.dp; rk[k] = (rk[k] || 0) + 1; } });
		Object.keys(rk).forEach(function (k) { var p = k.split(':').pop(); risky.push([k.split('→')[0], k.split('→')[1].replace(/:\d+$/, ''), p + ' (' + svc(p, 'tcp') + ')', rk[k]]); });
		var msgs = [], tables = [];
		msgs.push([den.length ? 'info' : 'ok', c.t('sum', { n: ev.length, a: alw.length, d: den.length })]);
		if (risky.length) { msgs.push(['err', c.t('mRisky', { n: risky.length })]); }
		if (scans.length) { msgs.push(['warn', c.t('mScan', { n: scans.length })]); }
		if (brute.length) { msgs.push(['warn', c.t('mBrute', { n: brute.length })]); }
		if (bad) { msgs.push(['warn', c.t('gaps', { n: bad })]); }
		msgs.push(['info', c.t('local')]);
		if (risky.length) { tables.push({ h: c.t('h_risky'), cols: [c.t('c_src'), c.t('c_dst'), c.t('c_port'), c.t('c_n')], rows: risky, cls: risky.map(function () { return 'err'; }) }); }
		if (scans.length) { tables.push({ h: c.t('h_scan'), cols: [c.t('c_src'), c.t('c_ports'), c.t('c_dsts'), c.t('c_n')], rows: scans.sort(function (a, b) { return b[1] - a[1]; }).slice(0, 50), cls: scans.map(function () { return 'warn'; }) }); }
		if (brute.length) { tables.push({ h: c.t('h_brute'), cols: [c.t('c_src'), c.t('c_port'), c.t('c_n')], rows: brute.sort(function (a, b) { return b[2] - a[2]; }).slice(0, 50), cls: brute.map(function () { return 'warn'; }) }); }
		var tds = top(den, function (e) { return e.s; }, N);
		tables.push({ h: c.t('h_dsrc', { n: N }), cols: [c.t('c_src'), c.t('c_pub'), c.t('c_n')], rows: tds.map(function (r) { return [r[0], isPub(r[0]) ? c.t('pub') : c.t('priv'), r[1]]; }) });
		var tdp = top(den, function (e) { return e.dp === null ? null : e.dp + '/' + e.p; }, N);
		tables.push({ h: c.t('h_dport', { n: N }), cols: [c.t('c_port'), c.t('c_svc'), c.t('c_n')], rows: tdp.map(function (r) { var q = r[0].split('/'); return [r[0], svc(q[0], q[1]), r[1]]; }) });
		var tap = top(alw, function (e) { return e.dp === null ? null : e.dp + '/' + e.p; }, N);
		if (tap.length) { tables.push({ h: c.t('h_aport', { n: N }), cols: [c.t('c_port'), c.t('c_svc'), c.t('c_n')], rows: tap.map(function (r) { var q = r[0].split('/'); return [r[0], svc(q[0], q[1]), r[1]]; }) }); }
		var tpr = top(ev, function (e) { return e.p + ' · ' + c.t('a_' + e.a); }, 20);
		tables.push({ h: c.t('h_proto'), cols: [c.t('c_proto'), c.t('c_n')], rows: tpr });
		var cols = [c.t('c_act'), c.t('c_src'), c.t('c_dst'), c.t('c_proto'), c.t('c_sport'), c.t('c_port')];
		var rows = ev.map(function (e) { return [c.t('a_' + e.a), e.s, e.d, e.p, e.sp === null ? '' : e.sp, e.dp === null ? '' : e.dp]; });
		var src = Object.keys(ev.reduce(function (m, e) { m[e.s] = 1; return m; }, {})).length;
		return { big: c.t('big', { n: ev.length, d: den.length }), kv: [[c.t('k_lines'), lines.length], [c.t('k_parsed'), ev.length], [c.t('k_gap'), bad], [c.t('k_allow'), alw.length], [c.t('k_deny'), den.length], [c.t('k_src'), src], [c.t('k_fmt'), Object.keys(fmt).map(function (f) { return c.t('f_' + f) + ' (' + fmt[f] + ')'; }).join(', ')]],
			msgs: msgs, tables: tables, x: { csv: { name: 'firewall-log-events', cols: cols, rows: rows } },
			v: { n: ev.length, allow: alw.length, deny: den.length, bad: bad, scans: scans.length, brute: brute.length, risky: risky.length, fmt: Object.keys(fmt).sort() } };
	}
});
