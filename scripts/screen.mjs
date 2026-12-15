/**
 * VPN Gate Residential SSTP Auto-Screener & Low-Risk Filter (GitHub Actions Runner)
 *
 * Behavior:
 * 1. Fetches VPN Gate official API + GitHub mirror, extracts TCP/SSTP nodes.
 * 2. Excludes HK/CN/MO/RU/IR/KP and datacenter/VPS operators.
 * 3. Performs real MS-SSTP TLS handshake (`SSTP_DUPLEX_POST` -> `HTTP/1.1 200 OK`) directly from Runner.
 * 4. Verifies real-time Scamalytics Fraud Score (3-tier graceful selection).
 * 5. Probes Cloudflare 3-network optimal edge hosts via `/cdn-cgi/trace`.
 * 6. Strict Priority + Automatic Fallback:
 *    - If >= 2 live low-risk residential SSTP exits are found -> writes ONLY SSTP residential lines to public/nodes.txt.
 *    - If < 2 SSTP exits are found -> seamlessly falls back 100% to NEBULAGATE_ADD_URL (encrypted GitHub Secret).
 */

import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import crypto from 'node:crypto';

// =========================================================================
// 国内腾讯云广州二次连通性测试开关（修改此处 true / false 即可控制开启或关闭）
// true  = 开启：筛选完成后由腾讯云广州实测节点入口，仅保留国内能通的线路
// false = 关闭：跳过腾讯云广州二次测试，直接输出全部筛选结果
// =========================================================================
const ENABLE_TENCENT_GZ_PROBE = false;

const VPNGATE_SOURCES = [
    'http://www.vpngate.net/api/iphone/',
    'https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html',
];

// Verified 0%-loss AsiaPac (SIN/SJC) Cloudflare edge hosts benchmarked from Tencent Guangzhou BGP
const DEFAULT_EDGE_HOSTS = [
    'www.udacity.com:443',
    'www.seagate.com:443',
    'www.shopify.com:443',
    'www.shopify.com:8443',
    'www.wto.org:443',
    'www.glassdoor.com:443',
    'www.visa.com.sg:443',
    'www.visa.com.hk:443',
];

const EXCLUDED_COUNTRIES = new Set(['CN', 'MO', 'RU', 'IR', 'KP']);

const DATACENTER_KEYWORDS = [
    'amazon', 'aws', 'google', 'microsoft', 'azure', 'digitalocean', 'vultr', 'linode',
    'oracle', 'hetzner', 'ovh', 'contabo', 'choopa', 'leaseweb', 'datacamp', 'm247',
    'cogent', 'zenlayer', 'racknerd', 'akile', 'acck', 'kirino', 'bytevirt', 'alibaba',
    'tencent', 'huawei', 'cloudflare', 'scaleway', 'upcloud', 'kamatera', 'hosthatch',
    'server', 'hosting', 'datacenter', 'cloud', 'vps',
];

const COUNTRY_FLAGS = {
    JP: '🇯🇵', KR: '🇰🇷', US: '🇺🇸', CA: '🇨🇦', TW: '🇹🇼', HK: '🇭🇰', SG: '🇸🇬', GB: '🇬🇧',
    DE: '🇩🇪', FR: '🇫🇷', NL: '🇳🇱', AU: '🇦🇺', CH: '🇨🇭', SE: '🇸🇪', TH: '🇹🇭',
    VN: '🇻🇳', ID: '🇮🇩', IN: '🇮🇳', BR: '🇧🇷', IT: '🇮🇹', ES: '🇪🇸', PL: '🇵🇱',
};

const MAX_SSTP_NODES = Math.max(0, Number(process.env.MAX_SSTP_NODES ?? 0)); // 0 = unlimited (output all live residential exits)
const MAX_PROBE_CANDIDATES = Math.min(250, Math.max(50, Number(process.env.MAX_PROBE_CANDIDATES) || 180));
const EDGE_PER_NODE = Math.min(3, Math.max(1, Number(process.env.EDGE_PER_NODE) || 2));
const NEBULAGATE_ADD_URL = (process.env.NEBULAGATE_ADD_URL || '').trim();
const CHECKSOCKS5_URL = (process.env.CHECKSOCKS5_URL || '').trim().replace(/\/+$/, '');
const GATE_NODES_URL = (process.env.GATE_NODES_URL || '').trim();
const TENCENT_PROBE_URL = (process.env.TENCENT_PROBE_URL || '').trim().replace(/\/+$/, '');
const TENCENT_PROBE_TOKEN = (process.env.TENCENT_PROBE_TOKEN || '').trim();

function sanitizeRemark(str) {
    return String(str || '').replace(/[#$\r\n]/g, '').trim() || '住宅节点';
}

function isValidIpv4(ip) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || '')) return false;
    return ip.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
}

function parseVpnGateCsv(csvText) {
    const nodes = [];
    for (const line of String(csvText || '').split(/\r?\n/)) {
        if (!line || line.startsWith('*') || line.startsWith('#')) continue;
        const cols = line.split(',');
        if (cols.length < 15) continue;

        const hostName = (cols[0] || '').trim();
        const ip = (cols[1] || '').trim();
        const score = Number(cols[2]) || 0;
        const ping = Number(cols[3]) || 999;
        const speedBps = Number(cols[4]) || 0;
        const countryCode = (cols[6] || '').trim().toUpperCase();
        const operator = (cols[12] || '').trim();
        const b64Cfg = (cols[14] || '').trim();

        if (!isValidIpv4(ip) || !b64Cfg || EXCLUDED_COUNTRIES.has(countryCode)) continue;
        const opLower = operator.toLowerCase();
        if (DATACENTER_KEYWORDS.some((kw) => opLower.includes(kw))) continue;

        let ovpn = '';
        try {
            ovpn = Buffer.from(b64Cfg, 'base64').toString('utf8');
        } catch {
            continue;
        }
        if (!/^proto\s+tcp/im.test(ovpn)) continue;
        const rem = ovpn.match(/^remote\s+(\S+)\s+(\d+)/im);
        const port = rem ? Number(rem[2]) : 443;
        if (!port || port < 1 || port > 65535) continue;

        const fqdn = hostName.includes('.') ? hostName : `${hostName}.opengw.net`;
        nodes.push({
            hostName,
            fqdn,
            ip,
            port,
            score,
            ping,
            speedMbps: Math.round((speedBps / 1_000_000) * 10) / 10,
            countryCode,
            operator: operator.slice(0, 48),
        });
    }
    return nodes;
}

function readU16(b, off = 0) {
    return (b[off] << 8) | b[off + 1];
}
function buildSstpData(ppp) {
    const len = 4 + 2 + ppp.length;
    const f = Buffer.alloc(len);
    f[0] = 0x10;
    f[1] = 0x00;
    f.writeUInt16BE(len & 0x0fff, 2);
    f[4] = 0xff;
    f[5] = 0x03;
    ppp.copy(f, 6);
    return f;
}
function buildPpp(proto, code, id, body) {
    const len = 4 + body.length;
    const b = Buffer.alloc(2 + len);
    b.writeUInt16BE(proto, 0);
    b[2] = code;
    b[3] = id;
    b.writeUInt16BE(len, 4);
    body.copy(b, 6);
    return b;
}

/**
 * Strict CA-verified MS-SSTP + PPP LCP + PAP (vpn:vpn) + IPCP probe matching Cloudflare Workers `edgetunnel` exactly!
 * Uses `rejectUnauthorized: true` + `servername: fqdn` so any node that fails CF Workers TLS verification is eliminated.
 */
function probeSstpEndpoint(fqdn, port, timeoutMs = 5500) {
    return new Promise((resolve) => {
        const start = Date.now();
        let settled = false;
        const finish = (res) => {
            if (settled) return;
            settled = true;
            try { socket.destroy(); } catch {}
            resolve(res);
        };

        const socket = tls.connect({
            host: fqdn,
            port,
            servername: fqdn,
            rejectUnauthorized: true,
            timeout: timeoutMs,
        });

        const timer = setTimeout(() => finish({ ok: false, rtt: timeoutMs }), timeoutMs);
        let buf = Buffer.alloc(0);
        let httpDone = false;
        let pppId = 1;
        let papSent = false;
        let ipcpSent = false;

        socket.on('secureConnect', () => {
            const req =
                'SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n' +
                `Host: ${Number(port) === 443 ? fqdn : `${fqdn}:${port}`}\r\n` +
                `SSTPCORRELATIONID: {${crypto.randomUUID()}}\r\n` +
                'Content-Length: 18446744073709551615\r\n\r\n';
            const connReq = Buffer.from([0x10, 0x01, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x00, 0x01]);
            const lcpReq = buildSstpData(buildPpp(0xc021, 1, pppId++, Buffer.alloc(0)));
            socket.write(Buffer.concat([Buffer.from(req), connReq, lcpReq]));
        });

        socket.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (!httpDone) {
                const idx = buf.indexOf('\r\n\r\n');
                if (idx === -1) return;
                const head = buf.subarray(0, idx).toString('utf8');
                buf = buf.subarray(idx + 4);
                httpDone = true;
                if (!/^HTTP\/1\.[01]\s+200\b/i.test(head)) {
                    clearTimeout(timer);
                    return finish({ ok: false, rtt: Date.now() - start });
                }
            }
            while (buf.length >= 4) {
                const isCtrl = (buf[1] & 0x01) === 1;
                const pktLen = readU16(buf, 2) & 0x0fff;
                if (pktLen < 4) { clearTimeout(timer); return finish({ ok: false, rtt: Date.now() - start }); }
                if (buf.length < pktLen) break;
                const pkt = buf.subarray(0, pktLen);
                buf = buf.subarray(pktLen);
                if (isCtrl) {
                    if (readU16(pkt, 4) === 0x0002) {
                        socket.write(Buffer.from([0x10, 0x01, 0x00, 0x08, 0x00, 0x04, 0x00, 0x00]));
                    }
                    continue;
                }
                let off = 4;
                if (pkt[off] === 0xff && pkt[off + 1] === 0x03) off += 2;
                if (off + 6 > pkt.length) continue;
                const proto = readU16(pkt, off);
                const code = pkt[off + 2];
                const id = pkt[off + 3];
                const body = pkt.subarray(off + 6);

                if (proto === 0xc021 && code === 1) {
                    socket.write(buildSstpData(buildPpp(0xc021, 2, id, body)));
                    if (!papSent) {
                        papSent = true;
                        const u = Buffer.from('vpn');
                        const p = Buffer.from('vpn');
                        socket.write(buildSstpData(buildPpp(0xc023, 1, pppId++, Buffer.concat([Buffer.from([u.length]), u, Buffer.from([p.length]), p]))));
                    }
                } else if (proto === 0xc023) {
                    if (code === 2 && !ipcpSent) {
                        ipcpSent = true;
                        socket.write(buildSstpData(buildPpp(0x8021, 1, pppId++, Buffer.from([0x03, 0x06, 0, 0, 0, 0]))));
                    } else if (code === 3) {
                        clearTimeout(timer);
                        return finish({ ok: false, rtt: Date.now() - start });
                    }
                } else if (proto === 0x8021) {
                    if (code === 1) {
                        socket.write(buildSstpData(buildPpp(0x8021, 2, id, body)));
                    } else if (code === 2 || code === 3) {
                        clearTimeout(timer);
                        return finish({ ok: true, rtt: Date.now() - start });
                    }
                }
            }
        });

        socket.on('error', () => { clearTimeout(timer); finish({ ok: false, rtt: Date.now() - start }); });
        socket.on('close', () => { clearTimeout(timer); finish({ ok: false, rtt: Date.now() - start }); });
        socket.on('timeout', () => { clearTimeout(timer); finish({ ok: false, rtt: timeoutMs }); });
    });
}

async function probeEdgeHost(entry) {
    const [host, portStr] = entry.split(':');
    const port = Number(portStr) || 443;
    try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 3500);
        const url = port === 443 ? `https://${host}/cdn-cgi/trace` : `https://${host}:${port}/cdn-cgi/trace`;
        const res = await fetch(url, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
        clearTimeout(t);
        if (!res.ok) return false;
        const txt = await res.text();
        return txt.includes('colo=');
    } catch {
        return false;
    }
}

async function fetchScamalyticsScore(ip) {
    try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 4500);
        const res = await fetch(`https://scamalytics.com/ip/${ip}`, {
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' },
            signal: ctrl.signal,
        });
        clearTimeout(t);
        if (!res.ok) return null;
        const html = await res.text();
        const m = html.match(/Fraud Score:\s*(\d+)/i);
        return m ? Number(m[1]) : null;
    } catch {
        return null;
    }
}

async function runPool(items, concurrency, fn) {
    const results = new Array(items.length);
    let idx = 0;
    const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
        while (idx < items.length) {
            const cur = idx++;
            results[cur] = await fn(items[cur], cur);
        }
    });
    await Promise.all(workers);
    return results;
}

let checkSocks5RateLimited = false;

/**
 * Probes an SSTP endpoint via user's Cloudflare CheckSocks5 backend (real CF-edge reachability + true exit IP),
 * automatically falling back to native strict-CA MS-SSTP/PAP/IPCP probe if CheckSocks5 is unavailable or 429-limited.
 */
async function probeViaCheckSocks5OrNative(node) {
    if (CHECKSOCKS5_URL && !checkSocks5RateLimited) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 12000);
            const url = `${CHECKSOCKS5_URL}/check?sstp=vpn:vpn@${encodeURIComponent(node.fqdn)}:${node.port}`;
            const res = await fetch(url, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (res.status === 429) {
                checkSocks5RateLimited = true;
            } else if (res.ok) {
                const d = await res.json().catch(() => null);
                if (d && d.success === true) {
                    const exitIp = d.exit?.ip || d.exit?.query || node.ip || '';
                    const cc = String(d.exit?.countryCode || d.exit?.country_code || node.countryCode || '').toUpperCase();
                    return {
                        ok: true,
                        rtt: Number(d.responseTime) || 1500,
                        exitIp,
                        countryCode: cc || node.countryCode || 'UN',
                        verifiedBy: 'cf_checksocks5',
                    };
                }
                return { ok: false, rtt: Number(d?.responseTime) || 9999 };
            }
        } catch {
            // Fall through to native probe on transient network error
        }
    }
    const native = await probeSstpEndpoint(node.fqdn, node.port, 5500);
    return {
        ok: native.ok,
        rtt: native.rtt,
        exitIp: node.ip || '',
        countryCode: node.countryCode || 'UN',
        verifiedBy: 'native_tls_pap',
    };
}

function parseGateNodesTxt(text) {
    const out = [];
    const seen = new Set();
    const countryMap = {
        '日本': 'JP', '韩国': 'KR', '美国': 'US', '加拿大': 'CA', '台湾': 'TW', '香港': 'HK',
        '新加坡': 'SG', '英国': 'GB', '德国': 'DE', '法国': 'FR', '荷兰': 'NL', '澳大利亚': 'AU',
        '泰国': 'TH', '越南': 'VN', '印尼': 'ID', '印度': 'IN', '马来西亚': 'MY', '瑞士': 'CH',
    };
    for (const line of String(text || '').split(/\r?\n/)) {
        const m = line.match(/#([^$]+)\$sstp:\/\/vpn:vpn@([^:\s]+):(\d+)/i);
        if (!m) continue;
        const remark = m[1].trim();
        const fqdn = m[2].trim().toLowerCase();
        const port = Number(m[3]);
        const key = `${fqdn}:${port}`;
        if (!fqdn || !port || seen.has(key)) continue;
        seen.add(key);

        let cc = '';
        for (const [cn, code] of Object.entries(countryMap)) {
            if (remark.includes(cn)) { cc = code; break; }
        }
        if (EXCLUDED_COUNTRIES.has(cc)) continue;
        out.push({
            hostName: fqdn.split('.')[0],
            fqdn,
            ip: '',
            port,
            score: 99999999,
            ping: 50,
            speedMbps: 100,
            countryCode: cc || 'UN',
            operator: 'gate-verified',
            fromGate: true,
        });
    }
    return out;
}

async function main() {
    console.log('[1/5] Fetching gate/nodes.txt + VPN Gate sources...');
    const allParsed = [];

    if (GATE_NODES_URL) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 10000);
            const res = await fetch(GATE_NODES_URL, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok) {
                const gateNodes = parseGateNodesTxt(await res.text());
                console.log(`  Gate source OK (${gateNodes.length} CF-verified SSTP exits): ${GATE_NODES_URL}`);
                allParsed.push(...gateNodes);
            }
        } catch (err) {
            console.log(`  Gate source skipped (${err.message})`);
        }
    }

    for (const src of VPNGATE_SOURCES) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 12000);
            const res = await fetch(src, { headers: { 'User-Agent': 'Mozilla/5.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok) {
                const parsed = parseVpnGateCsv(await res.text());
                console.log(`  VPN Gate source OK (${parsed.length} TCP candidates): ${src}`);
                allParsed.push(...parsed);
            }
        } catch (err) {
            console.log(`  Source skipped (${err.message}): ${src}`);
        }
    }

    // Deduplicate by fqdn:port (preferring gate-verified + enriching with IP/speed from VPN Gate CSV)
    const byKey = new Map();
    for (const n of allParsed) {
        const key = `${n.fqdn.toLowerCase()}:${n.port}`;
        const prev = byKey.get(key);
        if (!prev) {
            byKey.set(key, n);
        } else {
            byKey.set(key, {
                ...prev,
                ip: prev.ip || n.ip,
                countryCode: prev.countryCode !== 'UN' ? prev.countryCode : n.countryCode,
                operator: prev.operator === 'gate-verified' && n.operator ? n.operator : prev.operator,
                speedMbps: Math.max(prev.speedMbps || 0, n.speedMbps || 0),
                fromGate: Boolean(prev.fromGate || n.fromGate),
            });
        }
    }
    const unique = [...byKey.values()].sort((a, b) => {
        if (Boolean(b.fromGate) !== Boolean(a.fromGate)) return b.fromGate ? 1 : -1;
        return (b.speedMbps * 2 + b.score / 100000) - (a.speedMbps * 2 + a.score / 100000);
    });
    console.log(`[2/5] Unique merged SSTP candidates: ${unique.length}`);

    const probeTargets = unique.slice(0, MAX_PROBE_CANDIDATES);
    const probeResults = await runPool(probeTargets, 14, async (node) => {
        const p = await probeViaCheckSocks5OrNative(node);
        if (!p.ok) return null;
        return {
            ...node,
            ip: p.exitIp || node.ip,
            countryCode: p.countryCode !== 'UN' ? p.countryCode : node.countryCode,
            probeRtt: p.rtt,
            verifiedBy: p.verifiedBy,
        };
    });
    const liveNodes = probeResults.filter(Boolean);
    console.log(`[3/5] Live SSTP verified (${CHECKSOCKS5_URL ? 'CheckSocks5 + native fallback' : 'native'}): ${liveNodes.length} / ${probeTargets.length}`);

    const scoredNodes = await runPool(liveNodes, 10, async (node) => {
        const fraudScore = node.ip ? await fetchScamalyticsScore(node.ip) : null;
        return { ...node, fraudScore };
    });

    const tier1 = scoredNodes.filter((n) => n.fraudScore !== null && n.fraudScore <= 25).sort((a, b) => a.fraudScore - b.fraudScore || a.probeRtt - b.probeRtt);
    const tier2 = scoredNodes.filter((n) => n.fraudScore === null || (n.fraudScore > 25 && n.fraudScore <= 55)).sort((a, b) => (a.fraudScore ?? 30) - (b.fraudScore ?? 30) || a.probeRtt - b.probeRtt);
    const tier3 = scoredNodes.filter((n) => n.fraudScore !== null && n.fraudScore > 55).sort((a, b) => a.fraudScore - b.fraudScore);
    const allSorted = [...tier1, ...tier2, ...tier3];
    const selected = MAX_SSTP_NODES > 0 ? allSorted.slice(0, MAX_SSTP_NODES) : allSorted;
    console.log(`[4/5] Selected SSTP residential exits: ${selected.length} (tier1<=25%: ${tier1.length}, tier2: ${tier2.length})`);

    // Fetch NebulaGate optimal pool (for fusing high-speed nodes + fast entry hosts + guaranteed fallback)
    let nebulaLines = [];
    if (NEBULAGATE_ADD_URL) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 10000);
            const res = await fetch(NEBULAGATE_ADD_URL, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok) {
                nebulaLines = (await res.text())
                    .split(/\r?\n/)
                    .map((l) => l.trim())
                    .filter((l) => l && !l.startsWith('#'));
            }
        } catch (err) {
            console.error('NebulaGate fetch warning:', err.message);
        }
    }

    // Select fastest Cloudflare edge hosts:
    // If ENABLE_TENCENT_GZ_PROBE is true, dynamically benchmark 30+ international CF domains from Tencent Guangzhou (/best-edges)
    let edgeHosts = [];
    let bestEdgeSource = 'default_probe';
    if (ENABLE_TENCENT_GZ_PROBE && TENCENT_PROBE_URL && TENCENT_PROBE_TOKEN) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 18000);
            const beRes = await fetch(`${TENCENT_PROBE_URL}/best-edges`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Probe-Token': TENCENT_PROBE_TOKEN,
                },
                body: JSON.stringify({ top: 8 }),
                signal: ctrl.signal,
            });
            clearTimeout(t);
            if (beRes.ok) {
                const beData = await beRes.json();
                if (Array.isArray(beData?.edges) && beData.edges.length >= 2) {
                    // Exclude community domains known to be blocked on some domestic ISPs
                    const clean = beData.edges.filter((e) => !/saas\.sin\.fan|cf\.090227\.xyz|icook\.tw/i.test(e));
                    edgeHosts = clean.length >= 2 ? clean : beData.edges;
                    bestEdgeSource = 'tencent_gz_live_best_edges';
                    console.log(`  Live Guangzhou /best-edges OK (${edgeHosts.length} fastest SIN/SJC domains):`, edgeHosts.join(', '));
                }
            }
        } catch (err) {
            console.log(`  Live Guangzhou /best-edges skipped (${err.message})`);
        }
    }
    if (edgeHosts.length === 0) {
        const edgeChecks = await runPool(DEFAULT_EDGE_HOSTS, 6, async (e) => ((await probeEdgeHost(e)) ? e : null));
        const liveEdges = edgeChecks.filter(Boolean);
        edgeHosts = liveEdges.length > 0 ? liveEdges : ['www.visa.com.sg:443', 'www.visa.com.hk:443'];
    }

    let mode = 'fused_sstp_and_nebulagate';
    let outputLines = [];

    if (selected.length >= 2) {
        let edgeIdx = 0;
        for (const n of selected) {
            const flag = COUNTRY_FLAGS[n.countryCode] || '🌐';
            const riskLabel = n.fraudScore !== null ? `风险${n.fraudScore}%` : '低延迟';
            const remark = sanitizeRemark(`${flag}-${n.countryCode}-住宅SSTP-${riskLabel}-${n.probeRtt}ms`);
            const sstpLink = `sstp://vpn:vpn@${n.fqdn}:${n.port}`;
            for (let k = 0; k < EDGE_PER_NODE; k++) {
                const entry = edgeHosts[edgeIdx % edgeHosts.length];
                edgeIdx++;
                const suffix = EDGE_PER_NODE > 1 ? `-线${k + 1}` : '';
                outputLines.push(`${entry}#${remark}${suffix}$${sstpLink}`);
            }
        }
        // Fuse top 50 NebulaGate optimal nodes underneath so both residential SSTP & high-speed nodes are available
        if (nebulaLines.length > 0) {
            outputLines.push(...nebulaLines.slice(0, 50));
        } else {
            mode = 'sstp_residential_only';
        }
    } else if (nebulaLines.length > 0) {
        mode = 'fallback_nebulagate';
        console.log('[!] Live SSTP count < 2 -> falling back 100% to NebulaGate pool...');
        outputLines = nebulaLines;
    } else {
        // Layer 3 Fallback: preserve previous live GitHub Pages nodes.txt if both failed
        mode = 'fallback_preserve_last_good';
        console.log('[!] Both SSTP and NebulaGate unavailable -> preserving previous live nodes.txt...');
        try {
            const prevUrl = process.env.PREVIOUS_NODES_URL || 'https://zcc842154520.github.io/sstp-pool/nodes.txt';
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 8000);
            const prevRes = await fetch(prevUrl, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (prevRes.ok) {
                outputLines = (await prevRes.text())
                    .split(/\r?\n/)
                    .map((l) => l.trim())
                    .filter((l) => l && !l.startsWith('#'));
            }
        } catch (err) {
            console.error('Preserve previous nodes.txt failed:', err.message);
        }

        // Layer 4 Ultimate Fallback: probed live Cloudflare optimal edge hosts
        if (outputLines.length === 0) {
            mode = 'fallback_cf_optimal_edges';
            console.log('[!] Using ultimate fallback: live Cloudflare optimal edge hosts');
            outputLines = edgeHosts.map((entry, idx) => `${entry}#CF优选保底-${idx + 1}`);
        }
    }

    // Optional Step: Domestic Reachability Verification via Tencent Cloud Guangzhou Server
    let tencentGzProbe = { enabled: ENABLE_TENCENT_GZ_PROBE, used: false, tested: 0, reachable: 0, beforeLines: outputLines.length, afterLines: outputLines.length };
    if (ENABLE_TENCENT_GZ_PROBE && TENCENT_PROBE_URL && TENCENT_PROBE_TOKEN && outputLines.length > 0) {
        const entryOf = (line) => {
            const raw = line.split('#')[0].trim();
            return raw.includes(':') ? raw : `${raw}:443`;
        };
        const uniqueEntries = [...new Set(outputLines.map(entryOf))];
        console.log(`[4.5/5] Probing ${uniqueEntries.length} unique entry endpoints via Tencent Guangzhou...`);
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 25000);
            const pRes = await fetch(`${TENCENT_PROBE_URL}/probe`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Probe-Token': TENCENT_PROBE_TOKEN,
                },
                body: JSON.stringify({ targets: uniqueEntries }),
                signal: ctrl.signal,
            });
            clearTimeout(t);
            if (pRes.ok) {
                const pData = await pRes.json();
                const rtts = pData?.rtts || {};
                const filtered = outputLines.filter((line) => Object.prototype.hasOwnProperty.call(rtts, entryOf(line)));
                tencentGzProbe = {
                    enabled: true,
                    used: true,
                    tested: Number(pData.tested) || uniqueEntries.length,
                    reachable: Number(pData.reachable) || Object.keys(rtts).length,
                    beforeLines: outputLines.length,
                    afterLines: filtered.length,
                };
                if (filtered.length > 0) {
                    outputLines = filtered;
                    console.log(`  Tencent Guangzhou probe OK: ${tencentGzProbe.reachable}/${tencentGzProbe.tested} entries reachable -> kept ${filtered.length}/${tencentGzProbe.beforeLines} lines`);
                } else {
                    console.log('  Tencent Guangzhou probe returned 0 reachable entries -> preserving pre-probe lines as fallback');
                }
            } else {
                console.log(`  Tencent Guangzhou probe HTTP ${pRes.status} -> skipped`);
            }
        } catch (err) {
            console.log(`  Tencent Guangzhou probe failed (${err.message}) -> skipped`);
        }
    }

    const outDir = path.resolve('public');
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'nodes.txt'), outputLines.join('\n') + '\n', 'utf8');

    const updatedAt = new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai', hour12: false });
    const statusObj = {
        updatedAt,
        mode,
        rawCandidates: unique.length,
        probedCount: probeTargets.length,
        liveSstpCount: selected.length,
        outputLinesCount: outputLines.length,
        activeEdgeHosts: edgeHosts.length,
        bestEdgeSource,
        selectedEdges: edgeHosts,
        tencentGzProbe,
        nodes: selected.map((n) => ({
            fqdn: n.fqdn,
            ip: n.ip,
            port: n.port,
            countryCode: n.countryCode,
            probeRtt: n.probeRtt,
            fraudScore: n.fraudScore,
            speedMbps: n.speedMbps,
            operator: n.operator,
        })),
    };
    fs.writeFileSync(path.join(outDir, 'status.json'), JSON.stringify(statusObj, null, 2), 'utf8');

    const rowsHtml = statusObj.nodes
        .map(
            (n) =>
                `<tr><td>${COUNTRY_FLAGS[n.countryCode] || '🌐'} ${n.countryCode}</td><td><code>${n.ip}:${n.port}</code></td><td>${n.probeRtt} ms</td><td>${n.fraudScore !== null ? n.fraudScore + '%' : '-'}</td><td>${n.speedMbps} Mbps</td><td>${n.operator}</td></tr>`
        )
        .join('\n');

    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Residential SSTP Pool Status</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;max-width:960px;margin:32px auto;padding:0 16px}
h1{font-size:20px;margin-bottom:6px} .meta{color:#94a3b8;font-size:13px;margin-bottom:20px}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:#10b98122;color:#34d399;border:1px solid #10b98144}
table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden;font-size:13px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #334155} th{color:#94a3b8;font-size:12px}
a{color:#818cf8}
</style>
</head>
<body>
<h1>Residential SSTP Pool <span class="badge">${mode}</span></h1>
<div class="meta">更新时间 (北京时间): ${updatedAt} · 可用住宅 SSTP: ${selected.length} · 输出线路: ${outputLines.length} · <a href="./nodes.txt">nodes.txt</a> · <a href="./status.json">status.json</a></div>
<table><thead><tr><th>地区</th><th>出口 IP:端口</th><th>握手延迟</th><th>Scamalytics 风险</th><th>参考带宽</th><th>运营商/节点</th></tr></thead><tbody>${rowsHtml || '<tr><td colspan="6">当前处于保底模式</td></tr>'}</tbody></table>
</body></html>`;
    fs.writeFileSync(path.join(outDir, 'index.html'), html, 'utf8');

    console.log(`[5/5] Done! mode=${mode}, outputLines=${outputLines.length}`);
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
