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

const VPNGATE_SOURCES = [
    'http://www.vpngate.net/api/iphone/',
    'https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html',
];

const DEFAULT_EDGE_HOSTS = [
    'saas.sin.fan:443',
    'cf.090227.xyz:443',
    'cloudflare.182682.xyz:443',
    'icook.tw:443',
    'www.visa.com.sg:443',
    'www.visa.com.hk:443',
    'time.is:443',
    'saas.sin.fan:8443',
    'cf.090227.xyz:8443',
    'icook.tw:8443',
];

const EXCLUDED_COUNTRIES = new Set(['HK', 'CN', 'MO', 'RU', 'IR', 'KP']);

const DATACENTER_KEYWORDS = [
    'amazon', 'aws', 'google', 'microsoft', 'azure', 'digitalocean', 'vultr', 'linode',
    'oracle', 'hetzner', 'ovh', 'contabo', 'choopa', 'leaseweb', 'datacamp', 'm247',
    'cogent', 'zenlayer', 'racknerd', 'akile', 'acck', 'kirino', 'bytevirt', 'alibaba',
    'tencent', 'huawei', 'cloudflare', 'scaleway', 'upcloud', 'kamatera', 'hosthatch',
    'server', 'hosting', 'datacenter', 'cloud', 'vps',
];

const COUNTRY_FLAGS = {
    JP: '🇯🇵', KR: '🇰🇷', US: '🇺🇸', CA: '🇨🇦', TW: '🇹🇼', SG: '🇸🇬', GB: '🇬🇧',
    DE: '🇩🇪', FR: '🇫🇷', NL: '🇳🇱', AU: '🇦🇺', CH: '🇨🇭', SE: '🇸🇪', TH: '🇹🇭',
    VN: '🇻🇳', ID: '🇮🇩', IN: '🇮🇳', BR: '🇧🇷', IT: '🇮🇹', ES: '🇪🇸', PL: '🇵🇱',
};

const MAX_SSTP_NODES = Math.min(40, Math.max(2, Number(process.env.MAX_SSTP_NODES) || 20));
const EDGE_PER_NODE = Math.min(3, Math.max(1, Number(process.env.EDGE_PER_NODE) || 2));
const NEBULAGATE_ADD_URL = (process.env.NEBULAGATE_ADD_URL || '').trim();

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

        nodes.push({
            hostName,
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

/**
 * Real MS-SSTP TLS handshake probe directly from Node.js TLS socket.
 */
function probeSstpEndpoint(ip, port, timeoutMs = 4500) {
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
            host: ip,
            port,
            rejectUnauthorized: false,
            timeout: timeoutMs,
        });

        const timer = setTimeout(() => finish({ ok: false, rtt: timeoutMs }), timeoutMs);

        socket.on('secureConnect', () => {
            const req =
                'SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n' +
                `Host: ${ip}:${port}\r\n` +
                `SSTPCORRELATIONID: {${crypto.randomUUID()}}\r\n` +
                'Content-Length: 18446744073709551615\r\n\r\n';
            socket.write(req);
        });

        socket.on('data', (chunk) => {
            clearTimeout(timer);
            const head = chunk.toString('utf8', 0, Math.min(chunk.length, 128));
            const ok = /^HTTP\/1\.[01]\s+200\b/i.test(head);
            finish({ ok, rtt: Date.now() - start });
        });

        socket.on('error', () => {
            clearTimeout(timer);
            finish({ ok: false, rtt: Date.now() - start });
        });

        socket.on('timeout', () => {
            clearTimeout(timer);
            finish({ ok: false, rtt: timeoutMs });
        });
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

async function main() {
    console.log('[1/5] Fetching VPN Gate sources...');
    const allParsed = [];
    for (const src of VPNGATE_SOURCES) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 12000);
            const res = await fetch(src, { headers: { 'User-Agent': 'Mozilla/5.0' }, signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok) {
                const parsed = parseVpnGateCsv(await res.text());
                console.log(`  Source OK (${parsed.length} TCP candidates): ${src}`);
                allParsed.push(...parsed);
            }
        } catch (err) {
            console.log(`  Source skipped (${err.message}): ${src}`);
        }
    }

    const byIp = new Map();
    for (const n of allParsed) {
        if (!byIp.has(n.ip) || n.speedMbps > byIp.get(n.ip).speedMbps) byIp.set(n.ip, n);
    }
    const unique = [...byIp.values()].sort((a, b) => (b.speedMbps * 2 + b.score / 100000) - (a.speedMbps * 2 + a.score / 100000));
    console.log(`[2/5] Unique residential TCP candidates: ${unique.length}`);

    const probeTargets = unique.slice(0, 60);
    const probeResults = await runPool(probeTargets, 12, async (node) => {
        const p = await probeSstpEndpoint(node.ip, node.port, 4500);
        return p.ok ? { ...node, probeRtt: p.rtt } : null;
    });
    const liveNodes = probeResults.filter(Boolean);
    console.log(`[3/5] Live MS-SSTP handshake passed: ${liveNodes.length} / ${probeTargets.length}`);

    const scoredNodes = await runPool(liveNodes.slice(0, 35), 8, async (node) => {
        const fraudScore = await fetchScamalyticsScore(node.ip);
        return { ...node, fraudScore };
    });

    const tier1 = scoredNodes.filter((n) => n.fraudScore !== null && n.fraudScore <= 25).sort((a, b) => a.fraudScore - b.fraudScore || a.probeRtt - b.probeRtt);
    const tier2 = scoredNodes.filter((n) => n.fraudScore === null || (n.fraudScore > 25 && n.fraudScore <= 55)).sort((a, b) => (a.fraudScore ?? 30) - (b.fraudScore ?? 30) || a.probeRtt - b.probeRtt);
    const tier3 = scoredNodes.filter((n) => n.fraudScore !== null && n.fraudScore > 55).sort((a, b) => a.fraudScore - b.fraudScore);
    const selected = [...tier1, ...tier2, ...tier3].slice(0, MAX_SSTP_NODES);
    console.log(`[4/5] Selected SSTP residential exits: ${selected.length} (tier1<=25%: ${tier1.length}, tier2: ${tier2.length})`);

    // Probe Cloudflare 3-network optimal edge hosts
    const edgeChecks = await runPool(DEFAULT_EDGE_HOSTS, 6, async (e) => ((await probeEdgeHost(e)) ? e : null));
    const liveEdges = edgeChecks.filter(Boolean);
    const edgeHosts = liveEdges.length > 0 ? liveEdges : DEFAULT_EDGE_HOSTS;

    let mode = 'sstp_residential_only';
    let outputLines = [];

    if (selected.length >= 2) {
        let edgeIdx = 0;
        for (const n of selected) {
            const flag = COUNTRY_FLAGS[n.countryCode] || '🌐';
            const riskLabel = n.fraudScore !== null ? `风险${n.fraudScore}%` : '低延迟';
            const remark = sanitizeRemark(`${flag}-${n.countryCode}-住宅SSTP-${riskLabel}-${n.probeRtt}ms`);
            const sstpLink = `sstp://vpn:vpn@${n.ip}:${n.port}`;
            for (let k = 0; k < EDGE_PER_NODE; k++) {
                const entry = edgeHosts[edgeIdx % edgeHosts.length];
                edgeIdx++;
                const suffix = EDGE_PER_NODE > 1 ? `-线${k + 1}` : '';
                outputLines.push(`${entry}#${remark}${suffix}$${sstpLink}`);
            }
        }
    } else {
        mode = 'fallback_nebulagate';
        console.log('[!] Live SSTP count < 2 -> falling back to NEBULAGATE_ADD_URL...');
        if (NEBULAGATE_ADD_URL) {
            try {
                const ctrl = new AbortController();
                const t = setTimeout(() => ctrl.abort(), 10000);
                const res = await fetch(NEBULAGATE_ADD_URL, { headers: { 'User-Agent': 'SSTP-Pool/1.0' }, signal: ctrl.signal });
                clearTimeout(t);
                if (res.ok) {
                    outputLines = (await res.text())
                        .split(/\r?\n/)
                        .map((l) => l.trim())
                        .filter((l) => l && !l.startsWith('#'));
                }
            } catch (err) {
                console.error('Fallback NebulaGate fetch failed:', err.message);
            }
        }

        // Layer 3 Fallback: preserve previous live GitHub Pages nodes.txt if NebulaGate also failed
        if (outputLines.length === 0) {
            mode = 'fallback_preserve_last_good';
            console.log('[!] NebulaGate empty/unreachable -> preserving previous live nodes.txt...');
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
        }

        // Layer 4 Ultimate Fallback: probed live Cloudflare 3-network optimal edge hosts (pairs with dns.921219.xyz)
        if (outputLines.length === 0) {
            mode = 'fallback_cf_optimal_edges';
            console.log('[!] Using ultimate fallback: live Cloudflare 3-network optimal edge hosts');
            outputLines = edgeHosts.map((entry, idx) => `${entry}#CF三网优选保底-${idx + 1}`);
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
        nodes: selected.map((n) => ({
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
