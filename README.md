# SSTP Pool — Automated Residential SSTP Screener & EdgeTunnel ADD.txt Feed

Zero-cost, public GitHub Actions pipeline that screens live residential VPN Gate SSTP exits with real MS-SSTP TLS handshakes and Scamalytics real-time fraud scoring, publishing an `edgetunnel`-compatible `nodes.txt` to GitHub Pages.

## Priority & Fallback Logic
- **Primary**: If `>= 2` live low-risk residential SSTP exits pass MS-SSTP handshake + Scamalytics scoring, `nodes.txt` outputs **only** the verified residential SSTP global-exit lines (`<edgeHost:port>#<remark>$sstp://vpn:vpn@<ip:port>`).
- **Fallback**: If `< 2` SSTP exits are available, seamlessly falls back 100% to the encrypted `NEBULAGATE_ADD_URL` secret.
- **Zero Cloudflare Worker Risk**: All probing runs on GitHub Actions runners — zero `cloudflare:sockets` usage inside Cloudflare Workers.
