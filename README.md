# mmd-tun (gretun)

GRE + x-ui tunnel manager: Iran servers <-> foreign relays, with a standby second Iran server.

```
user -> domain -> Iran (x-ui tunnel inbound) -> VLESS over GRE -> relay -> location
```

## Requirements
- Root on Ubuntu/Debian, python3, iproute2
- Iran servers: 3x-ui already installed (SQLite database)
- Foreign relays: only GRE is configured there

## Install (Iran server)
```bash
curl -Ls https://raw.githubusercontent.com/HonorPing/mmd-tun/main/gretun.py -o gretun.py && python3 gretun.py
```
Choose **1**, enter the Iran and relay IPs, run the printed command on each relay, then paste your VLESS links and add locations.

After installation run `gretun` to open the menu.

## Menu
| # | Action |
|---|--------|
| 1 | Setup Iran server / add relay |
| 2 | Add or edit locations |
| 3 | Remove location |
| 4 | Second Iran server (join commands + export) |
| 5 | Import (on the second Iran) |
| 6 | Point a Cloudflare DNS record to this Iran server |
| 7 | Status |
| 8 | Restart tunnels |
| 9 | Show join commands |
| 10 | Update script |
| 11 | Uninstall |

## Second Iran server
1. On Iran 1 choose **4** and run the printed commands on the relays.
2. On Iran 2 install x-ui and this script, choose **5** and paste the export code.
3. To switch traffic, choose **6** on the server you want active.

## Notes
- The export code contains your VLESS links. Keep it secret.
- GRE is not encrypted. Use an encrypted VLESS link (Reality, TLS or VLESS Encryption).
- A database backup is saved next to `x-ui.db` before each change.
- Early version: test on a spare server first.
