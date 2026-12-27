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
curl -Ls https://raw.githubusercontent.com/HonorPing/mmd-tun/main/gretun.py -o gretun.py && python3 gretun.py app
```
Open the printed link, then follow the steps: install x-ui, create a tunnel (foreign IP and SSH password), set the tunnel outbound, add inbounds.

After installation run `gretun` for the terminal menu.

## Menu
The top of the screen shows tunnel status and your locations.

- **Mini App** - web panel (Persian / English). Start it to get the link and a new random password
1. **Inbounds** - add, edit, remove
2. **Outbounds** - add a relay, change its VLESS link, show install commands
3. **Second Iran & switching** - export code, point the domain to this server
4. **Tools** - restart tunnels, update, uninstall

## Foreign server over SSH
In the mini app, give the SSH user and password when adding an outbound (or use **Build tunnel on foreign** on its card). The panel copies this script there and runs `join`. The password is not stored.

## Speed test
Measures download, upload and delay of every outbound through a temporary Xray (x-ui is not touched).

## Existing hand-made setup
**Manage my current setup as it is** reads your GRE tunnels and x-ui without changing anything. When you later add, edit or remove an inbound, only those ports change (removed inbounds are disabled, not deleted).

Choose **Import the existing setup of this server**. It reads the tunnel inbounds, routing and VLESS outbounds from x-ui, builds new GRE tunnels next to the old ones, and switches x-ui only after they respond. Your inbounds are kept (name, traffic counters, limits); only their routing changes.

## Second Iran server
1. On Iran 1 choose **Second Iran & switching** and run the printed commands on the relays.
2. On Iran 2 install x-ui and this script, choose **Copy setup from the first Iran server** and paste the export code.
3. To switch traffic, use **Point domain to THIS server** on the server you want active.

## Notes
- The mini app uses a self-signed certificate, so the browser shows a warning.
- The export code contains your VLESS links. Keep it secret.
- GRE is not encrypted. Use an encrypted VLESS link (Reality, TLS or VLESS Encryption).
- A database backup is saved next to `x-ui.db` before each change.
- Early version: test on a spare server first.
