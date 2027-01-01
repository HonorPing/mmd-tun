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
This repository is private, so the download needs a GitHub token that can read it:
```bash
curl -fsSL -H "Authorization: Bearer TOKEN" -H "Accept: application/vnd.github.raw" "https://api.github.com/repos/HonorPing/mmd-tun/contents/gretun.py?ref=main" -o gretun.py && python3 gretun.py app
```
Save the same token (one line, `chmod 600`) in `/etc/gretun/gh.token` on every server that runs gretun: then `Update`, the join commands and the second-Iran install command all include it automatically. Without a token the commands fall back to `raw.githubusercontent.com`, which returns 404 for a private repo.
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

## x-ui is the source of truth
The panel reads servers, ports and routes from x-ui on every refresh, and writes only what you change.

## Existing hand-made tunnels
They show up automatically in the menu and mini app, with their inbounds. Nothing is changed until you edit something; gretun never creates or deletes those tunnels.

## Second Iran server
1. On Iran 1 choose **Second Iran & switching** and run the printed commands on the relays.
2. On Iran 2 install x-ui and this script, choose **Copy setup from the first Iran server** and paste the export code.
3. To switch traffic, use **Point domain to THIS server** on the server you want active.

## Trusted SSL
Mini app: Settings -> SSL (or menu **Mini App -> SSL certificate**). Give a domain and a Cloudflare DNS token; no port 80 needed.

## Replace a server
Servers -> **Change server**: give the new IP and SSH password. The tunnel is rebuilt and the x-ui inbounds move to the new IP.

## Automatic failover between two Iran servers
Settings -> Automatic Iran failover (after the second Iran is set up). A watcher on a foreign server connects to both and updates the Cloudflare record when the active one is down or too slow. Log: `journalctl -u gretun-watch -f` on that server.

## Network optimisation
Settings -> Network optimisation: enable BBR (with undo), test the MTU of each tunnel and apply it, or enable BBR on a foreign server over SSH.

## Notes
- The mini app uses a self-signed certificate, so the browser shows a warning.
- The export code contains your VLESS links. Keep it secret.
- GRE is not encrypted. Use an encrypted VLESS link (Reality, TLS or VLESS Encryption).
- A database backup is saved next to `x-ui.db` before each change.
- Early version: test on a spare server first.
