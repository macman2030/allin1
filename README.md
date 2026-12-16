# Allin1 — all-in-one server manager for Ubuntu 24.04 and 26.04

Allin1 is a single interactive Bash script that sets up and runs a private server on **Ubuntu 24.04 or 26.04 LTS (Long-Term Support)**. From one menu you can install and manage:

- **Jitsi Meet** — private video meetings (in Docker)
- **ownCloud Infinite Scale (oCIS)** — files and web office, with optional Collabora, Apache Tika search and ClamAV antivirus
- **VPN (Virtual Private Network)** — WireGuard *or* OpenVPN, one at a time
- **Server security** — OS (Operating System) hardening, fail2ban, and an SSH (Secure Shell) "VPN-only" lockdown
- **Rollback** — remove any part, or return the server to a fresh state

The current version is **V11.0** (`Allin1.V11.sh`). Inside the script it calls itself `jitsi-wg-manager.sh`.

**User guide:** [read it online](https://macman2030.github.io/allin1/), or download [`Allin1 V11 User Guide.html`](Allin1%20V11%20User%20Guide.html) and open it in a browser.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Menu overview](#menu-overview)
- [New in V11: client-to-client on/off](#new-in-v11-client-to-client-onoff)
- [Updating to a newer version](#updating-to-a-newer-version)
- [Uninstalling](#uninstalling)
- [Troubleshooting](#troubleshooting)
- [Files in this repository](#files-in-this-repository)
- [What the V11 tests did and did not cover](#what-the-v11-tests-did-and-did-not-cover)
- [Files the script creates on your server](#files-the-script-creates-on-your-server)
- [Credits and licences](#credits-and-licences)
- [Disclaimer](#disclaimer)

## Requirements

- Ubuntu 24.04 LTS or 26.04 LTS (other versions are refused unless you pass `--force-os`, at your own risk). 26.04 is accepted but has been tested less than 24.04
- Root access (`sudo`)
- An interactive terminal (TTY (teletypewriter)), for example a normal SSH session — the script will not run through a pipe or cron
- Internet access to download packages and Docker images
- For Jitsi Meet or ownCloud with trusted certificates: a domain name pointing to the server (one per app; ownCloud with Collabora needs two), and ports 80 and 443 reachable — including in your hosting provider's cloud firewall
- For ownCloud: at least 2 GB of RAM (Random Access Memory); under 4 GB it warns you. With two-factor login (Keycloak), about 5 GB and one more domain

## Quick start

Download the script and its checksum, check it, then run it:

```bash
curl -fsSLO https://raw.githubusercontent.com/macman2030/allin1/main/Allin1.V11.sh
curl -fsSLO https://raw.githubusercontent.com/macman2030/allin1/main/Allin1.V11.sh.sha256
sha256sum -c Allin1.V11.sh.sha256      # must print: Allin1.V11.sh: OK
sudo bash Allin1.V11.sh
```

If the check does not print `OK`, do not run the file: download it again. The checksum (SHA-256, Secure Hash Algorithm 256-bit) catches a broken or incomplete download. It comes from this same repository, so it cannot protect you if the repository itself were changed by someone else.

Options: `--help` shows the usage line, and `--force-os` runs it on a system other than Ubuntu 24.04 or 26.04.

A suggested order for a new server:

1. **Server security → OS hardening** (firewall on first)
2. **VPN** → install WireGuard or OpenVPN and add your first device
3. Install **Jitsi Meet** and/or **ownCloud** — both can run together, each on its own domain with its own certificate
4. Test a device through the VPN
5. **Server security → SSH VPN-only lockdown**

## Menu overview

| Main menu | What you can do |
|---|---|
| 1 Jitsi Meet | Install wizard · start/stop · meeting settings (guests, lobby, name control) · users and admins · info and upgrade command · uninstall |
| 2 ownCloud | Install wizard · start/stop · reset admin password · check the office app has no internet access · info, URLs and logs · update within the release line · uninstall (keep data or delete all) |
| 3 VPN | Choose WireGuard or OpenVPN. WireGuard: add client (QR (Quick Response) code), list, show QR, remove, **client-to-client on/off**, uninstall. OpenVPN: add, list, connected now, disconnect now, show file again, renew certificate, revoke, **client-to-client on/off**, uninstall |
| 4 Server security | OS hardening · fail2ban management · SSH VPN-only lockdown · undo hardening · remove lockdown |
| 5 System | Status and paths summary · remove Docker Engine · full rollback |
| 0 Exit | Type OK to leave |

## New in V11: client-to-client on/off

- **ON:** devices on the VPN can reach each other (file shares, RDP (Remote Desktop Protocol) or SSH between devices, games).
- **OFF:** each device can reach only the server and the internet, so a lost or infected device cannot touch the others.
- Asked when you install the VPN (default **OFF**), and can be changed any time: **VPN → WireGuard item 5** or **VPN → OpenVPN item 8**. The status screen shows the current state.
- Servers installed with an older version keep their current behaviour until you change it.
- WireGuard: OFF is enforced by a firewall rule (a small systemd service, or a firewalld rule) and checked against the live firewall; a repair is offered if the rule goes missing.
- OpenVPN: the switch updates the server settings and firewall rules and restarts OpenVPN; if anything fails, the previous files are restored.

## Updating to a newer version

1. Download the new script and its checksum file, and check it as in [Quick start](#quick-start).
2. Run the new script with `sudo bash`. It looks at the server itself to see what is installed, so nothing is reinstalled.
3. Delete the old script file if you like.

Updating the script does not change a VPN that is already installed. For example, after moving to V11 the client-to-client setting stays as it was until you change it in the VPN menu.

Inside the script, two menu items update the apps themselves:

- **Jitsi Meet → Info & upgrade command** shows the command that pulls the newest Jitsi images.
- **ownCloud → Update** moves to the newest release in the same release line. Moving to a newer release line is a manual step.

## Uninstalling

Remove one part at a time from its own menu, or everything at once:

| To remove | Menu path |
|---|---|
| Jitsi Meet | Jitsi Meet → Uninstall (certificates are backed up first) |
| ownCloud | ownCloud → Uninstall → keep data for a reinstall, or delete everything (type `ROLLBACK`) |
| WireGuard or OpenVPN | VPN → Uninstall (refused while the SSH lockdown is on: remove the lockdown first) |
| SSH VPN-only lockdown | Server security → Remove SSH VPN-only lockdown |
| OS hardening | Server security → Undo OS hardening (stock SSH on port 22, fail2ban removed, UFW off) |
| Docker Engine | System → Remove Docker Engine (only after Jitsi and ownCloud are gone) |
| **Everything** | System → FULL ROLLBACK (type `ROLLBACK`). It removes the parts in a safe order, then asks whether to delete its own log and reports |

After that, delete the script file itself.

## Troubleshooting

**Locked out of SSH after the VPN-only lockdown.** Open your hosting provider's web console (it does not use SSH) and run the command below, with your SSH port in place of `22`. Then use **Server security → Remove SSH VPN-only lockdown**, fix the VPN, and lock down again when a VPN device works.

```bash
ufw allow 22/tcp && ufw reload
```

**An install "stopped at: …".** Each install step is checked before the next one starts; the message names the failed step and what to check. The configuration is kept: fix the cause, then use the app's **Start** entry, or uninstall and run the wizard again.

**"Let's Encrypt did NOT issue a certificate".** The script shows Let's Encrypt's own reason. The usual causes are a DNS record that does not point to this server (or a stale IPv6 AAAA record), TCP port 80 blocked in the hosting provider's cloud firewall, or Let's Encrypt's limit of 5 failures per hour. Fix the cause, then choose **Retry**. Jitsi can also switch to a self-signed certificate.

**"Ports 80/443 are used by …, which this tool does not manage".** Another program (for example a web server you installed yourself) holds the ports. Stop or reconfigure it, then try again. Nothing was changed.

**Jitsi: "Asking to join meeting…" for the host, then "The lobby room has been closed".** This came from the lobby module of earlier versions, which switched the lobby on before the host had logged in. Run the current script: it offers the update when it starts.

**Jitsi: left a breakout room and ended up on the "Start meeting" page.** Inside a breakout room, the red hang-up button of a guest or regular user leaves the whole meeting (this is how Jitsi works; moderators get a menu instead). Use **Leave breakout room** in the participants panel. To get back after leaving, open the original meeting link again, or click it under "Meetings" on the start page — "Start meeting" creates a new, separate room.

**ownCloud: "Error contacting the requested application" when opening a document.** Fixed in this version: ownCloud could not reach the collaboration service that connects it to Collabora. Run the current script and start ownCloud (ownCloud → Start, or stop and start); it applies the fix and restarts that one service.

**"OpenVPN is using TCP port 443".** OpenVPN on TCP 443 blocks Jitsi and ownCloud. Uninstall OpenVPN and install it again on UDP or port 1194.

**"Interactive menu needs a terminal (TTY)".** Run the script from a normal SSH session. It cannot run through a pipe or cron. When chaining commands over SSH, use `ssh -t`.

**Colours or box lines look wrong.** Run it without colours: `NO_COLOR=1 sudo -E bash Allin1.V11.sh`.

**"Saved as OFF, but the blocking rule is missing from the running firewall right now"** (WireGuard). Choose **Re-apply OFF** in the same screen.

**"Could not switch client-to-client traffic"**. Nothing changed and the old setting is kept. For OpenVPN, the previous files were restored, and a copy stays in `/var/lib/jitsi-wg-manager/c2c-backup-<date>`.

**Where is the record of what happened?** Every action is written to `/var/log/jitsi-wg-manager.log`, and installs and security changes save a report in `/root/jitsi-reports/`.

More help is in the user guide's troubleshooting section.

## Files in this repository

| File | What it is |
|---|---|
| `Allin1.V11.sh` | **Current version (V11.0).** Run this one. |
| `Allin1.V11.sh.sha256` | SHA-256 checksum of the script, for the check in [Quick start](#quick-start). Update it with every new version of the script. |
| `Allin1 V11 User Guide.html` | How to use V11: menu tree, setup wizards, common jobs, safety checks, ports and paths, troubleshooting, and a searchable reference of all 182 manager functions. Download it and open it in a browser, or [read it online](https://macman2030.github.io/allin1/). |
| `index.html` | Opens the user guide at the GitHub Pages address, https://macman2030.github.io/allin1/. |
| `README.md` | This file. |

## What the V11 tests did and did not cover

V11 was tested on 14 Dec 2026 in an Ubuntu 24.04 container: 244 checks passed, 0 failed.

Covered: syntax and static checks, OpenVPN firewall files for iptables, nftables and firewalld, WireGuard and OpenVPN client-to-client switching on a live (container) firewall, simulated reboot and repair, and a walk-through of the menus.

The shared web proxy and install checks (added 16 Dec 2026) were tested with Docker on macOS: Jitsi Meet, ownCloud and Collabora running together behind the proxy, each domain routed to its app, HTTP redirected to HTTPS, Jitsi's WebSocket and BOSH connections, Collabora isolation, a real Let's Encrypt failure (staging server) detected and recovered, stopping and starting ownCloud while Jitsi keeps running, and the firewall rule logic (with a stand-in for `ufw`). Not tested yet: a certificate actually issued on a real server, and the VPN, hardening and lockdown checks on a real server.

Not covered: real IPv6 (Internet Protocol version 6) traffic (the test kernel had no IPv6; the IPv6 rules themselves were checked), a real WireGuard kernel module, real systemd and firewalld (stand-ins were used), and full installer runs on a real server. Test on a non-production server first.

## Every step is checked

Each install, start and security change verifies its steps before going on. Every check prints a coloured **PASS**, **WARN** (for example "continued anyway" or a self-signed certificate) or **FAIL** line, and the job ends with a **validation checklist** with a pass count. A job never goes on after a failed step: it stops there and the checklist shows what passed and which step failed. There is no "continue anyway" — for example, an install waits until DNS really points to the server (check again, or cancel), and OS hardening only switches the firewall on after SSH, fail2ban and every needed rule are confirmed. If SSH does not come back after its settings change, the previous settings are restored first. The same checklist is saved in the install report under `/root/jitsi-reports/`.

## Jitsi Meet accounts: admins, users and guests

| Who | How they join | In the meeting |
|---|---|---|
| **Admin** (an account marked admin) | Logs in; skips the lobby | Moderator: admits guests from the lobby, mutes, removes |
| **User** (an account not marked admin) | Logs in; skips the lobby | Participant, no moderator rights |
| **Guest** (no account, when guests are allowed) | Waits until a logged-in person has opened the room; with the lobby on, knocks and waits for an admin | Participant |

Anyone with an account can start a meeting: open the room, wait for the "Waiting for a moderator" message, choose **Log-in** and sign in. The login is remembered in that browser for 24 hours, so a reload or a new meeting does not ask again. The lobby switches on once a logged-in person is in the room, never in an empty one.

Choose admin or user when adding an account under **Jitsi Meet → Users & admins**, and change it later with **Admin rights**; the change applies from the next meeting that person joins. The account created by the install wizard is an admin.

Limitation: someone who has not logged in on that browser cannot log in from the lobby of a meeting that has already started, because Jitsi only offers the login before a meeting starts. They knock like a guest; an admin in the meeting can admit them.

Installs made with an earlier version are offered this update when the script starts. Until accounts are marked, every existing account stays an admin, as before.

## ownCloud two-factor login (Keycloak + one-time codes)

ownCloud Infinite Scale's own sign-in has only a password; it has no app store for a two-factor add-on (that was classic ownCloud Server 10). Its official deployment includes Keycloak as an optional sign-in server, and the ownCloud wizard can switch it on (question Q2b). Then:

- Opening ownCloud leads to the sign-in page on its own domain (for example `login.example.com`; one more DNS record).
- At the first login every account scans a QR code with an authenticator app (Aegis, FreeOTP, Google or Microsoft Authenticator). Afterwards it types the 6-digit code after the password. The ownCloud desktop and mobile apps use the same page.
- Accounts can be created in ownCloud's admin screen (Users) as usual, or under **ownCloud → Accounts & two-factor login**; both sign in on the Keycloak page with a code. Keycloak reads accounts made in ownCloud's admin screen from ownCloud's own user directory (read-only), so their password is changed there.
- **Accounts & two-factor login** also lists accounts (where they were made, whether two-factor is set up), resets passwords of accounts made there, **resets two-factor** for a lost phone, and sets **admin rights**. Admin rights are set in this menu: the role picked in ownCloud's admin screen is replaced at each sign-in.
- The script removes the demo accounts that ownCloud's sample sign-in configuration contains (their passwords are public), sets random passwords for Keycloak's database and administrator, and makes Keycloak's admin console reachable only from the VPN.
- Needs about 1 GB more RAM. It is set at install time: accounts created in Keycloak are new accounts, so switch it on for a new ownCloud or before users store files.

## Jitsi Meet and ownCloud on one server

One shared web proxy (Traefik, container `edge-traefik`, files in `/opt/edge`) owns ports 80 and 443 and sends each domain to its app, with a separate Let's Encrypt certificate per domain. Jitsi Meet listens only on the server itself, and ownCloud's own Traefik is switched off. Installs made with an older version are moved behind the proxy automatically the first time they start; ownCloud's existing certificates are carried over. The proxy is removed when no web app is left.

## Firewall rules

Every install and uninstall adds the ports the installed components need, and removes only rules this script created that nothing needs any more: 80/tcp and 443/tcp for web apps, 10000/udp for Jitsi Meet, and the WireGuard or OpenVPN port. The rules are added even while UFW is off, so turning it on later breaks nothing. **Server security → Firewall — check & repair** does the same on demand. Note that ports published by Docker (80, 443, 10000) are not filtered by UFW; your hosting provider's cloud firewall still has to allow them.

## Files the script creates on your server

- Log: `/var/log/jitsi-wg-manager.log`
- Reports of each install or security change: `/root/jitsi-reports/` (root only)
- Manager state: `/var/lib/jitsi-wg-manager/`
- Shared web proxy: `/opt/edge/` and the Docker volume `edge_certs` (certificates)
- **System → Status & paths summary** lists every other path.

## Credits and licences

Allin1 embeds two third-party VPN installers unchanged:

- **WireGuard installer** — [hwdsl2/wireguard-install](https://github.com/hwdsl2/wireguard-install), based on [Nyr/wireguard-install](https://github.com/Nyr/wireguard-install). Copyright (c) 2022-2026 Lin Song, Copyright (c) 2020-2023 Nyr. Released under the MIT License, as stated in its header in the script.
- **OpenVPN installer** — [angristan/openvpn-install](https://github.com/angristan/openvpn-install). The embedded copy carries no licence notice; the upstream repository states the MIT Licence.

Jitsi Meet, ownCloud Infinite Scale, Collabora, Apache Tika, ClamAV, Traefik, Docker, fail2ban and UFW (Uncomplicated Firewall) are downloaded from their own sources at install time and keep their own licences.

## Disclaimer

This script changes firewall, SSH and system settings. Keep console access to your server (for example your hosting provider's web console) in case SSH becomes unreachable, and try it on a test server first.
