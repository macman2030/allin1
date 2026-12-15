# Allin1 — all-in-one server manager for Ubuntu 24.04

Allin1 is a single interactive Bash script that sets up and runs a private server on **Ubuntu 24.04 LTS (Long-Term Support)**. From one menu you can install and manage:

- **Jitsi Meet** — private video meetings (in Docker)
- **ownCloud Infinite Scale (oCIS)** — files and web office, with optional Collabora, Apache Tika search and ClamAV antivirus
- **VPN (Virtual Private Network)** — WireGuard *or* OpenVPN, one at a time
- **Server security** — OS (Operating System) hardening, fail2ban, and an SSH (Secure Shell) "VPN-only" lockdown
- **Rollback** — remove any part, or return the server to a fresh state

The current version is **V11.0** (`Allin1.V11.sh`). Inside the script it calls itself `jitsi-wg-manager.sh`.

## Requirements

- Ubuntu 24.04 LTS (other versions are refused unless you pass `--force-os`, at your own risk)
- Root access (`sudo`)
- An interactive terminal (TTY (teletypewriter)), for example a normal SSH session — the script will not run through a pipe or cron
- Internet access to download packages and Docker images
- For Jitsi Meet or ownCloud with trusted certificates: a domain name pointing to the server, and ports 80 and 443 reachable
- For ownCloud: at least 2 GB of RAM (Random Access Memory); under 4 GB it warns you

## Quick start

```bash
curl -fsSLO https://raw.githubusercontent.com/macman2030/allin1/main/Allin1.V11.sh
sudo bash Allin1.V11.sh
```

Options: `--help` shows the usage line, and `--force-os` runs it on a system other than Ubuntu 24.04.

A suggested order for a new server:

1. **Server security → OS hardening** (firewall on first)
2. **VPN** → install WireGuard or OpenVPN and add your first device
3. Install **Jitsi Meet** and/or **ownCloud** (only one of them can use ports 80/443 at a time)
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

## Files in this repository

| File | What it is |
|---|---|
| `Allin1.V11.sh` | **Current version (V11.0).** Run this one. |
| `Allin1 V11 User Guide.html` | How to use V11: menu tree, setup wizards, common jobs, safety checks, ports and paths, troubleshooting, and a searchable reference of all 182 manager functions. Download it and open it in a browser. |
| `Allin1.V11-test-results.txt` | Results of the V11 test run (244 checks passed, 0 failed, Ubuntu 24.04 container, 14 Dec 2026). |
| `Allin1.V11-tests.tar.gz` | The test scripts used for that run. |
| `Allin1.V10.1-to-V11.diff` | Every change from V10.1 to V11. |
| `Allin1.V10.1.sh` | Previous version (V10.1). |
| `Allin1 V10 Field Guide.html` | Guide written for V10. |

## What the V11 tests did and did not cover

Covered: syntax and static checks, OpenVPN firewall files for iptables, nftables and firewalld, WireGuard and OpenVPN client-to-client switching on a live (container) firewall, simulated reboot and repair, and a walk-through of the menus.

Not covered: real IPv6 (Internet Protocol version 6) traffic (the test kernel had no IPv6; the IPv6 rules themselves were checked), a real WireGuard kernel module, real systemd and firewalld (stand-ins were used), and full installer runs on a real server. Test on a non-production server first.

## Files the script creates on your server

- Log: `/var/log/jitsi-wg-manager.log`
- Reports of each install or security change: `/root/jitsi-reports/` (root only)
- Manager state: `/var/lib/jitsi-wg-manager/`
- **System → Status & paths summary** lists every other path.

## Credits and licences

Allin1 embeds two third-party VPN installers unchanged:

- **WireGuard installer** — [hwdsl2/wireguard-install](https://github.com/hwdsl2/wireguard-install), based on [Nyr/wireguard-install](https://github.com/Nyr/wireguard-install). Copyright (c) 2022-2026 Lin Song, Copyright (c) 2020-2023 Nyr. Released under the MIT License, as stated in its header in the script.
- **OpenVPN installer** — [angristan/openvpn-install](https://github.com/angristan/openvpn-install). The embedded copy carries no licence notice; the upstream repository states the MIT Licence.

Jitsi Meet, ownCloud Infinite Scale, Collabora, Apache Tika, ClamAV, Traefik, Docker, fail2ban and UFW (Uncomplicated Firewall) are downloaded from their own sources at install time and keep their own licences.

## Disclaimer

This script changes firewall, SSH and system settings. Keep console access to your server (for example your hosting provider's web console) in case SSH becomes unreachable, and try it on a test server first.
