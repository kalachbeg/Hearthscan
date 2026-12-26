<div align="center">

![Hearthscan. See what is on your home network.](docs/img/banner.gif)

</div>

<p align="center">
  <b>Finds the devices on your home network, checks them for common risks and tells you in plain words what to do.</b>
</p>

<p align="center">
  <b>English</b> | <a href="README.tr.md">Türkçe</a>
</p>

<p align="center">
  <a href="https://github.com/kalachbeg/Hearthscan/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/kalachbeg/Hearthscan/ci.yml?branch=main&amp;label=CI&amp;style=flat-square&amp;labelColor=121413"></a>
  <a href="https://github.com/kalachbeg/Hearthscan/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/kalachbeg/Hearthscan?label=release&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50"></a>
  <img alt="Windows, macOS and Linux" src="https://img.shields.io/badge/runs%20on-Windows%20%7C%20macOS%20%7C%20Linux-2a7f50?style=flat-square&amp;labelColor=121413">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-2a7f50?style=flat-square&amp;labelColor=121413">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/kalachbeg/Hearthscan?label=license&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50"></a>
  <img alt="GitHub stars" src="https://img.shields.io/github/stars/kalachbeg/Hearthscan?label=stars&amp;style=flat-square&amp;labelColor=121413&amp;color=2a7f50">
</p>

<p align="center">
  <a href="#install"><kbd>&nbsp;Install&nbsp;</kbd></a>&nbsp;
  <a href="#what-you-get"><kbd>&nbsp;What&nbsp;you&nbsp;get&nbsp;</kbd></a>&nbsp;
  <a href="#what-it-checks"><kbd>&nbsp;What&nbsp;it&nbsp;checks&nbsp;</kbd></a>&nbsp;
  <a href="#usage"><kbd>&nbsp;Usage&nbsp;</kbd></a>&nbsp;
  <a href="#how-it-works"><kbd>&nbsp;How&nbsp;it&nbsp;works&nbsp;</kbd></a>&nbsp;
  <a href="#safety-and-privacy"><kbd>&nbsp;Safety&nbsp;</kbd></a>
</p>

Hearthscan looks at the router, the computers and phones, the TV, the printer, the camera by
the door and the smart plug you forgot about. It finds things like a camera anyone on the
network can watch without a password, or a router that lets any device open a way in from the
internet. It only looks: nothing on your devices is changed, and nothing leaves your network.

## Install

There is nothing to install and no admin rights are needed. Paste one line and Hearthscan
starts with a small menu, in English or Turkish.

**Windows 10 and 11**, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.ps1 | iex
```

**macOS and Linux**, in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.sh | sh
```

The line fetches a small script ([`run.ps1`](launch/run.ps1), [`run.sh`](launch/run.sh)). It
downloads the latest release for your computer, compares it with the release's `SHA256SUMS`
and does not run it when they differ. It runs from a temporary folder, which is deleted when
Hearthscan closes.

<details>
<summary><b>Add a command or an option to the line</b></summary>

<br>

A check in Turkish, for example. On macOS and Linux it goes after `sh -s --`:

```sh
curl -fsSL https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.sh | sh -s -- scan --lang tr
```

In PowerShell it goes after the script block:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/kalachbeg/Hearthscan/main/launch/run.ps1))) scan --lang tr
```

</details>

<details>
<summary><b>Download the file yourself</b></summary>

<br>

The files are on the [Releases page](https://github.com/kalachbeg/Hearthscan/releases), next to `SHA256SUMS`:

| Computer | File |
|---|---|
| Windows 10 or 11 (on ARM: Windows 11) | `hearthscan-windows-x64.exe` |
| Mac with Apple silicon (M1 and later) | `hearthscan-macos-arm64` |
| Mac with an Intel processor | `hearthscan-macos-x64` |
| Linux on a 64-bit PC | `hearthscan-linux-x64` |
| Linux on ARM, such as a Raspberry Pi 4 or 5 with a 64-bit system | `hearthscan-linux-arm64` |

On macOS and Linux, make the file executable, then start it:

```sh
chmod +x hearthscan-linux-x64
./hearthscan-linux-x64
```

</details>

<details>
<summary><b>With uv or pipx</b></summary>

<br>

Hearthscan is not on PyPI yet, so these take it from GitHub. [uv](https://docs.astral.sh/uv/)
fetches a suitable Python by itself; [pipx](https://pipx.pypa.io/) needs Python 3.10 or newer.

```sh
# Run it once
uvx --from git+https://github.com/kalachbeg/Hearthscan hearthscan
pipx run --spec git+https://github.com/kalachbeg/Hearthscan hearthscan

# Run it once, in its own window
uvx --from "hearthscan[window] @ git+https://github.com/kalachbeg/Hearthscan" hearthscan gui

# Keep the hearthscan command
uv tool install git+https://github.com/kalachbeg/Hearthscan
pipx install git+https://github.com/kalachbeg/Hearthscan
```

</details>

## What you get

- **Every device**, with its name, its maker and a guess at what it is.
- **Each risk in plain words**: what it is, why it matters at home and what to click or change.
- **A score out of 100** for the whole household, with the most serious risks first.
- **What your router opens**: its internet address and the ports it forwards, read over UPnP.
- **Watch mode**, which looks every few minutes and beeps when a new device turns up.
- **Reports** as one HTML file that loads nothing from the internet, and `diff` to see what
  changed since last time.
- **A terminal view or a small window**, in English or Turkish.

## What it checks

34 checks, each with a severity. The program gives a longer explanation and the steps to fix it.

| Severity | Check | What it means |
|---|---|---|
| Critical | Screen sharing without a password | Anyone on your network can see and control this screen (VNC). |
| Critical | Android debugging is open to anyone | A phone, TV or TV box takes developer commands without asking (ADB). |
| Critical | Redis database without a password | Anyone on your network can read and change it, and often take over the computer. |
| Critical | Docker remote control is open to anyone | The Docker API answers without a password, which means full control of the machine. |
| High | Telnet is switched on | An old way to control a device that sends passwords as plain text. |
| High | Camera video plays without a password | Anyone on your network can watch the live stream (RTSP). |
| High | Old SMB1 file sharing is switched on | The decades-old file sharing that the WannaCry ransomware used to spread in 2017. |
| High | Smart home messages open to anyone | An MQTT broker where anyone can read sensors or switch devices on and off. |
| High | Risky port open to the internet | The router forwards remote desktop, file sharing, a camera or a database from the internet. |
| High | Video recorder service is reachable | Port 34567 or 37777 of low-cost cameras and recorders, with a long record of holes. |
| High | Elasticsearch without a password | Everything in this search database can be read, changed or deleted. |
| High | Memcached is open to the network | A cache without passwords that can also be abused to attack other sites. |
| High | Open proxy without a password | Strangers can send their traffic through your connection, and it looks like yours. |

<details>
<summary><b>Medium, low and good to know</b> (21 more checks)</summary>

<br>

| Severity | Check | What it means |
|---|---|---|
| Medium | Devices can open ports on the router | UPnP lets any device open a way in from the internet without asking you. |
| Medium | Login page without encryption | A password page without HTTPS, so the password crosses your network readable. |
| Medium | Remote Desktop is switched on | Fine with strong passwords, but a common target for password guessing. |
| Medium | Screen sharing is switched on | VNC with a password, though older logins only check its first eight characters. |
| Medium | Android debugging is switched on | ADB asks before it obeys, but one wrong tap on Allow gives full control. |
| Medium | FTP file sharing is switched on | Old file sharing that sends passwords and files as plain text. |
| Medium | Database reachable from the network | MySQL, PostgreSQL, SQL Server, MongoDB or another database takes connections from every device. |
| Medium | NFS file sharing is reachable | Folder sharing that usually trusts any device that connects. |
| Medium | rsync file sharing is reachable | Backup shares, sometimes without a password. |
| Medium | Old PPTP VPN is switched on | A VPN whose encryption was broken years ago. |
| Medium | Webmin admin panel is reachable | A web page that manages a whole server, open to every device. |
| Medium | MikroTik Winbox management is reachable | The router's management tool, which had serious holes in old versions. |
| Low | Outdated encryption | TLS 1.0 or 1.1, retired in 2021. |
| Low | Printer accepts jobs from any device | Normal for home printers, listed so you know. |
| Low | Port open to the internet | A forward to something less risky, such as a game console or a media server. |
| Low | Provider remote management is reachable | The modem's TR-069 service also answers inside your home. |
| Info | File sharing (SMB) is switched on | Shows which devices share files. |
| Info | SSH remote login is switched on | Fine with strong passwords or keys. |
| Info | Device we could not identify | Worth checking against the router's list of devices. |
| Info | Router behind another router | Double NAT: port forwards and some games may not work. |
| Info | Internet address shared with other customers | CGNAT: nothing on the internet can reach you directly. |

</details>

## Usage

Run `hearthscan` without a command and choose by number:

```text
╭───────────────────────────────────╮
│  Hearthscan 2.0.2                 │
│  Network 192.168.1.0/24 on Wi-Fi  │
╰───────────────────────────────────╯
  1  Check my network
  2  Open the window
  3  Watch my network
  4  List the devices
  5  Check my router
  6  Show network details
  q  Quit
Choose [1/2/3/4/5/6/q] (1):
```

Or go straight to a command:

| Command | What it does |
|---|---|
| `hearthscan scan` | The full check: devices, open ports, services, the router, the risks and a score. |
| `hearthscan gui` | Opens the window. Also number 2 in the menu. |
| `hearthscan devices` | Lists the devices, without looking at their ports. |
| `hearthscan router` | Asks the router for its internet address and the ports it forwards. Changes nothing. |
| `hearthscan net` | Shows your connection, your address, the network and the router. |
| `hearthscan watch` | Looks every few minutes and tells you when a device turns up, comes back or leaves. |
| `hearthscan known` | Lists the devices watch mode remembers. Mark the ones you know as trusted. |
| `hearthscan report RESULT.json` | Turns a saved result into an HTML report. |
| `hearthscan diff OLD.json NEW.json` | Shows what changed between two saved results. |
| `hearthscan ports TARGETS` | Checks TCP ports on addresses you choose, inside your own network only. |

Every command takes `--lang en` or `--lang tr`; without it the language follows your system.
`hearthscan COMMAND --help` lists the rest. To keep the `hearthscan` command at hand, install
it with uv or pipx; with the one line, add the command at its end. Both are under
[Install](#install).

```sh
# Check the network and save a report you can open in any browser
hearthscan scan -o report.html

# Save today's result, then compare it with a later one
hearthscan scan -o monday.json
hearthscan diff monday.json friday.json

# Keep an eye on the network every ten minutes, with the full check each time
hearthscan watch --every 10 --full

# Tell watch mode that the printer is yours
hearthscan known --trust 192.168.1.21

# Look at chosen ports on one device
hearthscan ports 192.168.1.20 -p 22,80,443,8000-8100

# In a script: exit with status 3 when anything high or critical turns up
hearthscan scan --fail-on high -o result.json
```

<details>
<summary><b>All options</b></summary>

<br>

| Command | Option | What it does |
|---|---|---|
| any | `--lang en`, `--lang tr` | The language of the output. Default: your system's language. |
| `hearthscan` | `--version` | Prints the version. |
| `scan` | `-p`, `--ports LIST` | Ports to check instead of the usual 56 home ports, for example `22,80,8000-8100`. |
| `scan` | `-t`, `--timeout SECONDS` | How long to wait for each port, up to 60. Default 1. |
| `scan` | `--no-probe` | Only list open ports. Skips the password checks, so some risks are missed. |
| `scan` | `--json` | Prints the result as JSON. |
| `scan` | `-o`, `--output FILE` | Also saves the result: an HTML report when FILE ends in `.html`, JSON otherwise. |
| `scan` | `--fail-on SEVERITY` | Exits with status 3 when anything this serious or worse turns up (`critical`, `high`, `medium`, `low`, `info`). |
| `devices`, `net`, `router`, `diff` | `--json` | Prints it as JSON. |
| `report` | `-o`, `--output FILE` | Where to write the report. Default: next to the result, ending in `.html`. |
| `watch` | `--every MINUTES` | Minutes between checks, at least 0.5. Default 5. |
| `watch` | `--full` | Runs the full check each time and reports new risks too. Slower. |
| `known` | `--trust DEVICE`, `--untrust DEVICE` | Marks a device as trusted, or takes the mark away. DEVICE is a MAC or an address. |
| `known` | `--forget DEVICE`, `--clear` | Forgets one device, or all of them. |
| `known` | `--json` | Prints the list as JSON. |
| `ports` | `-p`, `--ports LIST`, `-t`, `--timeout SECONDS` | As for `scan`. TARGETS is an address, a range or a network such as `192.168.1.0/24`. |
| `gui` | `--browser` | Opens it in your web browser instead of a window. |

| Exit status | Meaning |
|---|---|
| 0 | Done. |
| 1 | No local network found. |
| 2 | Bad arguments, or a file could not be read or saved. |
| 3 | `--fail-on` found something that serious. |
| 130 | Stopped with Ctrl+C. |

| Environment variable | What it does |
|---|---|
| `HEARTHSCAN_LANG` | The language, `en` or `tr`. |
| `HEARTHSCAN_STATE_DIR` | Where watch mode keeps the devices it has seen. Default: `%LOCALAPPDATA%\Hearthscan` on Windows, `~/Library/Application Support/Hearthscan` on macOS, `~/.local/state/hearthscan` on Linux. |
| `HEARTHSCAN_VERSION` | Makes the launchers run that release, such as `2.0.0`, instead of the latest one. |

</details>

**The window** shows the same check with a big start button, live progress, the risks as cards
and a device list you can search. Its page is served on 127.0.0.1 only, behind a random token.
Where no window can open, it opens in your web browser instead.

## How it works

1. **Find the devices.** Your computer already keeps a list of its neighbors on the network.
   Hearthscan gets it filled and reads it, and collects names over mDNS, SSDP and NetBIOS.
2. **Tell them apart** by maker, services, open ports and names.
3. **Check 56 ports** that are common at home.
4. **Look closer, read only**: which service is it, and does it ask for a password?
5. **Ask the router** for its internet address and its port forwards.
6. **Score it.** Critical costs 30 points, high 15, medium 6 and low 2.

<details>
<summary><b>The longer version</b></summary>

<br>

1. **Finding devices, without admin rights.** Hearthscan sends a NetBIOS name query to
   every address in your network. Windows PCs and NAS boxes answer with their names, and
   every query also makes your computer learn the device's hardware (MAC) address, so
   afterwards the system's neighbor table (the ARP table) lists everything that is
   switched on, firewall or not. Hearthscan reads that table instead of sending raw
   packets. At the same time it listens for mDNS (Bonjour) and SSDP (UPnP) announcements
   and asks the router for the names it handed out.
2. **Telling devices apart.** The maker comes from the first part of each MAC address,
   looked up in the IEEE registry that ships with Hearthscan. Every clue adds weight to one
   kind of device: a service only printers offer, a UPnP device type, the maker, the open
   ports, a name like `DESKTOP-...` or `iPhone`. The kind with the most weight wins.
3. **Checking ports.** A TCP connect scan of 56 ports that are common at home: remote
   access, file sharing, printers, cameras, router management, media boxes and the odd
   forgotten database. Ports that look filtered get a second try, since a lost packet is
   common on Wi-Fi.
4. **Looking closer, read only.** For each open port, a light probe speaks just enough of
   the protocol to name the service and see whether it asks for a password: an SSH
   greeting, a web page title and login form, an RTSP request without a password, an SMB
   handshake that offers only SMB1. No probe logs in, sends a password or changes
   anything, and printers get no bytes at all, because whatever reaches a print port comes
   out on paper.
5. **Asking the router.** If the router speaks UPnP, Hearthscan asks it four questions
   that only read: its internet address, its connection status, its connection type and
   its list of port forwards.
6. **Scoring.** Every finding takes points off 100: critical 30, high 15, medium 6, low 2,
   good to know nothing. The same problem on several devices counts half for each repeat,
   up to three times its weight, so five cameras with the same hole do not sink the score
   on their own. 90 and above is Good, 70 to 89 Fair, 40 to 69 Needs work, and below 40
   At risk.

</details>

## Safety and privacy

> [!IMPORTANT]
> Only scan networks that are yours, or that you have permission to check.

- **Private networks only.** Hearthscan works on home and other private networks
  (192.168.x.x, 10.x.x.x, 172.16.x.x to 172.31.x.x and link-local addresses) and refuses
  public addresses, in every command.
- **It only looks.** Probes read what a service offers on its own and do the handshake
  needed to see whether it wants a password. They never log in, never write or change
  anything, and leave printers alone. The router is only asked questions.
- **Nothing leaves your network.** Hearthscan sends nothing to the internet: no
  telemetry, no accounts, no update checks. The window's page is served on 127.0.0.1 and
  loads nothing from outside. Only the one-line launchers go online, to download Hearthscan
  from GitHub.
- **Reports are personal.** Saved reports and JSON results contain your device names and
  addresses. Share them only with people you trust, and look through one before you attach
  it to an issue.
- **What it remembers.** Watch mode keeps the devices it has seen in a small file in your
  user folder. `hearthscan known --clear` empties it.

## Known limitations

- **Devices are found over IPv4 only.** A device that only speaks IPv6 is not listed. The
  `ports` command does accept IPv6 addresses.
- **Quiet devices can hide.** A device whose firewall drops everything may be missed, or
  listed as "did not answer" when only the neighbor table knows about it.
- **mDNS hears less on Windows.** Listening on the shared mDNS port would make Windows
  Firewall block Hearthscan or ask you about it, so it skips that, and some devices may
  show without a name or model.
- **No raw ARP.** Sending raw ARP packets needs admin rights, so Hearthscan reads the
  system's neighbor table instead. That table can remember a device for a while after it
  has left.
- **The window on Linux** needs GTK or Qt for pywebview. Without them, and in the
  ready-made Linux downloads, Hearthscan opens in your web browser instead.

> [!WARNING]
> Antivirus programs sometimes flag one-file Python programs like the Hearthscan
> downloads, because of the way they unpack themselves. If yours does, compare the file
> with `SHA256SUMS` on the Releases page, or run Hearthscan with uv or pipx instead.
> The macOS download is not notarized by Apple. Started by the launcher it runs, but a
> copy downloaded in a browser is blocked the first time: allow it under System Settings,
> Privacy & Security.

## From NetShark to Hearthscan

Hearthscan began as NetShark, a general scanner I wrote for ports, subdomains and web servers.
Tools like nmap have done that job well for a long time, so I turned it into something smaller
and closer to home: a tool for anyone who wants to understand their own network, without having
to know what a port is. Version 2.0 is that rewrite. The 1.x releases were NetShark and are no
longer maintained. [CHANGELOG.md](CHANGELOG.md) lists what changed.

## Contributing

Bug reports, device detection fixes, new checks, better Turkish and documentation are all
welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and open an issue first for anything
bigger than a small fix. Questions go in [Discussions](https://github.com/kalachbeg/Hearthscan/discussions). Be kind:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

<details>
<summary><b>Work on the code</b></summary>

<br>

You need [uv](https://docs.astral.sh/uv/). It installs the right Python by itself.

```sh
git clone https://github.com/kalachbeg/Hearthscan.git
cd Hearthscan
uv sync
uv run hearthscan
uv run --extra window hearthscan gui
```

Before you open a pull request, run what CI runs on Windows, macOS and Linux:

```sh
uv run ruff check
uv run ruff format
uv run pytest
```

The banner is drawn by `uv run --with pillow python scripts/banner.py`, the star history by
`python scripts/stars.py`.

</details>

## Security

Please do not report security problems in Hearthscan in public issues. Use GitHub's
[private vulnerability reporting](https://github.com/kalachbeg/Hearthscan/security/advisories/new).
[SECURITY.md](SECURITY.md) explains what counts and what happens next.

## License

[MIT](LICENSE)

## Star history

<a href="https://github.com/kalachbeg/Hearthscan/stargazers"><img src="docs/img/stars.svg" alt="How the stars of Hearthscan grew" width="100%"></a>
