# Hayabusa GUI on a Linux server (Docker)

The container holds the web server, the web UI, the pinned Hayabusa 4.4.0 for Linux (x64 or ARM64) with its rules, the
community rule packs, and Chromium for the PDF report. You use it from the browser of your own computer.
Tested on Ubuntu Server 26.04 LTS (x64); the ARM64 image has not been tested yet.

## Install

On the server, as root or with `sudo`:

```
apt-get update && apt-get install -y docker.io docker-compose-v2 docker-buildx git
git clone https://github.com/para0x0dise/Hayabusa-GUI.git /opt/hayabusa-gui
cd /opt/hayabusa-gui
mkdir -p hayabusa-data/evidence hayabusa-data/cases hayabusa-data/settings hayabusa-data/rules
chown -R 1000:1000 hayabusa-data
docker compose up -d --build
```

The first build compiles the program: allow about 15 GB of free disk space, and at least 4 GB of memory and swap together.
The container runs as user 1000 (the first user of an Ubuntu installation). For another user, set `HG_UID` and `HG_GID`
in `.env` (copy `.env.example`) and give that user the folders.

## Open it

The port is reachable from the server itself only. Open an SSH tunnel from your own computer and leave it open:

```
ssh -L 8765:127.0.0.1:8765 user@server
```

Then get a sign-in link on the server, in `/opt/hayabusa-gui`:

```
docker compose exec hayabusa-gui signin
```

Open the link in your browser. It works once, for two minutes; the browser then stays signed in until the container
restarts. Every person needs a link of their own. All signed-in browsers share one open case.

## Folders

| On the server (default) | In Hayabusa GUI | What it is |
|---|---|---|
| `hayabusa-data/evidence` | `/evidence` | your `.evtx` files, mounted read-only |
| `hayabusa-data/cases` | `/cases` | the case folders |
| `hayabusa-data/settings` | `/data` | settings, logs, the encrypted API keys and their key file |
| `hayabusa-data/rules` | `/rules/custom` | your own Sigma rules, read-only |

Other locations: `HG_EVIDENCE`, `HG_CASES`, `HG_SETTINGS`, `HG_RULES` in `.env`. Copy evidence to the server with, for
example, `scp -r logs user@server:/opt/hayabusa-gui/hayabusa-data/evidence/`. The files must be readable for the user of
the container. Use a case disk local to the server: SQLite and the search index are slow and fragile on network shares.

A case made on Windows opens here too: copy its folder into `cases`.

## Command line

```
docker compose exec hayabusa-gui soc-server ingest --case /cases/server1.case --name "Server 1" --input /evidence/server1
docker compose logs -f hayabusa-gui
docker compose down            # stop; everything stays in hayabusa-data
git pull && docker compose up -d --build     # update
```

## Access over the network without a tunnel (HTTPS)

Set `HG_HOST` in `.env` to the name or IP address of the server, then:

```
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

Caddy then answers on `https://<HG_HOST>` with a certificate of its own authority, which browsers warn about until you
trust it:

```
docker compose -f docker-compose.yml -f docker-compose.https.yml cp https:/data/caddy/pki/authorities/local/root.crt .
```

Everyone who can reach port 443 sees the sign-in page; nobody gets further without a link from the server. Docker
publishes ports past `ufw`, so limit access with `HG_HTTPS_BIND` (the address to listen on) or in the network. Plain
HTTP to another computer is not offered: case data would cross the network readable, and browsers block the clipboard
("Copy image") on such pages.

## Differences from the Windows program

* Detections are the same: the 278 public EVTX-ATTACK-SAMPLES logs give 5,439 detections on Linux as on Windows.
* **Collect live logs** is not offered: it exports the logs of the Windows computer the program runs on.
* There is no **Quit** button, tray icon or random port: Docker starts and stops the server.
* API keys for threat intelligence are encrypted with a key file in `/data` instead of Windows DPAPI. Whoever can read the
  whole settings folder can decrypt them.
* Linux tells `A.evtx` and `a.evtx` apart, so both are analysed.
* PDF reports are printed by Chromium, with its own sandbox off (Docker's profile does not allow it): the container has a
  read-only file system, no capabilities and no way to gain privileges.
