# Docker deployment

This guide covers how to run soc-ai as a Docker container. The Docker path is an alternative
to the rsync + systemd path in [DEPLOYMENT.md](DEPLOYMENT.md). The Docker path can replace
that path later.

!!! danger "A manual install of 1.6.1 or earlier: check the data directory first"

    Up to 1.6.1, `.env.example` held the line `SOC_AI_DATA_DIR=data`. In Docker, that line
    puts the store, the sessions and the signing key in the container layer. An update, a
    rebuild or a `docker compose down` recreates the container and deletes them. Before any
    of these commands, run this command:

    ```bash
    docker exec soc-ai printenv SOC_AI_DATA_DIR
    ```

    If the command prints a value other than `/var/lib/soc-ai/data`, do the steps in
    [Data directory](#data-directory) first. These steps move the data to the volume. The
    command needs a running container. For a stopped container, run `docker start soc-ai`
    first. Do not use `docker compose up`, because it can recreate the container. An install made by `./setup.sh` writes
    `/var/lib/soc-ai/data` and needs no step.

---

## Quick start

> **The fast path is `./setup.sh`** in the repo root. That guided installer does
> everything below. The installer installs Docker if the host needs Docker, and the
> installer writes `.env`. The installer generates the certificate and the secrets,
> starts the stack and seeds the enrichment data. The steps here are the manual
> equivalent, for reference.

### 1. The `.env` file

Copy `.env.example` to `.env` in the repo root. Fill in every required value.
`soc_ai/config.py` holds the full field reference. The minimum set is:

> The Security Onion account requirements live in
> [SECURITY-ONION-SETUP.md](SECURITY-ONION-SETUP.md). That page says which login and
> role each feature needs. The page also covers the audit-log grant. Without
> the grant, soc-ai stops each ack and each escalate. The console shows the reason:
> "soc-ai could not write the audit record of this action, so it stopped the action." Read
> the page before the first write-back.

```ini
# Security Onion grid
SO_HOST=https://your-so-grid
SO_USERNAME=analyst@yourorg.example.com
SO_PASSWORD=<analyst-password>
SO_VERIFY_SSL=false
# Time zone of the office, as an IANA name
SO_TIMEZONE=America/New_York

# Elasticsearch (same creds as SO)
ES_HOSTS=https://your-so-grid:9200
ES_USERNAME=${SO_USERNAME}
ES_PASSWORD=${SO_PASSWORD}
ES_VERIFY_SSL=false

# LiteLLM gateway
LITELLM_BASE_URL=https://your-litellm-gateway
LITELLM_API_KEY=sk-<your-token>

# Server: must match the paths you mount below
SOC_AI_HOST=0.0.0.0
SOC_AI_PORT=8443
SOC_AI_TLS_CERT=/etc/soc-ai/cert.pem
SOC_AI_TLS_KEY=/etc/soc-ai/key.pem

# Data directory: the soc_ai_data volume. Never a relative path.
SOC_AI_DATA_DIR=/var/lib/soc-ai/data

# Config-console secret encryption (required; see note below)
CONFIG_SECRET_KEY=<fernet-key>
```

Set `SO_TIMEZONE` to the time zone of the office. soc-ai sends it with each acknowledge and reads the
work hours of a host in it. With an unknown name, soc-ai uses UTC, and the `time zone` row of the
doctor is a warning.

Compose passes each line of `.env` to the container as an environment variable through
`env_file`. The container holds no copy of the file. `.dockerignore` lists the file, so no
image layer ever holds the file. A value in `.env` overrides the value of the image. See
[Data directory](#data-directory).

#### CONFIG_SECRET_KEY

Settings > Connections needs `CONFIG_SECRET_KEY`. The key encrypts a
secret override before soc-ai stores the override in the database. Generate a key once and
keep the key in `.env`:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Without the key, the Settings page still works for a non-secret setting. A password, an API
key or another secret field cannot be edited in the console.

---

### 2. TLS paths

soc-ai has two TLS paths.

The proxy path is the production path. Caddy terminates TLS in front of soc-ai and renews
the certificate automatically. soc-ai serves plain HTTP inside the compose network. Use this
path for a public name or for Caddy's own CA in a lab. The proxy path also suits an ACME CA
of the operator, or a certificate from the operator's own CA. One command,
`scripts/tls-proxy.sh enable <domain>`, sets up the proxy path.

The direct path is the default after `setup.sh`. uvicorn terminates TLS with a certificate
file and a key file. Use the direct path for a lab, or if a proxy is not an option. soc-ai
validates the files at start. The TLS panel on the Settings page and `soc-ai doctor` report
the files. soc-ai warns 30, 14 and 7 days before expiry.

#### The proxy path: Caddy in front of soc-ai

One command sets up the proxy path. The command takes the domain and an optional certificate
source:

```bash
scripts/tls-proxy.sh enable soc-ai.example.com                    # Let's Encrypt, the default
scripts/tls-proxy.sh enable soc-ai.example.com internal           # Caddy's own CA
scripts/tls-proxy.sh enable soc-ai.example.com cert.pem key.pem   # your own certificate and key
scripts/tls-proxy.sh enable soc-ai.example.com acme \
  https://ca.example.com/acme/local/directory ca-root.pem          # your own ACME CA
```

- `auto`, the default: automatic HTTPS from Let's Encrypt. The name must resolve to this
  host on the public internet. Ports 80 and 443 must be reachable from the internet.
- `internal`: a certificate from Caddy's own CA. The script exports the root as
  `./caddy-root.crt` and prints the trust steps.
- `<cert.pem> <key.pem>`: a certificate from the operator's own CA. The certificate file
  holds the full chain: the leaf first, then each issuer. The script copies the two files into
  `./certs/` as `proxy-cert.pem` and `proxy-key.pem`. To install a renewed pair, run the same
  command with the new files. The script copies the new files and reloads Caddy.
- `acme <directory-url> <root.pem>`: a certificate from an ACME CA on the local network, for
  example step-ca or a Caddy `acme_server`. Caddy obtains the certificate and renews the
  certificate with no key copy. The URL is the https ACME directory of the CA. The root file
  is the CA root certificate. Caddy trusts the root file for the connection to the CA. The
  script copies the root file into `./certs/acme-ca-root.pem` and writes
  `SOC_AI_CADDY_TLS=import acme_ca <directory-url> /certs/acme-ca-root.pem`. The `acme_ca`
  snippet in the `Caddyfile` turns that line into the `ca` and `ca_root` settings. The CA
  must reach this host on port 80 or 443 under the domain name to validate the order. After
  the start the script checks that the served chain ends at the root file. Each client needs
  the same root in the trust store of the client. Use this source if a fleet already trusts a
  private CA.

The script backs up `.env` to `.env.bak-<stamp>` and then changes these settings:

- `SOC_AI_TLS_CERT` and `SOC_AI_TLS_KEY` become blank. soc-ai serves plain HTTP inside the
  compose network.
- `SOC_AI_BIND=127.0.0.1`. Port 8443 stays on the host loopback.
- `SOC_AI_DOMAIN=<domain>` and `SOC_AI_CADDY_TLS=<the tls directive>`. The Caddy container
  receives these two variables and no soc-ai secret.
- `COMPOSE_PROFILES=proxy`. The `caddy` service in `docker-compose.yml` is in the
  `proxy` profile. This line keeps Caddy in every later `docker compose up -d`.
- `PROXY_TRUSTED_IPS=<the subnet of the compose network>`. The script reads the subnet with
  `docker network inspect`. soc-ai trusts the forwarded headers from that subnet. soc-ai
  skips every trusted hop when soc-ai reads the client address. For this reason, the block
  must not cover the addresses that the analysts connect from.

Then the script runs `docker compose up -d`, waits up to 120 s for the certificate, and
prints the URL and a health check. The health check does not verify the certificate. For
`acme`, a second check verifies the chain against the root file. `--dry-run` before the verb
prints the changes and the commands. With that flag, the script changes nothing.

The self-signed pair in `./certs/` stays. The main stack still mounts the two files, and the
direct path needs the two files again after `disable`.

For `internal`, trust the root on each client. The script prints these steps:

```bash
# Fedora, RHEL
sudo cp caddy-root.crt /etc/pki/ca-trust/source/anchors/soc-ai-caddy.crt && sudo update-ca-trust
# Debian, Ubuntu
sudo install -m644 caddy-root.crt /usr/local/share/ca-certificates/soc-ai-caddy.crt && sudo update-ca-certificates
# macOS
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt
# Windows
certutil -addstore -f Root caddy-root.crt
```

Browsers on those hosts trust the root after a restart. Firefox needs a separate import under
Settings, Certificates.

`scripts/tls-proxy.sh status` prints the mode, the domain, the source and one health check.
`scripts/tls-proxy.sh disable` restores the direct path. The script puts the certificate
paths back, removes the five proxy settings, stops and removes Caddy, and starts soc-ai with
TLS on 8443. Caddy's data volume stays, with the Caddy CA.

`setup.sh` also offers the proxy path. `HTTPS_DOMAIN` in `setup.conf`, with `HTTPS_CA=auto` or
`HTTPS_CA=internal`, makes the installer run the command. A second `setup.sh` on the same domain
keeps a source `acme` or your own files, also when `setup.conf` names another source. An
interactive install asks first. To change the source, run `scripts/tls-proxy.sh enable`.

Caddy reloads a changed certificate without downtime. To reload a changed `Caddyfile`:

```bash
docker compose exec caddy caddy reload --config /etc/caddy/Caddyfile
```

`soc-ai doctor` reports `TLS terminates at the proxy` on this path. With podman-compose, pass
`--profile proxy` on each compose command. podman-compose does not read `COMPOSE_PROFILES`
from `.env`.

#### The direct path: TLS termination in soc-ai

Create a `certs/` directory in the repo root. Generate a self-signed certificate there, or
copy in a CA-signed pair:

```bash
mkdir -p ./certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj "/CN=soc-ai" \
  -addext "subjectAltName=DNS:soc-ai.local,IP:<your-host-ip>" \
  -keyout ./certs/key.pem \
  -out    ./certs/cert.pem
# The container runs as uid 1000. It reads these files through a bind mount
# that carries no ACLs. Keep the cert world-readable, mode 0644. Give the
# private key to gid 1000 and make it group-readable, mode 0640. The container
# can then read the key, and the host does not expose it to every user. If you
# cannot chgrp on this host, use 0644. The container boots with that mode too.
chmod 644 ./certs/cert.pem
chgrp 1000 ./certs/key.pem && chmod 640 ./certs/key.pem
```

The compose file bind-mounts `./certs/cert.pem` to `/etc/soc-ai/cert.pem` and
`./certs/key.pem` to `/etc/soc-ai/key.pem`. Both mounts are read-only. The
`SOC_AI_TLS_CERT` and `SOC_AI_TLS_KEY` variables in the container point at these paths by
default. If the files are mounted elsewhere, override the two variables in `.env`.

> **SELinux hosts: Fedora, RHEL, Rocky and podman.** The certificate and key bind
> mounts already ship with the `,Z` relabel suffix, as `:ro,Z`. These two mounts need no
> change. Without that suffix the container gets `Permission denied`, even at mode 644.
> Append `,Z` to each added bind mount on an SELinux host too. On a host without SELinux the
> suffix does nothing.

#### TLS certificate replacement

The self-signed pair can be replaced with a certificate from an internal CA or from
Let's Encrypt. Copy the new files to the same mounted paths. Then restart the container.
soc-ai reads the certificate and the key once at start. A new file has no effect until
the restart:

```bash
cp your-ca-cert.pem  ./certs/cert.pem   # the full chain (leaf + intermediates)
cp your-ca-key.pem   ./certs/key.pem
chmod 644 ./certs/cert.pem
chgrp 1000 ./certs/key.pem && chmod 640 ./certs/key.pem   # readable by the container uid
docker compose restart soc-ai
```

Keep the filenames `cert.pem` and `key.pem`, because the compose mounts and the
`SOC_AI_TLS_CERT` and `SOC_AI_TLS_KEY` variables point at these names. Or update the mounts
and the variables to match new names. On an SELinux host the `,Z` relabel applies
automatically at the next start.

After the replacement, open Settings and check the TLS panel, or run `soc-ai doctor`. Both inspect
the files on disk. Neither reads the files that soc-ai loaded at start. The panel says
"Restart soc-ai to load them" until the restart.
`GET /api/v1/config/tls` returns the same record.

---

### 3. Build and start

```bash
docker compose up -d
```

Watch the startup. The database migration runs automatically on the first boot:

```bash
docker compose logs -f soc-ai
```

Run the liveness check. The check says whether the server answers:

```bash
curl -k https://localhost:8443/healthz
# → {"status":"alive","checks":"None. This is a liveness probe only. It probes no dependency. …",
#    "version":"<version>","so_auth":"kratos",...}
```

This check probes nothing. The check passes when the grid is unreachable, the model gateway
is down and no analyst model is set. The container healthcheck polls this check. The
healthcheck asks in HTTPS when `SOC_AI_TLS_CERT` is set. The healthcheck asks in plain HTTP
when `SOC_AI_TLS_CERT` is blank, which is the proxy path. A
`healthy` state in `docker ps` means only that the process is up. The healthcheck does not
check the install. For that, run the doctor:

```bash
docker compose exec soc-ai python -m soc_ai doctor
```

---

### 4. Open the web UI

Open `https://<host>:8443/app` and log in as the bootstrap admin. The
username is `admin`. If `.env` sets `BOOTSTRAP_ADMIN_PASSWORD`, use that password.
Otherwise soc-ai generates the password at the first start and writes the password once to
a sidecar file in the data volume, mode `0600`. Read the password with:

```bash
docker exec soc-ai cat /var/lib/soc-ai/data/bootstrap-admin-password.txt
```

The container log names that file and holds no password. If the data directory
is not writable at startup, the password goes to the log.
`docker compose logs soc-ai` shows the password then. Change the password after the first
login. Use the account menu, then **Change password**. soc-ai then deletes the file.
If the log says that soc-ai could not delete the file, delete the file by hand.

At the first visit, the browser asks to accept the self-signed certificate.

The image serves two surfaces on the same port. Bare `/` redirects to `/app`.

| Path        | What                                                |
|-------------|-----------------------------------------------------|
| `/app`      | The React console: alerts, investigations, config   |
| `/api/v1/*` | The JSON API that the console and integrations use  |

---

## Required mounts summary

| Host path / volume       | Container path                      | Mode | Purpose                                    |
|--------------------------|-------------------------------------|------|--------------------------------------------|
| `./certs/cert.pem`       | `/etc/soc-ai/cert.pem`              | ro   | TLS certificate                            |
| `./certs/key.pem`        | `/etc/soc-ai/key.pem`               | ro   | TLS private key                            |
| `.env` (via `env_file`)  | none, environment variables only    | n/a  | All configuration + secrets                |
| `soc_ai_data` (volume)   | `/var/lib/soc-ai/data`              | rw   | SQLite DB + session store                  |
| `soc_ai_blocklists` (vol)| `/var/lib/soc-ai/blocklists`        | rw   | URLhaus/Feodo/Tor/internal blocklist cache |
| `soc_ai_maxmind` (vol)   | `/var/lib/soc-ai/maxmind`           | rw   | MaxMind GeoLite2 .mmdb files               |
| `soc_ai_cloud_prefixes`  | `/var/lib/soc-ai/cloud_prefixes`    | rw   | AWS/GCP/Azure/Cloudflare prefix JSON       |
| `soc_ai_evals` (vol)     | `/var/lib/soc-ai/evals`             | rw   | Nightly quality-eval bundles + critiques   |

`soc_ai_evals` holds the per-alert bundles and the Oracle critiques behind every point on
the Verdict quality panel on Status. The bundles and the critiques are the only evidence
for or against a regression alarm. Nothing regenerates this data. Without the volume, this
data lives in the container filesystem, and every recreate deletes this data.

The soc-ai service uses these 5 named volumes. `docker compose up` creates the volumes
automatically. The volumes survive `docker compose down`. Only `docker compose down -v`
deletes the data.

The compose file declares 3 more volumes, and each belongs to a profile.
`soc_ai_postgres` belongs to the `postgres` profile. `caddy_data` and `caddy_config`
belong to the `proxy` profile. Compose creates each of these volumes only when the profile
of the volume is on.

---

## Enrichment data

The `python -m soc_ai blocklists refresh` CLI command populates the blocklists and the
cloud prefixes. Run the command once after the first boot. Then run the command on a weekly
schedule:

```bash
# Initial seed (runs inside the container, writes to the mounted volumes)
docker compose run --rm soc-ai python -m soc_ai blocklists refresh

# Or as a cron job on the host (via docker exec):
docker exec soc-ai python -m soc_ai blocklists refresh
```

### GeoIP and ASN data

No command in soc-ai downloads the MaxMind GeoLite2 databases. The databases need a
MaxMind account, and the databases arrive as a tarball. Fetch the databases with the free
license key of the account. Then copy the two files into the `soc_ai_maxmind` volume:

```bash
docker cp GeoLite2-City.mmdb soc-ai:/var/lib/soc-ai/maxmind/
docker cp GeoLite2-ASN.mmdb soc-ai:/var/lib/soc-ai/maxmind/
docker compose restart soc-ai
```

soc-ai opens the files at startup. The restart is necessary for that reason. Uid 1000
must be able to read the files, the same as every other mount. Without the files, GeoIP and
ASN enrichment report nothing. Everything else still works. `MAXMIND_LICENSE_KEY` in
`.env` triggers no download. The Data sources page only shows whether a key is on file.
[BLOCKLISTS.md](BLOCKLISTS.md#maxmind-geoip) has the full procedure.

---

## Install on a host with no internet

A second machine with internet access gets the source and the image. Copy the files to the
closed host, and run `./setup.sh --prebuilt` there. The steps need a release later than 1.6.3,
because `setup.sh` of 1.6.3 and earlier always pulls the image.

Limits:

- The closed host must reach the Security Onion grid and the model gateway.
- Install Docker, the compose plugin, `curl` and `openssl` on the closed host first. Use the
  package mirror of the site.
- Use the direct TLS path and the SQLite store. The proxy path and PostgreSQL need the images
  of Caddy and PostgreSQL, and these steps do not transfer them.

The connected machine contacts these hosts:

| Host | What it gives |
| --- | --- |
| `github.com` | The source |
| `ghcr.io` and `pkg-containers.githubusercontent.com` | The image |

The feeds come from other hosts. [Host with no internet
access](BLOCKLISTS.md#host-with-no-internet-access) gives the steps to copy them. For each
path on which data can leave the network at run time, see
[Unattended writes and egress](SAFETY_MODEL.md#unattended-writes-and-egress).

### Files from the connected machine

Set `RELEASE` to the version, with no `v` in front. Use `linux/arm64` for an ARM host.

```bash
RELEASE="x.y.z"
git clone --branch "v$RELEASE" https://github.com/nuk3s/soc-ai.git
tar czf "soc-ai-src-$RELEASE.tar.gz" --exclude=soc-ai/.git soc-ai
docker pull --platform linux/amd64 "ghcr.io/nuk3s/soc-ai:$RELEASE"
docker image inspect --format '{{index .RepoDigests 0}}' "ghcr.io/nuk3s/soc-ai:$RELEASE"
docker save -o "soc-ai-$RELEASE.tar" "ghcr.io/nuk3s/soc-ai:$RELEASE"
sha256sum soc-ai-"$RELEASE".tar soc-ai-src-"$RELEASE".tar.gz > SHA256SUMS
```

Compare the digest with [the package page on GHCR](https://github.com/nuk3s/soc-ai/pkgs/container/soc-ai).
Carry `SHA256SUMS` on a separate path. The file finds a damaged copy. It does not prove the
origin.

### Install on the closed host

```bash
RELEASE="x.y.z"
sha256sum -c SHA256SUMS
tar xzf "soc-ai-src-$RELEASE.tar.gz"
docker load -i "soc-ai-$RELEASE.tar"
cd soc-ai
./setup.sh --prebuilt
```

`setup.sh` finds the image on the host and does not pull it. Answer n to the question about
enrichment data. With `--auto`, `setup.sh` tries the refresh with no question. The refresh
fails, and the install continues.

### Update on the closed host

1. Check the data directory and make a backup, as the section [Update](#update) says.
2. Get the files of the new release on the connected machine, and copy them to the closed host.
3. Run `sha256sum -c SHA256SUMS`. Then unpack the source over the old directory and load the
   image. The source archive holds no `.env` and no `certs/`, so both stay.
4. Set the new release in the line `SOC_AI_IMAGE_TAG` of `.env`.
5. Run `docker compose up -d` with no pull. Then check the version, as step 5 of
   [Update of a prebuilt install](#update-of-a-prebuilt-install) says.

---

## Update

**Check the data directory first.** Run `docker exec soc-ai printenv SOC_AI_DATA_DIR`. If the
command prints a value other than `/var/lib/soc-ai/data`, do not update yet. Do the steps in [Data directory](#data-directory)
first, because the update deletes a store in the container layer.

**Back up first.** Migrations run automatically at startup, and soc-ai does not
support a schema downgrade. An old image refuses to start against a migrated database.
To undo a bad upgrade, restore a snapshot. Take a snapshot before every upgrade.
See [Backup and restore](#backup-and-restore) for the full command. See
[Rollback](#rollback) for the steps to undo an upgrade:

```bash
ARCHIVE=/var/lib/soc-ai/data/backups/soc-ai-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
docker exec soc-ai python -m soc_ai backup --out "$ARCHIVE"
docker cp "soc-ai:$ARCHIVE" .
```

The archive stays in the data volume. Remove old archives from `/var/lib/soc-ai/data/backups` by
hand, or use the script in [Backup schedule and retention](#backup-schedule-and-retention).

Then update a source install with one command. An install made by `./setup.sh --prebuilt`
runs a published image, and this command does not update it. Use
[Update of a prebuilt install](#update-of-a-prebuilt-install) for that install.

```bash
git pull && docker compose up -d --build
```

That command rebuilds the image and recreates the container. Nothing else is
needed:

- **The database needs no migration step.** A schema migration runs automatically at
  container start. The migration runs inside a transaction, so a failure rolls back cleanly.
  A manual `alembic` command is never necessary.
- **The data stays in place.** The SQLite DB, the sessions and the enrichment caches
  live in named Docker volumes. A volume survives a container replacement. Only
  `docker compose down -v` deletes a volume. This holds only when `.env` sets no other
  `SOC_AI_DATA_DIR`. See [Data directory](#data-directory).
- **The existing `.env` keeps working.** soc-ai ignores an unknown key. A setting that
  a new version removed or renamed therefore does not stop the container from booting.
- **A new release can add a volume.** `docker compose up -d` reads the mounts
  from `docker-compose.yml` in the repo. A `git pull` therefore adds a new mount
  automatically. For a hand-maintained compose file, diff that file against the repo file
  after every upgrade. A mount that is not copied across raises no error. soc-ai
  then writes into the container filesystem, and the next recreate deletes the data.

!!! warning "One new volume for an upgrade from 1.2.7 or earlier"

    Release 1.2.8 added a fifth named volume, `soc_ai_evals`, mounted at
    `/var/lib/soc-ai/evals`. The volume holds the nightly quality-eval bundles. Those
    bundles are the per-alert artifacts and the Oracle critiques behind every
    point on the Verdict quality panel on Status. The bundles are the only
    evidence for or against a regression alarm. Before release 1.2.8, soc-ai wrote
    the bundles inside the container, so every `docker compose up -d` deleted the bundles.

    With the repo compose file, the upgrade command above is all that is necessary. The
    upgrade has two consequences:

    - **The bundles written before the upgrade are gone.** The old bundles lived on the
      container filesystem that the upgrade replaces. The trend rows
      survive, because the trend rows live in the DB. Only the artifacts that the trend rows
      point at are lost. Nothing regenerates these artifacts. Thus an alarm from before the
      upgrade can no longer be checked against the critiques of the alarm.
    - **A hand-maintained compose file needs the mount added.** Add
      `soc_ai_evals:/var/lib/soc-ai/evals` under the service, and
      `soc_ai_evals:` in the top-level `volumes:` block. Mount the volume at that exact
      path. The image creates `/var/lib/soc-ai/evals` as uid 1000. A volume at a
      path that the image never created is root-owned. The nightly
      run detects that, keeps running against `./evals`, and logs
      `cannot use … for eval bundles (not writable by this user)`.

Verify the new build:

```bash
docker compose ps                          # soc-ai should be "healthy", which means ALIVE
curl -k https://localhost:8443/healthz      # → {"status":"alive","version":"…"}
docker compose exec soc-ai python -m soc_ai doctor   # the actual verdict
```

The first two commands say that the process is up again. Only the doctor says the
install still works. The doctor is the check that touches Elasticsearch, the
Security Onion API, the model gateway and the audit-write grant.

### Update of a prebuilt install

An install made by `./setup.sh --prebuilt` runs the published image from GHCR. The line
`SOC_AI_IMAGE_TAG` in `.env` pins the release. Compose reads that pin for
`docker compose pull` and for `docker compose up -d`. A tag in front of one command applies
to that command only. Thus `SOC_AI_IMAGE_TAG=1.6.1 docker compose pull soc-ai && docker
compose up -d` pulls 1.6.1, but it starts the release of the pin in `.env` again.

Do these steps in this order. The commands use 1.6.3 as the example of a new release.

1. Check the data directory and make a backup, as the section [Update](#update) says.
2. Run `git pull`. A new compose file can add a volume.
3. Set the new release in `.env`, and read the line again:

    ```bash
    sed -i 's/^SOC_AI_IMAGE_TAG=.*/SOC_AI_IMAGE_TAG=1.6.3/' .env
    grep '^SOC_AI_IMAGE_TAG=' .env
    ```

    If `.env` has no `SOC_AI_IMAGE_TAG` line, add the line `SOC_AI_IMAGE_TAG=1.6.3`.

4. Pull the image and start the container:

    ```bash
    docker compose pull soc-ai
    docker compose up -d
    ```

5. Check the version:

    ```bash
    docker compose images soc-ai
    curl -k https://localhost:8443/healthz
    docker compose exec soc-ai python -m soc_ai doctor
    ```

    The image tag and the `version` field of `/healthz` show 1.6.3. If they show the old
    release, step 3 did not change `.env`.

### Backup and restore

With the store in PostgreSQL, `soc-ai backup` refuses. See [PostgreSQL](#postgresql).

`soc-ai backup` snapshots the store through the SQLite backup API, so the backup is safe
while the app is running. Do not `docker cp` the bare `.db` file out of a live
container. The store runs WAL journaling, and a raw copy of a live database
can hold torn pages. The archive carries the DB snapshot, the app-owned sidecar files
next to the DB, and a manifest that records the schema migration head. The sidecar
files are the decision-record signing key and the pinned sensor `known_hosts`.

```bash
# Back up. The app can stay running.
ARCHIVE=/var/lib/soc-ai/data/backups/soc-ai-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
docker exec soc-ai python -m soc_ai backup --out "$ARCHIVE"
docker cp "soc-ai:$ARCHIVE" .
```

Status and Settings read the archives in `/var/lib/soc-ai/data/backups`. The copy on the host
does not show there. The script in [Backup schedule and retention](#backup-schedule-and-retention)
removes old archives from that directory. Without the script, remove them by hand.

The archive does not hold `.env` or `certs/`. `.env` holds the connections, the credentials and
`CONFIG_SECRET_KEY`. Copy both after each change, and keep mode `0600` on the copy of `.env`.
Keep that copy apart from the archives, because its key decrypts the secrets in the store.

The backup excludes the enrichment caches by default. Those caches are the
blocklists, the MaxMind databases and the cloud prefixes. The caches are much larger than
the DB. Add `--full` to include the caches. Do that on an air-gapped host, where nothing
can fetch the caches again.

`soc-ai blocklists refresh` downloads the blocklists and the cloud prefixes again.
Copy the `.mmdb` files back by hand, the same way as at the first install. See
[Enrichment data](#enrichment-data).

#### Backup schedule and retention

The Docker stack ships no in-app scheduler for backups, the same as for the
blocklist refresh. Add a host cron job or a systemd timer. The script below
snapshots the store into a dated archive in the data volume. In the data volume it keeps the
archives of the last two days. It deletes the older ones before the copy to the host, so a failed
copy does not fill the volume. The script then copies the archive to the host and deletes each
host copy older than 14 days:

```bash
#!/usr/bin/env bash
# /usr/local/bin/soc-ai-backup.sh: nightly backup with N-day retention.
set -euo pipefail
DEST=/var/backups/soc-ai            # host dir; must exist and be writable by cron
RETAIN_DAYS=14
COMPOSE=/opt/soc-ai/docker-compose.yml
ARCHIVE=/var/lib/soc-ai/data/backups/soc-ai-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
mkdir -p "$DEST"
docker compose -f "$COMPOSE" exec -T soc-ai \
  python -m soc_ai backup --out "$ARCHIVE"
# Status reads this directory. Keep the archives of the last two days there.
docker compose -f "$COMPOSE" exec -T soc-ai find /var/lib/soc-ai/data/backups \
  -name 'soc-ai-backup-*.tar.gz' -type f -mtime +1 -delete
docker compose -f "$COMPOSE" cp "soc-ai:$ARCHIVE" "$DEST/"
# Retention: delete backups older than RETAIN_DAYS.
find "$DEST" -name 'soc-ai-backup-*.tar.gz' -type f -mtime "+$RETAIN_DAYS" -delete
```

```cron
# /etc/cron.d/soc-ai-backup: nightly backup, 02:47
47 2 * * *  root  /usr/local/bin/soc-ai-backup.sh >/var/log/soc-ai-backup.log 2>&1
```

Store the backups on another host. The backups hold the decision-record signing key, the
pinned sensor `known_hosts` and the full store. The store holds the password hashes and the
encrypted secrets. soc-ai writes the archive with mode `0600`, whatever the umask.
Keep that mode on every copy of the archive. The archive never includes the one-shot
`bootstrap-admin-password.txt`. Test a restore at regular intervals.

Restore refuses every dangerous step without `--yes`. Restore does not overwrite an
existing store, and restore prints exactly what the command would replace. Restore does not
restore under an app that looks live. An app looks live if the write-ahead log of the app has
recent activity. Restore also refuses an archive from a newer soc-ai, even with `--yes`.
soc-ai does not support a schema downgrade. An older archive is always fine, because
the app migrates the older archive to head at the next startup.

Restore reads the whole archive before it changes the store. When the archive is cut off or damaged,
the command stops with an error, and the store stays as it was. Copy the archive again.

On a new host, put the saved `.env` and `certs/` in place first. With another
`CONFIG_SECRET_KEY`, soc-ai cannot read the secrets saved in the console. soc-ai then uses the
values in `.env`. Set those secrets again in Settings.

```bash
# Restore. Stop the app first, then run the restore in a one-off container.
docker cp ./soc-ai-backup-<stamp>.tar.gz soc-ai:/var/lib/soc-ai/data/restore.tar.gz
docker compose stop soc-ai
docker compose run --rm soc-ai \
  python -m soc_ai restore /var/lib/soc-ai/data/restore.tar.gz --yes
docker compose up -d soc-ai
docker exec soc-ai rm /var/lib/soc-ai/data/restore.tar.gz
```

A restore does not change the audit records on the grid. A bulk press after a restore gets a new
id. In records from 1.6.3 and earlier, two presses can share an id. Compare the times of those
records.

### Rollback

The schema only ever moves forward. An older image refuses to start against a database
that a newer image migrated. The older code cannot find the newer revision. The start fails
with `Can't locate revision identified by`. This holds for an additive migration too.

[CHANGELOG.md](https://github.com/nuk3s/soc-ai/blob/main/CHANGELOG.md) names each
migration. If the upgrade added no migration, the older image starts against the same
database. Check out the previous tag and rebuild. The volumes stay untouched:

```bash
git checkout v1.2.0 && docker compose up -d --build
```

If the upgrade added a migration, restore the snapshot from before the upgrade:

1. Check out the previous tag. Rebuild the image with `docker compose build soc-ai`.
2. Run the restore steps from [Backup and restore](#backup-and-restore). The restore
   replaces the store with the snapshot, so the restore loses every write since the snapshot.
3. Start the container with `docker compose up -d soc-ai`.

### Update compatibility

Inside one major version, an update needs no manual migration and no change to
the `.env` file. A new setting ships with a safe default. A renamed setting keeps the
old name as an alias, so `HEAVY_MODEL` still works after the rename to
`ANALYST_MODEL`. A migration is additive. A change that cannot keep these rules
waits for the next major version.
[CHANGELOG.md](https://github.com/nuk3s/soc-ai/blob/main/CHANGELOG.md) names such a change.

---

## PostgreSQL

soc-ai keeps the store in SQLite by default. SQLite has one writer. At corporate scale, the
scheduler, the sweeps and the console contend for that writer. The compose file carries an
optional `postgres` service for that case. [DEPLOYMENT.md, "PostgreSQL"](DEPLOYMENT.md#13-postgresql)
lists what changes and the limits.

The service is in the `postgres` profile, so a plain `docker compose up -d` does not start
the service. The service publishes no port. soc-ai reaches the service on the compose network
as `postgres:5432`. The data of the service lives in the `soc_ai_postgres` volume. At start,
soc-ai waits up to 60 s for the server to accept connections.

### A fresh install

`./setup.sh` asks "Keep the store in PostgreSQL?". On a fresh install, the answer yes writes
three lines to `.env`:

```bash
SOC_AI_POSTGRES_PASSWORD='<generated>'
SOC_AI_DATABASE_URL='postgresql+asyncpg://soc_ai:<generated>@postgres:5432/soc_ai'
COMPOSE_PROFILES=postgres
```

The server keeps the password of the first start. Do not change `SOC_AI_POSTGRES_PASSWORD` after the
first start. `scripts/tls-proxy.sh` keeps `postgres` in `COMPOSE_PROFILES` when the script adds
or removes `proxy`. setup.sh offers PostgreSQL on a fresh install only. On a host with a `.env`,
the SQLite store can hold data, so a move is a copy. The steps follow.

### Migration of an existing store

Stop soc-ai and back up the SQLite store first.

```bash
docker compose stop soc-ai
docker compose run --rm soc-ai \
  python -m soc_ai backup --out /var/lib/soc-ai/data/before-postgres.tar.gz
```

Add `postgres` to the `COMPOSE_PROFILES` line in `.env`. If the line is absent, write the line. With
the proxy path on, the line reads `COMPOSE_PROFILES=proxy,postgres`. Do not set
`SOC_AI_DATABASE_URL` yet. The copy reads the SQLite store that the settings name. Then add a
password and start the server alone.

```bash
echo "SOC_AI_POSTGRES_PASSWORD=$(openssl rand -hex 24)" >> .env
docker compose up -d postgres
```

Run the copy with `--dry-run` in a one-off container, then without the flag. The password goes in
`PGPASSWORD`. The URL then holds no password.

```bash
PW=$(grep '^SOC_AI_POSTGRES_PASSWORD=' .env | tail -1 | cut -d= -f2)
docker compose run --rm -e PGPASSWORD="$PW" soc-ai \
  python -m soc_ai store migrate --dry-run --to postgresql+asyncpg://soc_ai@postgres:5432/soc_ai
docker compose run --rm -e PGPASSWORD="$PW" soc-ai \
  python -m soc_ai store migrate --to postgresql+asyncpg://soc_ai@postgres:5432/soc_ai
```

The dry run prints the rows per table and lists each stored value that PostgreSQL refuses. The
copy writes every table in one transaction and reports the counts that the target holds. Then
point soc-ai at the new store, start soc-ai and run the doctor.

```bash
echo "SOC_AI_DATABASE_URL=postgresql+asyncpg://soc_ai:${PW}@postgres:5432/soc_ai" >> .env
docker compose up -d soc-ai
docker compose exec soc-ai python -m soc_ai doctor
```

The SQLite file stays in the `soc_ai_data` volume. soc-ai does not read the file while
`SOC_AI_DATABASE_URL` is set.

### PostgreSQL store backup

`soc-ai backup` refuses a PostgreSQL store and names `pg_dump`. Dump the database from the
service. Back up the `soc_ai_data` volume with the dump. The volume holds the signing key and
`known_hosts`. Keep a copy of `.env` too. See [Backup and restore](#backup-and-restore).

```bash
docker compose exec -T postgres \
  pg_dump --username=soc_ai --format=custom soc_ai > "soc-ai-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

## Uninstall

[Uninstall](UNINSTALL.md) removes the stack, its volumes and the objects of soc-ai on
Security Onion.

## Comparison with rsync and systemd

The Docker path and the rsync + systemd path have the same production capability.
`DEPLOYMENT.md` describes the second one. Choose the preferred path:

| Concern          | systemd (DEPLOYMENT.md)          | Docker (this guide)                       |
|------------------|----------------------------------|-------------------------------------------|
| Isolation        | OS user + systemd hardening      | Container namespace                       |
| Updates          | rsync + `uv sync` + restart      | `docker compose build` + `up -d`          |
| Data persistence | Host filesystem                  | Named Docker volumes                      |
| TLS              | Host cert paths in `.env`        | `./certs/` bind-mount                     |
| Enrichment data  | `/var/lib/soc-ai/...` on host    | Named volumes (same CLI command to seed)  |
| Port binding     | Direct (uvicorn on :8443)        | Direct (port-mapped to :8443)             |

An upgrade is easier to follow on the Docker path, because the image is
immutable and the state is in volumes. The Docker path also avoids the SELinux caveats on a
Fedora host. soc-ai supports both paths.

---

## Install traps

These problems occur on real installs. `/healthz` shows none of these problems, because
the endpoint only checks that the server is up. The endpoint never touches an upstream. Each problem
appears as a failed first hunt. The boot succeeds.

### Upstream TLS trust

This problem applies to Security Onion, Elasticsearch, LiteLLM and MISP.

The container image ships the public CA bundle only. A lab Security Onion,
Elasticsearch, LiteLLM or MISP often uses a self-signed certificate or an
internal-CA certificate. The first hunt then fails with
`CERTIFICATE_VERIFY_FAILED` in `docker compose logs soc-ai`, and `/healthz` still
passes. Fix the problem in `.env`:

```ini
SO_VERIFY_SSL=false        # Security Onion web API (Kratos)
ES_VERIFY_SSL=false        # Elasticsearch
LITELLM_VERIFY_SSL=false   # LiteLLM gateway
```

For SO, ES and MISP, point at the CA file. That is better than a disabled
check. Bind-mount the CA into the container and reference the CA file:

```ini
SO_CA_BUNDLE=/etc/soc-ai/so-ca.pem
ES_CA_BUNDLE=/etc/soc-ai/es-ca.pem
MISP_CA_BUNDLE=/etc/soc-ai/misp-ca.pem
```

Add the `,Z` SELinux relabel suffix to a CA bind-mount, the same as the cert mounts.
The LiteLLM client takes no CA file. For LiteLLM, use `LITELLM_VERIFY_SSL=false` or a
certificate that the container's public bundle already trusts.

### Port 8443 conflict with the Security Onion nginx

A stock Security Onion manager already runs nginx on 8443. An earlier soc-ai install can
also use that port. If soc-ai runs on the SO host or near the SO host, remap the host port with
`SOC_AI_PORT` in `.env`:

```ini
SOC_AI_PORT=9443    # host side; the container still listens on 8443 internally
```

Then open the new port on a host with a firewall or SELinux:

```bash
sudo firewall-cmd --add-port=9443/tcp --permanent && sudo firewall-cmd --reload
```

### Docker port publication and firewalld

Docker inserts the Docker iptables and nftables rules ahead of firewalld. The
`"${SOC_AI_BIND:-0.0.0.0}:${SOC_AI_PORT:-8443}:8443"` mapping binds `0.0.0.0` by
default. A published port is therefore reachable from any host that can route to
this host. That holds even if firewalld shows the port closed.
`firewall-cmd --list-ports` does not list the port. An added or removed firewalld rule
does not change the reachability of the port. To restrict who can reach the console,
work at the Docker layer:

- **Bind a specific host IP** with `SOC_AI_BIND` in `.env`. Docker then does not
  publish the port on every interface. For localhost only, behind a reverse proxy:

  ```ini
  SOC_AI_BIND=127.0.0.1    # host side. The container still listens on :8443
  ```

  For the address on the management LAN: `SOC_AI_BIND=203.0.113.5`. `SOC_AI_PORT`
  stays a plain port number. The container reads the same `.env`. An `IP:PORT`
  value there fails validation before the app listens.
- Or add a rule to the `DOCKER-USER` iptables chain to filter source
  addresses. Docker evaluates that chain before the Docker publish rules.

An audit of the host firewall alone wrongly reports that the console is closed.

### Hostname resolution in the bridge network

A URL such as `https://litellm.example.com:4000` can resolve *on the host*,
through the host's `/etc/hosts` file or a local resolver. The URL does not resolve
inside the container's bridge network, because the host's `/etc/hosts` does not
propagate into the container. The first hunt then fails with a DNS error or a
connection error. There are 3 fixes:

- Use an IP address in `.env`. This is the simplest way:
  `LITELLM_BASE_URL=https://203.0.113.5:4000`.
- Add an `extra_hosts:` entry to the `soc-ai` service in `docker-compose.yml`:
  ```yaml
      extra_hosts:
        - "litellm.example.com:203.0.113.5"
  ```
- Point the names at a DNS server that the container can reach.

### A gateway on the soc-ai host

The `soc-ai` service does not use the network of the host. In the container,
`localhost` and `127.0.0.1` are the container itself. So
`LITELLM_BASE_URL=http://localhost:4000` reaches no gateway, also when the
gateway runs on the same host. `setup.sh` fetches the model list from the host,
where that URL works. The installer then reports a model list, and each model
call of the app fails.

To reach a gateway on the host from the container, do these steps:

1. Add an `extra_hosts:` entry to the `soc-ai` service in `docker-compose.yml`.
   The `host-gateway` value is the address of the host on the bridge network.

   ```yaml
       extra_hosts:
         - "host.docker.internal:host-gateway"
   ```

2. Set `LITELLM_BASE_URL=http://host.docker.internal:4000` in `.env`.
3. Make the gateway listen on an address that the bridge network can reach. A
   gateway that listens on `127.0.0.1` alone refuses the container.
4. Run `docker compose up -d`. A `restart` does not read `.env` again.

The bundled backend of [Lesser models](LESSER_MODELS.md#standing-one-up) needs
none of these steps. Its gateway joins the compose network as `http://litellm:4000`.

### PCAP key mount

The `./certs/so_pcap` SSH-key bind mount in `docker-compose.yml` is commented out
by default, so live PCAP retrieval is off. To turn live PCAP retrieval on:

1. Uncomment the mount line in `docker-compose.yml`. Keep the trailing `,Z` SELinux suffix:
   ```yaml
       - ./certs/so_pcap:/etc/soc-ai/so_pcap:ro,Z
   ```
2. Put a de-privileged sensor SSH key at `./certs/so_pcap`. Give the key to the
   in-container uid 1000, and make it readable by that uid alone:

   ```bash
   sudo chown 1000:1000 ./certs/so_pcap
   sudo chmod 600 ./certs/so_pcap
   ```

   Do not use mode 0644. Each user of the host can then read the private key.
   When the host user has uid 1000, the container user owns that key too.
   OpenSSH then refuses the key, because other users can read it, and the PCAP
   fetch fails.
3. Set in `.env`:
   ```ini
   PCAP_ENABLED=true
   SO_SSH_HOST=<sensor-host-or-ip>
   SO_SSH_KEY=/etc/soc-ai/so_pcap
   ```

soc-ai fails fast at startup if `PCAP_ENABLED=true` and `SO_SSH_HOST` is empty.
[SECURITY-ONION-SETUP.md](SECURITY-ONION-SETUP.md) says why this path needs an SSH key.
This path uses no ES role and no SO role.

### Blocklist refresh schedule

The systemd path can run a timer. The Docker stack ships no scheduler for the
enrichment refresh. Without one, the blocklists and the cloud prefixes go stale.
Add a host cron job or another scheduler that runs the refresh at an interval:

```cron
# /etc/cron.d/soc-ai-blocklists: weekly refresh, Sundays 03:17
17 3 * * 0  root  docker compose -f /opt/soc-ai/docker-compose.yml exec -T soc-ai python -m soc_ai blocklists refresh
```

### Profile sweep schedule

soc-ai runs the profile sweep inside the app. The sweep compares each host with
the baseline of the host, records each departure as an observation, and forms a lead from
the observations that accumulate. The sweep runs every 60 minutes by default, and the floor is 15
minutes. Set the interval in Settings → Hunting → *Minutes between profile
sweeps*. Turn the sweep off with *Run the profile sweep* in the same section.
Both settings apply live, with no restart.

soc-ai does not run the sweep on a demo deployment or while Elasticsearch is
down. The sweep makes no model call.

Do not add a host cron job for the sweep. Two schedulers run the same sweep twice and
double the query load on Security Onion. `soc-ai priors --record` stays
available for a run by hand.

### Nightly quality micro-eval schedule

`soc-ai eval-nightly` investigates a handful of real alerts and one synthetic
true positive. The command writes one row to
the local quality trend, on the Verdict quality panel on Status. The command alarms
through the notification webhook if the new point regresses against the history of the
trend. The verdicts then get a measurement every night. A drop in quality after
a change of the inference engine or of the model shows on the next point.

The simplest schedule is in-app. Open Settings → Quality → *Nightly quality eval*.
The eval runs daily at the configured UTC hour. The Verdict quality panel on Status
also has a Run now button. Only one run happens at a time, from the button or from the schedule. The
in-app scheduler skips the daily slot if a snapshot from today already exists, for
example from a host cron. A host cron does not skip the slot, so pick ONE
scheduler: the toggle, or this host cron:

```cron
# /etc/cron.d/soc-ai-quality: nightly micro-eval, 02:17
17 2 * * *  root  docker compose -f /opt/soc-ai/docker-compose.yml exec -T soc-ai python -m soc_ai eval-nightly
```

soc-ai picks the mode. With `oracle_enabled` on, the Oracle grades each run. That
mode makes one cloud call per alert, and the agreement rate joins the trend.
Otherwise soc-ai uses the local mode, with no Oracle call. The trend
then carries the fallback and error rates, the verdict distribution and the latency.
The Verdict quality panel labels which mode measured each point.

Force either mode with `--graded` or `--local`. Tune the sample size
`quality_nightly_n` and the alarm threshold `quality_alarm_drop` live, in the
Quality section of the Settings page.

#### Synthetic true positive

A real alert has no known answer. On a quiet grid each alert is benign, so a
batch of real alerts alone cannot show that soc-ai finds an intrusion. Each run
therefore plants one synthetic true positive beside the real alerts. The
setting is `quality_nightly_synth_n`. The default is 1 and the maximum is 3.
Set 0 to plant nothing.

- The scenario comes from the easy tier of the catalogue in
  `soc_ai/eval/synth_scenarios/`. The scenario changes each day.
- A scenario can need an input that the deployment loads, for example a
  reputation feed. The scenario file lists each input under `requires`. Before
  each run soc-ai compares the list with the feeds that are loaded. soc-ai does
  not plant a scenario with a missing input, so that scenario cannot raise the
  alarm. The snapshot names each such scenario and the missing input.
- If no scenario is eligible, the run plants nothing. The snapshot states the
  cause and the run raises no alarm for a miss.
- soc-ai compares the verdict of the synthetic run with the known answer. The
  synthetic run does not go to the Oracle and uses no Oracle quota.
- A synthetic run that does not return a true positive raises the quality alarm.
  The alarm text names the scenario and the verdict of the run.
- A synthetic run that fails is not a miss. The snapshot records the synthetic run as
  not measured and states the cause.
- The numbers of the real alerts do not include the synthetic run.

The run writes to the grid. The run writes the synthetic documents to `logs-synth-*`
and removes the synthetic documents when the batch ends. The Security Onion account of
soc-ai needs write access to that pattern. If the grid refuses the write, the real alerts
still run and the snapshot states the cause. soc-ai never reads a synthetic
document outside this run. Security Onion shows the synthetic alert until the
run removes the alert. Each synthetic document carries the field `synth.scenario_id`.

soc-ai records the address of each synthetic document that soc-ai writes. The
record is the file `synth_documents.json` in the batch directory. soc-ai deletes
each document by that address. The run sends no delete by query, so the run cannot
delete a document that the run did not write.

If a delete fails, the eval reports the failure. The report is on the line with the last
attempt and in the snapshot. The record keeps the documents that are left. An eval that
stops before the end cannot remove its synthetic documents. In both cases the documents
stay in the record. The first eval that starts 12 hours or more after the write reads
the record and deletes these documents. An earlier eval does not read the record,
because the batch of that record can still be active. To remove these documents earlier,
run `soc-ai synth-clean`.

#### Alarm rules

The run raises the quality alarm for five conditions:

| Condition | Rule |
|---|---|
| Synthetic miss | A synthetic run does not return a true positive. This rule needs no history. |
| Agreement drop | The agreement rate of one run is below the pooled rate of the last 30 runs by more than `quality_alarm_drop`. Chance does not explain the difference. |
| Low verdict agreement | The verdict agreement of the last 7 runs is below the floor of 0.50. |
| Error rate | More than 30% of the runs end with no result. |
| Fallback rate | The fallback rate is more than 0.30 above the median of the last 7 runs. |

Verdict agreement is a different number from the agreement rate. The agreement
rate grades the verdict, the confidence and the reasoning together. A correct
verdict with a weak report lowers the agreement rate. Verdict agreement counts one thing: the
Oracle and the model state the same verdict for a real alert.

- A true positive agrees with a true positive. A false positive agrees with a
  false positive.
- `needs_more_info` and `inconclusive` are one class. Each agrees with the
  other. Each disagrees with a true positive and with a false positive.
- A run with no verdict does not count. A run for which the Oracle states no
  verdict does not count.
- A synthetic run does not count.

The low verdict agreement rule needs 3 graded runs. The rule counts the verdicts of
the last 7 runs together. The rule raises the alarm only when a true rate of 0.50
gives a count that low in 2% of cases or fewer. At 35 verdicts that is 10
agreements or fewer. One bad run cannot raise the alarm. A long period of low verdict
agreement cannot stop the alarm, because the floor does not move. The alarm text lists
each pair of verdicts that disagree, with the count of the pair.

The Oracle states the Oracle verdict on the line `ORACLE_VERDICT` of each critique. A
critique from before this line has no verdict, so the rule starts with the runs
after the upgrade.

soc-ai sends one notification when a condition starts. A condition that
continues sends no second notification. A condition that ends while a different
condition continues also sends none.

#### Runs with no result

A completed run has a report and a verdict. Each verdict counts, also
`needs_more_info`. Each other run that ends is an error:

- a run that fails or reaches the time limit
- a run that ends with no report or with no verdict
- a fallback run. The model call failed and soc-ai wrote a placeholder verdict.

Each error counts in the error rate and in the error rate rule. The snapshot
gives each error a class from the record of the run: `gateway`, `token_limit`,
`time_limit` or `other`. The alarm text states the classes. The agreement
numbers and the verdict counts use the completed runs only. A run that did not
end before the batch stopped is not completed and is not an error.

#### Runs with no grade

The Oracle can fail to grade a run. The usual cause is a used quota. The
investigation of such a run is complete and the verdict of the investigation counts. soc-ai
does not count the run as an error. The snapshot records the number of runs with no grade
and the cause. When the Oracle grades no run of the batch, the run reports
"Agreement is not measured" and raises no alarm for the agreement.

#### Served model

The snapshot records the configured model in `analyst_model`. The snapshot also records
the model that served each run, with the address of the engine when the gateway
reports the address. If a run records no served model, the snapshot lists the configured
model for that run and marks the model as not recorded.

Each run also writes a `batch-<timestamp>/` bundle to `/var/lib/soc-ai/evals`, on
the `soc_ai_evals` volume. The bundle holds the per-alert artifacts, the Oracle
critiques and a `report.md`. Read one if a point alarms. The critiques say *why*
the Oracle disagreed, and the Verdict quality panel prints the path of the run that
fired:

```bash
docker exec soc-ai ls /var/lib/soc-ai/evals
docker exec soc-ai cat /var/lib/soc-ai/evals/batch-<timestamp>/report.md
```

`--out-dir` overrides the location. Without the flag, the bundles go under the data
directory. That location keeps the bundles on a volume and out of the container filesystem.

### Memory limit of 3 GB

`docker-compose.yml` sets a `3G` memory limit. Under cgroup v2 that limit is a
hard cap. A hunt that accumulates a large tool output can
reach the cap, and the kernel then OOM-kills the container. The container
restarts through `restart: unless-stopped`. If the container restarts in the
middle of a hunt, raise `deploy.resources.limits.memory` in
`docker-compose.yml`.

### Free space on the data volume

A full volume stops every write to the store. Triage and hunts then stop. The doctor
row `disk space` reads the volume that holds the data directory. The row is WARN when
less than 15% is free or less than 2 G is free. To clear the warning, make the volume
larger or remove files from the volume. Old backup archives, unused container images and the
Docker build cache use the most space. `docker image prune` and `docker builder prune`
remove the last two.

### Data directory

The data directory holds the SQLite store, the sessions, the signing key and the pinned
`known_hosts`. In the container, the data directory must be `/var/lib/soc-ai/data`.
Compose mounts the `soc_ai_data` volume there, and the image sets that value.

A `SOC_AI_DATA_DIR` line in `.env` overrides the image value. Up to 1.6.1, `.env.example`
held the line `SOC_AI_DATA_DIR=data`. That relative value puts the data in
`/opt/soc-ai/data`, in the container layer. The next recreate of the container deletes
the data, and no error shows. A PostgreSQL store keeps its rows, but the signing key and
`known_hosts` are still lost. An install made by `./setup.sh` writes the correct value.

The doctor row `data volume` is WARN when the data directory in a container is not on a
mounted volume. To read the value of a running container, use this command:

```bash
docker exec soc-ai printenv SOC_AI_DATA_DIR
```

If the command prints a value other than `/var/lib/soc-ai/data`, the data is not on the
volume. A relative value such as `data` or `./data` puts it in the container layer. Do not
run `docker compose up -d`, `docker compose down`, `docker compose pull` or a rebuild until
the steps are done. The container keeps the data while it exists, also when it is stopped.
`docker exec` needs a running container, so start a stopped one with `docker start soc-ai`.
That command does not recreate the container.

With a PostgreSQL store, use the steps in [Data directory of a PostgreSQL
store](#data-directory-of-a-postgresql-store). With the SQLite store, do these steps in the
directory of `docker-compose.yml`:

1. Make a backup in the running container. The backup reads the store in the container
   layer and writes the archive to the volume. Then copy the archive to the host:

    ```bash
    docker exec soc-ai python -m soc_ai backup --out /var/lib/soc-ai/data/recovery.tar.gz
    docker cp soc-ai:/var/lib/soc-ai/data/recovery.tar.gz ./soc-ai-recovery.tar.gz
    ```

2. Remove the `SOC_AI_DATA_DIR` line from `.env`, or set it to `/var/lib/soc-ai/data`.
3. Stop the container. Do not remove it yet:

    ```bash
    docker compose stop soc-ai
    ```

4. Restore the archive onto the volume in a one-off container. The one-off container reads
   the corrected `.env`:

    ```bash
    docker compose run --rm soc-ai \
      python -m soc_ai restore /var/lib/soc-ai/data/recovery.tar.gz
    ```

    The restore refuses when the volume already holds a store. That store is older than the
    store in the archive. Add `--yes` to replace it.

5. Start the container, and check the data directory and the store:

    ```bash
    docker compose up -d soc-ai
    docker exec soc-ai printenv SOC_AI_DATA_DIR
    docker compose exec soc-ai python -m soc_ai doctor
    ```

    The first command prints `/var/lib/soc-ai/data`. The doctor row `data volume` is PASS.
    Sign in with the old accounts.

6. Remove the archive from the volume. Keep `./soc-ai-recovery.tar.gz` on the host with mode
   `0600` until the update is done:

    ```bash
    docker exec soc-ai rm /var/lib/soc-ai/data/recovery.tar.gz
    ```

#### Data directory of a PostgreSQL store

With `SOC_AI_DATABASE_URL` set, `soc-ai backup` refuses with exit 2, because the store is
not a SQLite file. The rows stay in PostgreSQL. The files to save are the signing key,
`known_hosts` and the other files in the data directory. The volume is mounted at
`/var/lib/soc-ai/data` in the running container too, so the container can copy the files
there. The example uses the value `data`, which is `/opt/soc-ai/data` in the container.
Do these steps in the directory of `docker-compose.yml`:

1. Copy the files from the container layer to the volume. The copy keeps the owner and the
   mode of each file, and it replaces no file that the volume holds:

    ```bash
    docker exec soc-ai cp -a -n /opt/soc-ai/data/. /var/lib/soc-ai/data/
    docker exec soc-ai ls -l /var/lib/soc-ai/data
    ```

2. Remove the `SOC_AI_DATA_DIR` line from `.env`, or set it to `/var/lib/soc-ai/data`.
3. Recreate the container, and check the data directory:

    ```bash
    docker compose up -d soc-ai
    docker exec soc-ai printenv SOC_AI_DATA_DIR
    docker compose exec soc-ai python -m soc_ai doctor
    ```

    The second command prints `/var/lib/soc-ai/data`. The doctor row `data volume` is PASS.
    Sign in with the old accounts.

Then update as the section [Update](#update) says.

---

## Troubleshooting

**Run the doctor first.** `docker exec soc-ai python -m soc_ai doctor` checks every
dependency. The doctor covers these items:

- the config
- the store and the migration head of the store
- Security Onion, Elasticsearch and the audit grant
- the gateway, and the redaction for a gateway outside the network
- the model fitness

The doctor prints a pass and fail table with a fix hint on every failing line. Start there,
before the per-symptom entries below.

**Container exits immediately after start**
Check that `.env` exists. Check that `SOC_AI_TLS_CERT` and `SOC_AI_TLS_KEY` point at
mounted files. `docker compose logs soc-ai` shows the pydantic-settings
validation error if a required field is missing.

**Health check fails**
The default `start_period` is 60s, so the DB migration can run on the first boot. If the
check fails every time, read `docker compose logs soc-ai` for the uvicorn startup
traceback.

**First page load fails with `TypeError: Failed to fetch`**
The browser does not trust the self-signed cert yet. Visit
`https://<host>:8443/healthz` once in the same browser. Accept the cert warning, then try
again. See DEPLOYMENT.md §10.

**Enrichment returns no GeoIP / ASN data**
The `soc_ai_maxmind` volume has no `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`. No
command fetches the two files. `MAXMIND_LICENSE_KEY` alone changes nothing. Copy the files in
as [Enrichment data](#enrichment-data) shows. Then restart.
