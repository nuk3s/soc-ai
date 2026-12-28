# Uninstall

This page removes soc-ai from its host and from Security Onion. Some steps delete data for good.
The store holds the investigations, the hunts, the runbooks, the accounts and the settings saved in
the console. Make a backup first if a later install must read the store.

The removal does not undo the writes of soc-ai to Security Onion. The acknowledges, the cases and
the case comments stay on the grid.

## Backup

For a SQLite store on Docker, run the backup of [Backup and restore](DOCKER.md#backup-and-restore).
The archive holds the store and the signing key. The archive does not hold `.env`. Copy `.env` too
if a later install must read the saved secrets. On the bare-metal path, run
`uv run soc-ai backup --out <file>` in `/opt/soc-ai`, and copy the archive off the host. For a
PostgreSQL store, run `pg_dump`. See [PostgreSQL store backup](DOCKER.md#postgresql-store-backup).

## Docker install

Run each command in the directory of the clone.

1. Stop the bundled backend, if the install uses it. The backend joins the network of the main
   stack, so stop the backend first. `--volumes` deletes the downloaded models.

   ```bash
   docker compose -f docker-compose.llm.yml down --volumes
   ```

2. Stop the stack and delete its containers, volumes and images. The two `--profile` options also
   stop Caddy and PostgreSQL, if the install uses them.

   ```bash
   docker compose --profile proxy --profile postgres down --volumes --rmi all
   ```

   `--volumes` deletes each named volume of `docker-compose.yml`. Compose writes the project name
   in front of each volume name. The project name is the name of the directory by default. Check
   with `docker volume ls` that no volume of the project stays.

   | Volume | Content |
   | --- | --- |
   | `soc_ai_data` | The SQLite store, the sessions, the signing key and the pinned `known_hosts` |
   | `soc_ai_postgres` | The PostgreSQL store |
   | `soc_ai_evals` | The artifacts of the quality eval |
   | `soc_ai_blocklists`, `soc_ai_cloud_prefixes`, `soc_ai_maxmind` | The enrichment caches |
   | `caddy_data`, `caddy_config` | The certificates, the CA and the config of Caddy |

3. Remove the cron file of the feed refresh, if the host has one.

   ```bash
   sudo rm -f /etc/cron.d/soc-ai-blocklists
   ```

4. Delete the clone. It holds `.env` and `setup.conf` with the secrets, and `certs/` with the TLS
   key and the sensor key. Some files under `certs/` belong to uid 1000 or to root, so use `sudo`.
   The command below is for a clone in the directory `soc-ai`.

   ```bash
   cd .. && sudo rm -rf soc-ai
   ```

5. Remove the trust of the Caddy root certificate, if the proxy path used Caddy's own CA. Do this
   on each host and each client that trusts the certificate.

   ```bash
   # Fedora, RHEL
   sudo rm -f /etc/pki/ca-trust/source/anchors/soc-ai-caddy.crt && sudo update-ca-trust
   # Debian, Ubuntu
   sudo rm -f /usr/local/share/ca-certificates/soc-ai-caddy.crt && sudo update-ca-certificates --fresh
   ```

`setup.sh` installs Docker when the host has none. It also adds the user to the `docker` group. On
an EL10 host, it can write `/etc/yum.repos.d/docker-ce.repo`. Remove Docker with the package
manager of the host only when no other service uses Docker.

## Bare-metal install

These steps undo [Bare-metal deployment](DEPLOYMENT.md) and the timer of
[Blocklists](BLOCKLISTS.md).

1. Stop and disable the units.

   ```bash
   sudo systemctl disable --now soc-ai soc-ai-blocklists.timer
   ```

2. Delete the unit files and the drop-in of the proxy path. Then reload systemd.

   ```bash
   sudo rm -f /etc/systemd/system/soc-ai.service \
     /etc/systemd/system/soc-ai-blocklists.service \
     /etc/systemd/system/soc-ai-blocklists.timer
   sudo rm -rf /etc/systemd/system/soc-ai.service.d
   sudo systemctl daemon-reload
   ```

3. Remove the cron file of the feed refresh, if the host has one.

   ```bash
   sudo rm -f /etc/cron.d/soc-ai-blocklists
   ```

4. Delete the service user and the files. `/opt/soc-ai` holds the checkout, the venv, `.env` and
   the data directory. `/etc/soc-ai` holds the TLS files. `/var/lib/soc-ai` holds the enrichment
   data.

   ```bash
   sudo userdel soc-ai
   sudo rm -rf /opt/soc-ai /etc/soc-ai /var/lib/soc-ai
   ```

5. Close the port.

   ```bash
   sudo firewall-cmd --remove-port=8443/tcp --permanent
   sudo firewall-cmd --reload
   ```

6. Remove the soc-ai site from `/etc/caddy/Caddyfile`, if Caddy runs in front of soc-ai. Then run
   `sudo systemctl reload caddy`.

7. Delete the PostgreSQL store, if the install uses one. Run these statements as an admin of the
   server.

   ```sql
   DROP DATABASE soc_ai;
   DROP ROLE soc_ai;
   ```

## Security Onion

These steps undo [Security Onion setup](SECURITY-ONION-SETUP.md). Run the Elasticsearch commands on
the Security Onion manager.

1. Keep or delete the audit indices. The indices `soc-ai-audit-*` hold the forensic record of each
   write. Keep them while that record must stay. To delete them, list the indices first.
   Elasticsearch refuses a delete by wildcard by default, so delete each index by its name. Then
   delete the index template. The names below are for the default `AUDIT_INDEX_ALIAS`.

   ```bash
   sudo so-elasticsearch-query '_cat/indices/soc-ai-audit-*?h=index'
   sudo so-elasticsearch-query 'soc-ai-audit-<date>' -X DELETE
   sudo so-elasticsearch-query '_index_template/soc-ai-audit-template' -X DELETE
   ```

2. Remove the audit grant. `scripts/setup-audit-index.sh` added one entry for
   `soc-ai-audit-*` to the `indices` list of the `analyst` role. Read the role with
   `_security/role/analyst`, delete that entry, and write the role back with `-X PUT`.
3. Delete or disable the Security Onion account of soc-ai, under Administration → Users.
4. Remove the address of the soc-ai host from the firewall host group of the
   [firewall pinhole](SECURITY-ONION-SETUP.md#0-firewall-pinhole-for-the-soc-ai-host). On the
   manager, run `sudo so-firewall removehost <hostgroup> <soc-ai-host-ip>`, then
   `sudo so-firewall apply`.
5. Remove the PCAP account on each sensor, if the install fetched PCAP. Delete the user `socpcap`
   and the file `/etc/sudoers.d/socpcap`. See [Sensor PCAP setup](SENSOR_PCAP_SETUP.md).
