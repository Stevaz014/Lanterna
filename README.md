<p align="center">
  <img src="app/static/logo.png" alt="Lanterna" width="104" />
</p>

# Lanterna

[![CI & Publish Container](https://github.com/Stevaz014/Lanterna/actions/workflows/ci-publish.yml/badge.svg)](https://github.com/Stevaz014/Lanterna/actions/workflows/ci-publish.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Lanterna** è una soluzione containerizzata di **Data Protection & Backup per ambienti Docker**, dotata di interfaccia web moderna, scheduler Cron integrato e motore **[Restic](https://restic.net/)** sotto il cofano per deduplicazione incrementale e cifratura nativa **AES-256**.

> *Ispirato alla Lanterna di Genova, il faro storico che da secoli veglia sul porto e guida in salvo navi e container.*

---

## Funzionalità principali

- **Auto-Discovery Docker & Stack Compose:** legge `/var/run/docker.sock` rilevando automaticamente container, stack Docker Compose, volumi nominati e bind mount persistenti, salvando in ogni snapshot anche il manifesto completo `docker inspect` per il disaster recovery.
- **Motore Restic Integrato (Deduplicazione & Cifratura):** ogni backup è incrementale, deduplicato a blocchi e cifrato con AES-256 prima di toccare il disco o la rete.
- **Repository Locali e S3-Compatible:**
  - **Locale / NFS / SMB:** qualsiasi directory montata nel container (es. `/backups/nas`).
  - **Object Storage S3:** AWS S3, Cloudflare R2, OVHcloud Object Storage, MinIO, Wasabi, Backblaze B2 (`s3:https://<endpoint>/<bucket>/<prefix>`).
- **Modalità di Consistenza & Pre-Hook Database:**
  - **Hot Backup:** snapshot a caldo senza interruzione del servizio.
  - **Stop & Snapshot:** arresto ordinato dei container selezionati per il solo tempo dello snapshot incrementale e riavvio automatico garantito (anche in caso di errore).
  - **Hook per Database (`lanterna.pre_backup`):** esegue automaticamente comandi di dump (es. `pg_dumpall`, `mariadb-dump`) dentro il container prima dello snapshot.
- **Scheduler Cron & Retention GFS:** pianificazione flessibile dalla Web UI con pulizia automatica delle copie storiche (`keep-last`, `keep-daily`, `keep-weekly`, `keep-monthly` + `--prune`).
- **Browser Snapshot, Verifica Integrità & Restore:** esplora gli snapshot dalla Web UI, esegui `restic check`, scarica un archivio `.tar` direttamente dal browser oppure estrai lo snapshot in `/restore`.
- **Notifiche & Monitoraggio:** invio automatico degli esiti dei job via **Email (SMTP)**, **SNMP Trap (v2c)** e **Zabbix Trapper** (TCP `10051`) configurabili dalla Web UI con filtri per successo/errore e test immediato.
- **Backup Multi-Nodo (`lanterna-agent`):** gestisci da un'unica console centrale anche altri host Docker remoti deployando il leggero Media Agent `ghcr.io/stevaz014/lanterna-agent:latest` (porta `:8091`, es. su Tailscale).
- **Autenticazione Flessibile (SSO Ready):** login integrato con sessioni firmate HMAC (`AUTH_MODE=builtin`), oppure delega trasparente a **Traefik + Authentik Forward Auth** (`AUTH_MODE=forward_auth`).
- **Credenziali cifrate a riposo:** le Secret Key S3 e le password Restic sono cifrate nel database SQLite tramite `Fernet` (`cryptography`).

---

## Avvio rapido con Docker Compose

Crea un file `compose.yaml`:

```yaml
services:
  lanterna:
    image: ghcr.io/stevaz014/lanterna:latest
    container_name: lanterna
    restart: unless-stopped
    ports:
      - "8090:8090"
    environment:
      TZ: Europe/Rome
      AUTH_MODE: builtin
      ADMIN_USER: admin
      ADMIN_PASSWORD: cambia_questa_password_sicura
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host/rootfs:ro
      - lanterna_data:/data
      - ./backups:/backups
      - ./restore:/restore
    labels:
      - "lanterna.skip=true"

volumes:
  lanterna_data:
```

Avvia lo stack:

```bash
docker compose up -d
```

Apri `http://localhost:8090` nel browser.

### Uso dietro Traefik + Authentik Forward Auth

Se esponi Lanterna tramite Traefik protetto dal middleware `authentik@docker`, imposta `AUTH_MODE: forward_auth` per disattivare il doppio login e riconoscere automaticamente l'utente autenticato tramite header `X-authentik-username`:

```yaml
    environment:
      TZ: Europe/Rome
      AUTH_MODE: forward_auth
    networks:
      - proxy
    labels:
      - "lanterna.skip=true"
      - "traefik.enable=true"
      - "traefik.http.routers.lanterna.rule=Host(`lanterna.tuodominio.org`)"
      - "traefik.http.routers.lanterna.entrypoints=websecure"
      - "traefik.http.routers.lanterna.tls.certresolver=myresolver"
      - "traefik.http.routers.lanterna.middlewares=authentik@docker"
      - "traefik.http.services.lanterna.loadbalancer.server.port=8090"
```

---

## Variabili d'ambiente

| Variabile | Default | Descrizione |
| :--- | :--- | :--- |
| `TZ` | `Europe/Rome` | Fuso orario usato dallo scheduler Cron |
| `AUTH_MODE` | `builtin` | `builtin` (login interno), `forward_auth` (header SSO/Authentik), `disabled` |
| `ADMIN_USER` | `admin` | Username amministratore per `AUTH_MODE=builtin` |
| `ADMIN_PASSWORD` | `lanterna` | Password amministratore per `AUTH_MODE=builtin` |
| `LANTERNA_SECRET_KEY` | *(auto)* | Master key per cifrare le credenziali S3/Restic in SQLite (se omessa viene generata e persistita in `/data/.secret_key`) |
| `LANTERNA_DATA_DIR` | `/data` | Percorso database SQLite e staging temporaneo |
| `LANTERNA_HOST_ROOT` | `/host/rootfs` | Punto di mount in sola lettura del filesystem host per backup zero-copy dei volumi |

---

## Label opzionali sui container da proteggere

Puoi arricchire qualsiasi container Docker sul tuo host con queste label:

- `lanterna.skip=true` — esclude il container dalla selezione automatica *"Tutti i container"* e impedisce che venga mai fermato.
- `lanterna.pre_backup=<comando>` — comando eseguito con `sh -c` dentro il container prima dello snapshot (es. `pg_dumpall -U postgres > /var/lib/postgresql/data/dump.sql`).

---

## Sviluppo locale e Test

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --reload --port 8090
```

## Licenza

Distribuito sotto licenza [MIT](LICENSE).
