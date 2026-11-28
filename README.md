# Cloud Storage Security Lab: Linux File Permissions & Broken Access Control

A hands-on security lab built during my internship at **Atom Camp** (KPITB, PSEB). I built a small virtualized "cloud storage" environment, then deliberately misconfigured it to see how access control failures look from a defender's point of view, and how to fix them.

> **Status:** Internship in progress. More labs will be added.
> **Full write-up:** see the lab report PDF in this repository.

---

## Why this project

Many real incidents don't start with an exploit. They start with a misconfiguration. This lab reproduces two of them:

1. A single `chmod` that exposes a confidential file to another local user.
2. A single Apache directive (`Require valid-user`) that lets any authenticated user read another tenant's data. This is **Broken Access Control**, ranked #1 in the OWASP Top 10.

Both are demonstrated, explained, remediated and re-verified.

## Lab architecture

```
 Physical laptop (Type-2 hypervisor: VirtualBox)
 ┌──────────────────────────────────────────────────────────────┐
 │                                                              │
 │  Ubuntu VM (gateway + storage)        Kali VM (target)       │
 │  ┌───────────────────────────┐        ┌──────────────────┐   │
 │  │ Docker Compose            │  SSH   │ OpenSSH :22      │   │
 │  │  ├─ Apache Guacamole :8080│ ─────► │ users: student01 │   │
 │  │  ├─ guacd                 │        │ alice, bob,      │   │
 │  │  └─ PostgreSQL 15         │        │ cloudadmin       │   │
 │  │ Apache2 :8081 (storage)   │        │ /cloud-storage/  │   │
 │  └───────────────────────────┘        └──────────────────┘   │
 └──────────────────────────────────────────────────────────────┘
        Browser ──► Guacamole (clientless SSH in the browser)
```

| Component | Role |
|---|---|
| Ubuntu VM | Hosts Apache Guacamole (Docker) and the Apache2 multi-tenant storage service |
| Kali VM | Remote target for SSH access and file-permission exercises |
| Apache Guacamole 1.6.0 | Browser-based SSH gateway |
| Apache2 (port 8081) | Simulated tenant storage with HTTP Basic Auth |

> Run this only in an isolated lab. It uses weak demo data on purpose.

---

## Setup

### 1. Kali VM: enable SSH

```bash
sudo apt install openssh-server -y
sudo systemctl enable --now ssh
sudo systemctl status ssh --no-pager
sudo adduser student01
sudo ss -tlnp | grep ':22'
```

### 2. Ubuntu VM: install Docker

Follow the [official Docker install guide for Ubuntu](https://docs.docker.com/engine/install/ubuntu/), then verify:

```bash
sudo systemctl enable --now docker
sudo docker run hello-world
```

### 3. Ubuntu VM: deploy Guacamole

Create a project folder, generate the database schema and a random password:

```bash
mkdir -p ~/guacamole-lab && cd ~/guacamole-lab

sudo docker run --rm guacamole/guacamole:1.6.0 \
  /opt/guacamole/bin/initdb.sh --postgresql > initdb.sql

POSTGRES_PASSWORD="$(openssl rand -hex 24)"
printf 'POSTGRES_PASSWORD=%s\nUBUNTU_LAN_IP=%s\n' "$POSTGRES_PASSWORD" "<UBUNTU_LAN_IP>" > .env
chmod 600 .env
```

Create `docker-compose.yml`:

```yaml
services:
  postgres:
    image: postgres:15
    container_name: guac-postgres
    restart: unless-stopped
    environment:
      POSTGRES_DB: guacamole_db
      POSTGRES_USER: guacamole_user
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - postgres-data:/var/lib/postgresql/data
      - ./initdb.sql:/docker-entrypoint-initdb.d/initdb.sql:ro
    networks:
      - guacnet

  guacd:
    image: guacamole/guacd:1.6.0
    container_name: guacd
    restart: unless-stopped
    networks:
      - guacnet

  guacamole:
    image: guacamole/guacamole:1.6.0
    container_name: guacamole
    restart: unless-stopped
    depends_on:
      - postgres
      - guacd
    environment:
      GUACD_HOSTNAME: guacd
      POSTGRESQL_ENABLED: "true"
      POSTGRESQL_HOSTNAME: postgres
      POSTGRESQL_DATABASE: guacamole_db
      POSTGRESQL_USERNAME: guacamole_user
      POSTGRESQL_PASSWORD: ${POSTGRES_PASSWORD}
    ports:
      - "${UBUNTU_LAN_IP}:8080:8080"
    networks:
      - guacnet

volumes:
  postgres-data:

networks:
  guacnet:
```

Start it and confirm the Kali SSH port is reachable:

```bash
sudo docker compose up -d
nc -vz <KALI_LAN_IP> 22
```

Open `http://<UBUNTU_LAN_IP>:8080/guacamole/`, log in, and create an SSH connection to Kali (port 22, user `student01`).

> **Change the default `guacadmin` password immediately after first login.**

---

## Lab 1: Linux discretionary access control

On Kali, create the test users and the "confidential" file:

```bash
sudo adduser alice
sudo adduser bob
sudo adduser cloudadmin

sudo mkdir -p /cloud-storage
echo "ALICE CONFIDENTIAL DATA - Account: ALICE-1001" | sudo tee /cloud-storage/alice-confidential.txt
sudo chown alice:alice /cloud-storage/alice-confidential.txt
```

**Secure state (mode 600):**

```bash
sudo chmod 600 /cloud-storage/alice-confidential.txt
ls -l /cloud-storage/alice-confidential.txt
su - bob
cat /cloud-storage/alice-confidential.txt    # Permission denied
exit
```

**Misconfiguration (mode 644):**

```bash
sudo chmod 644 /cloud-storage/alice-confidential.txt
su - bob
cat /cloud-storage/alice-confidential.txt    # contents exposed, no credentials compromised
exit
```

**Remediation:**

```bash
sudo chmod 600 /cloud-storage/alice-confidential.txt
su - bob
cat /cloud-storage/alice-confidential.txt    # Permission denied again
```

| Mode | Result when `bob` reads Alice's file |
|---|---|
| `600` | `Permission denied` (isolated) |
| `644` | File contents exposed |
| `600` (remediated) | `Permission denied` |

**Takeaway:** world-readable permissions silently break tenant isolation.

---

## Lab 2: Broken Access Control with Apache2

On the Ubuntu VM, create tenant storage and Basic Auth users:

```bash
sudo apt update && sudo apt install apache2 apache2-utils -y

sudo mkdir -p /srv/cloud-storage/alice /srv/cloud-storage/bob
echo "ALICE PRIVATE DATA - Account: ALICE-1001" | sudo tee /srv/cloud-storage/alice/alice-secret.txt
echo "BOB PRIVATE DATA - Account: BOB-2001"     | sudo tee /srv/cloud-storage/bob/bob-secret.txt
sudo chown -R www-data:www-data /srv/cloud-storage
sudo chmod 755 /srv/cloud-storage /srv/cloud-storage/alice /srv/cloud-storage/bob
sudo chmod 644 /srv/cloud-storage/alice/alice-secret.txt /srv/cloud-storage/bob/bob-secret.txt

sudo mkdir -p /etc/apache2/cloud-auth
sudo htpasswd -cB /etc/apache2/cloud-auth/users alice
sudo htpasswd -B  /etc/apache2/cloud-auth/users bob
sudo htpasswd -B  /etc/apache2/cloud-auth/users cloudadmin
sudo chown root:www-data /etc/apache2/cloud-auth/users
sudo chmod 640 /etc/apache2/cloud-auth/users

sudo a2enmod auth_basic authn_file authz_user authz_core alias
```

Create `/etc/apache2/conf-available/cloud-storage.conf`:

```apache
Listen 8081
Alias /storage/ /srv/cloud-storage/

<Directory /srv/cloud-storage>
    Options -Indexes
    AllowOverride None
    AuthType Basic
    AuthName "Classroom Cloud Storage"
    AuthBasicProvider file
    AuthUserFile /etc/apache2/cloud-auth/users
    Require valid-user
</Directory>

<Directory /srv/cloud-storage/alice>
    Require user alice cloudadmin
</Directory>

<Directory /srv/cloud-storage/bob>
    Require user bob cloudadmin
</Directory>
```

Enable it:

```bash
sudo a2enconf cloud-storage
sudo apache2ctl configtest
sudo systemctl restart apache2
```

### Expected access matrix

Test in private/incognito windows so credentials aren't cached:
`http://<UBUNTU_LAN_IP>:8081/storage/alice/alice-secret.txt`

| Logged-in user | `alice-secret.txt` | `bob-secret.txt` |
|---|---|---|
| alice | 200 OK | 403 Forbidden |
| bob | 403 Forbidden | 200 OK |
| cloudadmin | 200 OK | 200 OK |

### The misconfiguration

Change one line in Alice's block:

```diff
 <Directory /srv/cloud-storage/alice>
-    Require user alice cloudadmin
+    Require valid-user
 </Directory>
```

```bash
sudo apache2ctl configtest
sudo systemctl reload apache2
```

Now `bob` can read Alice's file using his own valid login. **Authentication without authorization is not access control.**

### Remediation and verification

Restore `Require user alice cloudadmin`, then:

```bash
sudo apache2ctl configtest
sudo systemctl reload apache2
curl -i -u bob http://localhost:8081/storage/alice/alice-secret.txt   # expect HTTP/1.1 403 Forbidden
```

---

## Key takeaways (defender's view)

- Valid credentials can still produce unauthorized access, so authorization events matter as much as login events.
- Misconfigurations leave no exploit signature, which makes behavior-based detection and regular config auditing important.
- Least privilege and continuous verification prevent alerts you never want to triage.

## Security notes

- Lab IPs, demo accounts and sample "secrets" are fictional and for training only.
- The `.env` file is created with mode `600`. Never commit real credentials to a repository.
- The Guacamole port is bound to the lab LAN IP rather than all interfaces.
- HTTP Basic Auth over plain HTTP is used for simplicity. A real deployment would require TLS.

## Roadmap

- [ ] Review `/var/log/apache2/access.log` to see how 200 vs 403 events look from a SOC analyst's perspective
- [ ] Forward logs to a SIEM and write a detection for cross-tenant access
- [ ] Add TLS to the Apache storage service
- [ ] Additional labs as the internship continues

## Acknowledgements

Thanks to **Atom Camp**, **KPITB** and **PSEB** for the hands-on training environment.

## Author

**YOUR NAME** · Aspiring SOC Analyst · [LinkedIn](https://www.linkedin.com/in/your-profile)
