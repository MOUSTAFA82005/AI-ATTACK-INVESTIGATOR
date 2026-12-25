# Deploy TALON INVESTIGATOR on a VPS

One small Linux server runs three containers (see `docker-compose.yml`):

| Service | What it does |
|---|---|
| `app` | The FastAPI site + the six v12 models (downloaded from the release and checked by SHA-256 at build time). One worker on purpose: logins and limits live in memory. |
| `caddy` | Public ports 80/443. Gets and renews the HTTPS certificate for your domain by itself, forwards to `app`. |
| `backup` | Copies the SQLite database every night at 02:30 UTC (and once at start) into `deploy/vps/backups/`, keeps 14 days. |

The database is a Docker volume (`talon_data`). It survives restarts and rebuilds.

## What you need first

1. **A server**: Ubuntu 24.04, 2 vCPU / 4 GB RAM is enough for the beta (Hetzner CX23, or CPX22 if CX is not orderable). Add your SSH key when you create it.
2. **A domain** (for example `talon-investigator.com`) with an **A record** pointing to the server's IPv4 address, and a second one for `www`. Caddy cannot get a certificate without it.
3. **Resend** (resend.com, free tier = 3,000 mails/month): add your domain, add the DNS records Resend shows (SPF/DKIM), wait for "Verified", then create an API key (`re_...`).

### Free option (no cost): Oracle Cloud + DuckDNS + Gmail

- **Server**: Oracle Cloud Always Free, shape `VM.Standard.A1.Flex` (ARM), 2 OCPU / 12 GB, Ubuntu 24.04.
  All Python packages have ARM (aarch64) wheels, so the same Dockerfile works.
  Oracle has two firewalls; open ports 80 and 443 in both:
  1. Networking > Virtual cloud network > Security list > Ingress rules: TCP 80 and 443 from `0.0.0.0/0`.
  2. On the server (Oracle's Ubuntu image uses iptables, not ufw):
     ```bash
     sudo iptables -I INPUT 6 -p tcp -m multiport --dports 80,443 -j ACCEPT
     sudo apt -y install iptables-persistent && sudo netfilter-persistent save
     ```
  Log in as `ubuntu` (not root) and use `sudo` before the commands below.
- **Domain**: a free DuckDNS name (duckdns.org, sign in, add e.g. `talon-investigator`, set its IP to the server's public IP).
  Use `TALON_DOMAIN=talon-investigator.duckdns.org`.
- **Mail**: the project Gmail account with an App password (Google account > Security > 2-Step Verification > App passwords):
  `AAI_SMTP_HOST=smtp.gmail.com`, `AAI_SMTP_PORT=465`, `AAI_SMTP_USER=` the Gmail address, `AAI_SMTP_PASSWORD=` the app password,
  `AAI_MAIL_FROM=` the same Gmail address. Gmail allows about 500 mails a day.

## 1. Prepare the server (once)

```bash
ssh root@SERVER_IP
apt update && apt -y upgrade
curl -fsSL https://get.docker.com | sh          # Docker + compose plugin
ufw allow OpenSSH && ufw allow 80 && ufw allow 443 && ufw --force enable
git clone https://github.com/MOUSTAFA82005/AI-ATTACK-INVESTIGATOR.git talon
cd talon && git checkout <the branch or tag to deploy>
```

## 2. Settings

```bash
cp deploy/vps/talon.env.example deploy/vps/talon.env
nano deploy/vps/talon.env      # domain, mail key, sender address, first account, Google and GitHub keys
chmod 600 deploy/vps/talon.env
```

`talon.env` holds secrets. It is in `.gitignore`; never commit or share it.

## 3. Start

```bash
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml up -d --build
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml ps        # app should become "healthy"
curl https://YOUR_DOMAIN/health                           # {"status":"ok","model_loaded":true}
```

Then log in at `https://YOUR_DOMAIN/login` with the first account (the code arrives by e-mail).
After the first successful login, **delete the `AAI_ADMIN_PASSWORD` value** from `talon.env` and run `up -d` again.
Give your own account the top plan:

```bash
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml exec app python -m backend.app.auth set-plan owner ultra
```

## 4. Accounts

Sign-up is open (`AAI_INVITE_ONLY=0`) and every new account starts on Free. Plans are changed here, by hand:
`set-plan NAME free|pro|max|ultra`. Invite codes are needed only with `AAI_INVITE_ONLY=1`.

```bash
C="docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml exec app python -m backend.app.auth"
$C invite --note "Ahmed"   # prints one code, e.g. TALON-KWU3-VXCK (one sign-up per code)
$C invites                 # list codes and how many were used
$C invite-off TALON-XXXX-XXXX
# Feedback that users allowed us to use, as JSON lines, saved on the server:
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml exec app sh -c \
  "python -m backend.app.auth feedback-export /tmp/f.jsonl >/dev/null && cat /tmp/f.jsonl" > feedback.jsonl
```

Other account commands (`list`, `disable`, `enable`, `delete`, `reset-password`, ...): run `$C --help`.

## 5. Monitoring

Create a free **UptimeRobot** HTTP(s) monitor on `https://YOUR_DOMAIN/health` (every 5 minutes, e-mail alert).
Logs: `docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml logs -f app` (or `caddy`, `backup`).

## 6. Update to a new version

```bash
cd ~/talon && git pull
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml up -d --build
```

Accounts and saved investigations stay (they are in the `talon_data` volume).

## 7. Backups and restore

Backups are `deploy/vps/backups/app-YYYY-MM-DD_HHMM.db.gz`. Make one now:

```bash
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml exec backup python /backup.py --once
```

Copy them off the server from time to time (`scp root@SERVER_IP:talon/deploy/vps/backups/*.gz .`).

Restore (stops the site for a few seconds):

```bash
F=deploy/vps/backups/app-2026-12-20_0230.db.gz          # the copy to restore
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml stop app
gunzip -c "$F" > /tmp/app.db
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml run --rm -v /tmp/app.db:/restore.db:ro --user 0 \
  --entrypoint sh app -c "cp /restore.db /data/app.db && rm -f /data/app.db-wal /data/app.db-shm && chown 1000 /data/app.db"
docker compose --env-file deploy/vps/talon.env -f deploy/vps/docker-compose.yml start app
```

## Checked before release

Tested end to end with Docker on 2026-12-23 (with `localhost` as the domain, and codes read from the log instead of a real
mailbox): image build with the release models (hash checked), `/health` = model loaded, HTTP and `www` redirect to HTTPS,
security headers, first account from `talon.env`, password + code login, an analysis on Free (locked parts left out) and on
Ultra, upload refused without a login and above the plan's size, the data export, `set-plan`, the first backup opens again.

Not tested yet: real mail, Google and GitHub with production keys, and big logs on the real server. The time depends mostly on
the number of visitors: 20,000 requests from 10,000 visitors took about 35 seconds on 4 cores.
