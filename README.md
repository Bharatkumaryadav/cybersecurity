# CyberSentinel

An AI-powered security operations center that runs on your own computer. It watches network traffic, uses machine learning to spot attacks, scores how serious they are, explains them, and writes incident reports.

## What to install

| Tool | Version | Get it |
| --- | --- | --- |
| Python | 3.11 or newer | https://www.python.org/downloads/ |
| Node.js | 20.19 or newer | https://nodejs.org/ |
| A MongoDB database | 6 or newer | https://www.mongodb.com/atlas (has a free tier), or your own server |

Everything else is installed by the setup script.

## Connect your database

1. In MongoDB Atlas, create a cluster.
2. Under **Database Access**, add a user with a password.
3. Under **Network Access**, choose **Add current IP address**. Avoid "allow access from anywhere".
4. Under **Connect > Drivers**, copy the address that starts with `mongodb+srv://`.
5. Open `.env` in this folder and paste it after `MONGODB_URI=`, with your real user and password in it. If the password contains `@ : / ? # %`, those characters must be percent-encoded (`@` becomes `%40`).

`.env` is private. Never share or commit it. The app creates its collections by itself, in the database named by `MONGODB_DB`.

## Run it

Mac or Linux:

```bash
./setup.sh     # once
./start.sh     # every time
```

Windows (PowerShell):

```powershell
copy .env.example .env     # then set MONGODB_URI in it
py -m venv backend\.venv
backend\.venv\Scripts\pip install -r backend\requirements.txt
cd frontend; npm ci; npm run build; cd ..
cd backend; .venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and choose **Sign up**. The first account becomes the admin, so create yours first. Everyone after that starts as an analyst, and the admin can change roles.

Locked out as the only admin? `cd backend && .venv/bin/python -m app.reset_password you@example.com`

## Putting it online with Vercel

The same project runs on Vercel: it builds the dashboard, starts the backend and keeps its data in the same MongoDB.

1. Sign up on your own computer first, so the admin account exists. It cannot be made over the internet.
2. Push the project to GitHub, then import it at https://vercel.com/new. Leave the root directory as it is.
3. Add these environment variables before deploying: `MONGODB_URI`, `MONGODB_DB`, `CRON_SECRET` (a random text, 16 characters or more) and, for reset emails, the `SMTP_` ones.
4. In Atlas, under Network Access, allow `0.0.0.0/0`, because Vercel has no fixed address. Use a long, random database password.

Vercel cannot see your computer's traffic. Add each computer on the Computers page and run the small program there.

Tests for this mode: `cd backend && VERCEL=1 .venv/bin/python -m pytest tests/test_cloud.py`

## Forgotten passwords

With an email account in `.env`, people get an 8-digit code by email. For Gmail:

1. Turn on 2-Step Verification in your Google account, then create an app password at https://myaccount.google.com/apppasswords
2. In `.env`, set `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USER` to your address and `SMTP_PASSWORD` to the app password.
3. Restart, then use **Send me a test email** on the Admin page.

Without it, requests go to the admin, who can hand out a temporary password.

## Features

| Feature | Where |
| --- | --- |
| Real-time network monitoring, 3D map | Network, Dashboard |
| AI threat detection | `backend/app/detector.py`, results everywhere |
| Suspicious IP identification, blocklist | Suspicious IPs |
| Phishing detection | Phishing |
| Alert management (status, owner, notes) | Alerts |
| Code checker: finds the language, explains each line, finds bugs, weak spots and threats, writes corrected code | Code checker |
| Security check of this computer (firewall, encryption, open ports) | Network |
| Alarm sound for critical alerts and problems in code | Bell button at the top |
| Attack patterns, MITRE ATT&CK | Patterns |
| AI assistant | Assistant, and inside every alert |
| Automated incident reports (Markdown, print to PDF) | Reports |
| Analyst and admin dashboards | Dashboard, Admin, Computers |
| Severity classification | `severity()` in `backend/app/config.py` |

## Where the traffic comes from

- **This computer:** read every 5 seconds from the system's own tools (`nettop`, `ss` or `netstat`). Only addresses, ports, app names and amounts are read, never contents.
- **Other computers:** set `CYBERSENTINEL_LAN=1` in `.env`, restart, and follow the steps on the Computers page. They need Python 3.9 or newer and one small program. Only watch computers you own or have permission to watch.
- **People on other laptops:** set `CYBERSENTINEL_SHARE=1` in `.env` and restart to let others on your network open the dashboard. The address is on the Computers page. New people need an admin's approval, and each connected computer shows up by name on the Network page. Only do this on a network you trust.
- **Demo attacks:** off by default. An admin can switch them on to see what an attack looks like. They are always labelled Demo.

For the first 1,500 flows the app learns what is normal for you and only raises near-certain alerts. It then retrains itself once a day, leaving out traffic behind alerts unless you marked them False Positive.

Accounts, alerts, reports and traffic measurements are stored in your MongoDB. Raw measurements are deleted after 7 days.

## Limits worth knowing

- The blocklist marks addresses and stops their alerts. It does not stop traffic: block them in your router or firewall too.
- It sees connections, not single packets. Scans against closed ports leave no connection, so they are not visible.
- Windows does not report how much data a connection moved, so data exfiltration cannot be spotted there.
- Attack detection is trained on generated examples, because real attacks are rare. Treat it as a helper, not as your only protection.
- The code checker uses real parsers and a list of known problems. It cannot judge what you meant the code to do, so "no known problems" is not a guarantee. It never runs or stores your code.
- Sign-up does not check that an email address belongs to the person.

## How detection works

1. A random forest names known attacks: DDoS, port scan, brute force, data exfiltration, C2 beacon.
2. A Gaussian mixture model learns normal traffic and flags anything very unlike it.
3. Repeats within 10 minutes are grouped into one alert.
4. Risk score = attack impact 45% + model confidence 25% + asset value 20% + repetition 10%.
5. Each measurement is reset to normal in turn to see which ones drove the decision.

To train on labelled traffic of your own (columns are listed in `backend/app/ml/features.py`):

```bash
cd backend && .venv/bin/python -m app.ml.train --csv flows.csv
```

## Development

```bash
cd backend && .venv/bin/python -m pytest          # tests
cd frontend && npm run dev                        # live-reloading UI, with the backend running
```

Tests use an in-memory stand-in, never your database.

Without `CYBERSENTINEL_SHARE=1` the dashboard only answers on this computer.

## Copyright

© 2027 Bharat Yadav. All rights reserved. See [LICENSE](LICENSE). The open-source packages it uses belong to their own authors.
# cybersecurity
