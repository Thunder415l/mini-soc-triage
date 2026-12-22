# Mini SOC Triage Dashboard

A small security operations (SOC) practice project. It loads sample security logs, runs detection rules, raises alerts, maps each alert to MITRE ATT&CK, and explains the next step in plain English.

No live data and no backend. It runs fully in the browser.

## What it does

1. **Load logs** - Four sample log sets: SSH brute force, web attack, workstation malware, and a normal day.
2. **Detect** - Eight detection rules scan the events and create alerts with a severity: Critical, High, Medium, or Low.
3. **Explain** - Each alert shows a summary, a plain-English "Why this matters", the event evidence as a timeline, and "What to do next" steps.
4. **Triage** - Mark an alert as **Confirmed incident** or **Benign**. The summary counts update. Triage marks are saved in the browser, so they survive a page reload.
5. **Filter** - Show all alerts, only those not reviewed, only confirmed, or only benign.
6. **Use your own logs** - Press **Load your own logs** and paste JSON events, JSON lines, or CSV with a header row. Or choose a file. The same detection rules run on your events.
7. **Report** - Press **Download report** to save the alerts, evidence, and triage status as a Markdown file (`triage-report-<log set>.md`).

Use **Reset triage marks** to clear the marks for the log set you are looking at. Press it twice to confirm.

A nice detail: when PowerShell uses an encoded command (`-Enc`), the tool decodes the base64 text and shows the real command under the evidence. That is what an analyst does during triage.

## Detection rules

| Rule | Trigger | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| SSH brute force | 5 or more failed SSH logins from one IP within 10 minutes | High | T1110.001 |
| SSH brute force, then login | The same IP logs in within 30 minutes after a burst | Critical | T1110.001 |
| SQL injection | Web requests with SQL patterns (UNION SELECT, OR 1=1, SLEEP) | High | T1190 |
| Path traversal | Web requests with `../`, `/etc/passwd`, `wp-config.php` | Medium | T1190 |
| Directory scanning | 10 or more 404 responses from one IP within 5 minutes | Medium | T1595.002 |
| Port scan | One IP contacts 8 or more different ports within 5 minutes | Medium | T1046 |
| Suspicious PowerShell | Encoded or hidden PowerShell, download-and-run (IEX, DownloadString) | High | T1059.001 |
| New privileged account | A new user added to sudo or administrators | Medium | T1136.001 |
| Log cleared | The security log was cleared or truncated | High | T1070.001 |

Each rule has a threshold. A few failed logins or a few 404s do not raise an alert. The "Normal day" sample shows this: it has 3 failed logins and 4 not-found pages, and the tool stays quiet.

## How to run

You need Node.js 18 or newer. There are no packages to install.

```bash
npm start
```

Then open <http://localhost:3000> in a browser.

You can also open `index.html` directly in a browser. It works the same way.

## Sample log sets

- **SSH brute force** - An attacker tries 12 users on `web01`, gets in as `ubuntu`, adds a sudo user, then truncates the auth log. Alerts: Critical, Medium, High.
- **Web attack** - An attacker scans ports, probes 14 hidden paths, sends SQL injection and path traversal requests. Alerts: Medium, Medium, High, Medium.
- **Workstation malware** - `bob` runs hidden, encoded PowerShell that downloads a script, then a new admin account appears. Alerts: High, Medium.
- **Normal day** - Real user traffic with small counts. No alerts.

## Files

- `index.html` - page layout
- `style.css` - styles, made for phone screens
- `samples.js` - sample log events (generated in the browser, no real data)
- `app.js` - detection rules, severity logic, MITRE mapping, UI
- `server.mjs` - tiny static file server for local use (no dependencies)
- `render.yaml` - Render settings for free static site hosting

## Event format

Each event is one JSON object. The rules read these fields:

```json
{
  "ts": "2026-12-20T02:10:00.000Z",
  "source": "ssh",
  "host": "web01",
  "user": "root",
  "src_ip": "203.0.113.45",
  "action": "login_failed",
  "message": "password failed"
}
```

Fields depend on the event type: web events have `method`, `path`, `query`, `status`; process events have `process`, `command_line`; firewall events have `dst_ip`, `dst_port`, `status`.

To test your own logs, use **Load your own logs** in the page, or add an array to `samples.js` in the `SOC_SAMPLES` object. Use the same field names.

For your own logs:

- JSON: an array of event objects, or one object with `ts` and `source`.
- JSON lines: one event object per line.
- CSV: first line is the header row (for example `ts,source,host,user,src_ip,action`), then one event per line.
- Every event needs a valid time in `ts` and a `source` field (`ssh`, `web`, `firewall`, `linux`, or `windows`).
- Common field names are accepted: `timestamp` for `ts`, `source_ip` for `src_ip`, `username` for `user`, `command` for `command_line`, `dest_ip` for `dst_ip`, `dest_port` for `dst_port`.
- If an event has a problem, the tool says which event and what is missing.

## Put it on GitHub first

GitHub comes first. Render deploys from a GitHub repository, so the code must be on GitHub before Render can connect to it.

1. Make a new empty repository on GitHub. Do not add a README or other files there.
2. Open a terminal in this folder. Run these commands one by one:

```bash
git init -b main
git add .
git commit -m "Mini SOC triage dashboard"
git remote add origin https://github.com/YOUR-NAME/YOUR-REPO.git
git push -u origin main
```

Replace `YOUR-NAME/YOUR-REPO` with your GitHub user name and repository name.
If `git init -b main` does not work (old Git), run `git init`, then `git branch -M main` before the push.
If GitHub asks for a password, use a personal access token, not your GitHub password.

You can also skip the terminal: on the empty GitHub repo page, click **uploading an existing file**, then drag all files in this folder onto the page and click **Commit changes**.

## Put it online with Render (after GitHub)

This app is fully static, so use a Render **Static Site**. Static sites are free and do not sleep when idle.

This folder has a `render.yaml` file. Render reads it and sets the build options for you.

1. Sign up at <https://render.com> with your GitHub account.
2. In the Render dashboard, click **New +**, then **Blueprint**.
3. Pick your GitHub repository and click **Connect** (or **Apply**).
4. Wait for the deploy to finish. Render gives you a public link like `https://mini-soc-triage.onrender.com`.

If Render says the name is taken, change `name:` inside `render.yaml` (for example to `mini-soc-triage-yourname`), push the change, and try again.

Without the Blueprint step, you can also click **New +**, then **Static Site**, pick the repo, set **Build Command** to `true` (or leave it empty), set **Publish Directory** to `.`, and click **Create Static Site**.

After this, every `git push` to `main` updates the live site on its own.

Optional: the `npm start` server is only for local use. Render Static Sites do not need it.

## Add it to your resume

Short version for a resume bullet list:

- Built a browser-based SOC triage dashboard that runs 8 detection rules over sample SSH, web, firewall, and Windows logs, maps alerts to MITRE ATT&CK techniques, and decodes encoded PowerShell commands for faster triage.
- Designed alert thresholds to cut false positives, with 4 sample incident scenarios and a clean baseline set that raises zero alerts.

Be ready to explain one rule in an interview, for example why a successful SSH login after a brute force burst is raised to Critical.

## Note

This is a learning aid. A real analyst also checks asset owners, business context, and threat intelligence before closing an alert.
