# mini-tpot-upgraded (Option A)

This is an upgraded **Mini-TPOT**: a lightweight, original honeypot platform inspired by T-Pot.
It keeps the project small and understandable while adding a nicer dashboard and extra features.

## What’s new (Option A)
- Improved dashboard (Chart.js) at `/dashboard`
- Live metrics API (`/api/metrics`) for last-minute counts
- Separate log viewers: `/logs/ssh` and `/logs/http`
- JSON log files alongside plain logs for easy export
- An extra simple MySQL-like honeypot on port 3306
- Improved autoblocker with threshold logic and persistent blocklist
- `/export/json` endpoint that concatenates JSON logs for download

## Quick start (Linux)
1. Extract the repo and `cd` into it.
2. Create a virtualenv and install dependencies:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
3. (Optional) enable UFW for blocking behavior:
   ```bash
   sudo apt install ufw -y
   sudo ufw allow OpenSSH
   sudo ufw allow 2222/tcp
   sudo ufw allow 3306/tcp
   sudo ufw allow 8080/tcp
   sudo ufw enable
   ```
4. Run services (in separate terminals or background):
   ```bash
   # run http dashboard + api
   python3 honeypots/http-honeypot.py

   # run ssh honeypot
   sudo python3 honeypots/cowrie-lite.py

   # run mysql-like honeypot (requires port 3306)
   sudo python3 honeypots/mysql-like.py
   ```

5. Visit dashboard: http://YOUR_SERVER:8080/dashboard

## Notes
- GeoIP lookup is not included by default to keep this lightweight, but a placeholder is present in the dashboard.
- This project is intended for learning and research. Do not deploy on networks where you lack permission.

## Using your uploaded TPOT archive
You uploaded a T-Pot archive earlier. If you want to use assets from it, the uploaded file is at:
/mnt/data/tpotce-master.zip

You can extract and copy configurations or dashboards into this repo if needed.

## License
MIT
