# Dashboard startup for the README

From the repository folder in PowerShell, install `requirements.txt` into a Python 3.11 or newer virtual environment and create a directory for disposable files.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force .\demo-sandbox | Out-Null
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox
```

Open [the dashboard](http://127.0.0.1:5050/) and check for **Monitoring live**. Leave the PowerShell window open while testing. Press **Ctrl+C** in that window to stop monitoring.

If port 5050 is occupied, add `--port 5051` and open the [dashboard on port 5051](http://127.0.0.1:5051/).

```powershell
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox --port 5051
```

The default SQLite history is `events.sqlite` in the working directory. Keep it outside the watched directory. Use a separate `--database` path when monitoring another folder or running a second monitor. Pass `--rules .\rules.example.json` to load thresholds from that file.
