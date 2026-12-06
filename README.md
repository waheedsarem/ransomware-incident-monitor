# Ransomware Incident Monitor

This Python prototype watches a folder for rapid writes, renames, entropy increases, and changes to registered decoy files. The local Flask dashboard shows live risk and stores incident timelines in SQLite. The classroom examples generate their own disposable files.

## Set up on Windows

Open PowerShell at the root of a checkout containing this README. Check that `py -3 --version` reports Python 3.11 or newer, then create a virtual environment.

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force .\demo-sandbox | Out-Null
```

The commands call the virtual environment's Python directly, so you can use the same commands in each PowerShell terminal.

## Start the dashboard in Terminal 1

```powershell
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox --database .\classroom.sqlite
```

Open [the local dashboard](http://127.0.0.1:5050/) and check for **Monitoring live**. Keep Terminal 1 running. The database belongs outside the watched folder. Use a fresh database filename if you want an empty incident list.

If port 5050 is occupied, restart with `--port 5051` and open [the dashboard on port 5051](http://127.0.0.1:5051/). Use the same flag with the canary launcher if it encounters a port conflict.

## Run the demos in Terminal 2

Open a second PowerShell at the same checkout root and run the guided walkthrough.

```powershell
.\demo.ps1
```

Each prompt explains what to inspect before you move on. If your PowerShell policy blocks scripts, run the four commands directly.

```powershell
.\.venv\Scripts\python.exe -m detector.demo normal --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo rename-burst --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo entropy-burst --watch .\demo-sandbox
```

Run them one at a time. Wait for the live **Score** to reach 0 and any open incident to close between commands. A single rename-rule point can linger while **Current risk** shows Normal. Open the relevant entry under **Incidents** and expand its file timeline. With the default rules, these are the expected peaks during each workload.

| Demo | Expected peak | What to inspect |
| --- | --- | --- |
| Ordinary edit | Normal, 0 | Find the note in **Event history**. The edit should produce no incident. |
| Staged backup | Suspicious, 3 | Rapid file writes (+2) and File rename burst (+1) for newly created copies. |
| Existing-file rewrite and rename | High, 5 | The write (+2), rename (+1), and existing-file rewrite-and-rename (+2) rules. Expand one file to see the edit and rename in the same timeline. |
| Entropy burst | High, 4 | Rapid file writes (+2) and Sample entropy increased (+2). The synthetic sample goes from about 0 to 8 bits per byte. |

Every demo uses a new temporary subdirectory under `--watch` and removes it when it exits. Preparing the burst fixtures can briefly earn 2 points for writes. The demo waits for those preparation events to expire before it applies the rewrite or entropy change. The dashboard keeps the resulting incidents after the live score returns to Normal.

## Try an opt-in canary

1. Stop the dashboard with **Ctrl+C** in Terminal 1. Prepare a separate watched directory and register an existing decoy before restarting.

   ```powershell
   New-Item -ItemType Directory -Force .\demo-sandbox\canary-demo | Out-Null
   if (!(Test-Path -LiteralPath .\demo-sandbox\canary-demo\class-decoy.txt)) {
       Set-Content -LiteralPath .\demo-sandbox\canary-demo\class-decoy.txt -Value 'Disposable classroom decoy'
   }
   .\.venv\Scripts\python.exe -m detector.canary --watch .\demo-sandbox\canary-demo --database .\canary-demo.sqlite --canary class-decoy.txt
   ```

2. Reload the dashboard. Check that the watched path ends in `canary-demo` and Terminal 1 reports one registered canary.
3. In Terminal 2, try a staged backup. Inspect its Suspicious incident, wait for it to close and the live **Score** to reach 0, then edit the decoy once.

   ```powershell
   .\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox\canary-demo
   # Wait for Score to reach 0 and the backup incident to close.
   Add-Content -LiteralPath .\demo-sandbox\canary-demo\class-decoy.txt -Value 'One classroom canary edit'
   ```

4. Open the new **High** incident. The single canary rule is worth 4 points with the default rules. Expand `class-decoy.txt` to see the registered path and the reason `content changed`.

Repeat `--canary` to register several files. Use paths relative to `--watch` that point directly to existing readable regular files of at most 64 KiB. The checker takes a fresh SHA-256 baseline each time it starts. A content change, rename, or deletion can individually reach High. Check those actions one at a time with a fresh canary session and an existing decoy at startup.

## Calibrate and rerun

Stop the dashboard with **Ctrl+C**, then run a baseline capture from Terminal 1.

```powershell
.\.venv\Scripts\python.exe -m detector.calibrate --watch .\demo-sandbox --duration 60 --output .\baseline-rules.json
```

While it runs, use Terminal 2 for ordinary disposable file activity at intervals spanning several five-second windows. The calibrator measures distinct writes and renames. Each signal needs five active windows before the calibrator recommends a higher threshold. Use a new output filename for another capture.

```powershell
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox --database .\calibrated.sqlite --rules .\baseline-rules.json
```

Launch the classroom examples with the default rules to reproduce the table. If you adapt the demos to another scoring window, pass the same `--rules` file to `detector.demo` or `-Rules` to `demo.ps1` so the fixture preparation pause matches that window.

## Run tests and evaluations

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m detector.evaluate --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --compare-canary --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --benign --repeats 3
```

The evaluations start their own observers and temporary directories. Each comparison repeats the same workloads in both canary modes. The output reports peak risk, triggered rules, false alarms, missed detections, and time to the first High detector callback. The dashboard refreshes roughly once per second. See [evaluation results](docs/evaluation.md) for the measured latencies and benign workload failures.
