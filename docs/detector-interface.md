# Detector integration

Create a `detector.monitor.Monitor` with a watched directory and optional callbacks:

```python
from pathlib import Path
from detector.monitor import Monitor
from detector.scoring import Assessment, CanaryEvidence, Event


def record(event: Event, assessment: Assessment) -> None:
    print(event.kind, event.path, assessment.level)


def check_canary(event: Event) -> CanaryEvidence | None:
    # Replace with a lookup against the registered decoys.
    return None


with Monitor(Path("demo-sandbox"), on_record=record, canary_check=check_canary) as monitor:
    input("Press Enter to stop monitoring. ")
```

The monitor calls the canary checker before scoring and passes the enriched event and assessment to the record callback. Callbacks are synchronous and run on the observer thread. Keep them short and do not call monitor methods from either callback. A separate Flask thread can call `monitor.status()` for the current assessment and read `monitor.healthy` and `monitor.error`.

Event kinds are `created`, `modified`, `renamed`, and `deleted`. The path and optional rename destination are relative to the watched directory and use forward slashes. The timestamp is Unix time in seconds. File identity, entropy readings, and canary evidence are optional. The assessment includes the risk level, score, distinct-file counts, and triggered signals. Use `dataclasses.asdict` to convert records to serializable dictionaries.

Pass `rules=Rules.load(path)` to the monitor to use a JSON rules configuration. The detector preserves file identity and the previous entropy sample across an observed rename within the same folder tree. The identity is scoped to the monitor session. An existing-file rewrite followed by a rename contributes an extra signal. Canary policy, database persistence, incidents, and the web entry point belong to the other modules.

## Test the detector module on Windows

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Write a baseline configuration

```powershell
New-Item -ItemType Directory -Force demo-sandbox | Out-Null
.\.venv\Scripts\python.exe -m detector.calibrate --watch .\demo-sandbox --duration 60 --output .\baseline-rules.json
```

Use the watched folder normally during the recording. Calibration counts distinct files in complete, nonoverlapping windows and measures writes and renames separately. With at least five active windows for a signal, it adds 20% headroom (at least two files) above the observed 95th percentile and keeps the starting threshold as a floor. Sparse activity keeps the starting threshold. Pass a fresh output path when repeating calibration.
