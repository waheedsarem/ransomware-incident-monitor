# Detector evaluation

Run from the project folder after installing `requirements.txt` into the project virtual environment.

```powershell
.\.venv\Scripts\python.exe -m detector.evaluate --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --compare-canary --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --benign --repeats 3
```

Each JSON line describes one run or a mode summary. Run records include the ground-truth label (`expected_high`), peak score, rules and files at the peak, first High latency, and outcome. Pass `--rules` to evaluate a different rules file across every run.

Each run starts a fresh Watchdog observer and scorer in a temporary directory with the same prepared fixtures for its workload. The comparison keeps the decoy file present in both modes and alternates which mode runs first across repeats. The observer starts before the workload and gets one second after the workload completes to deliver pending events. High is the detection threshold. A High result on a benign workload counts as a false alarm, and a positive workload without a High result counts as a miss. Accuracy is the fraction of runs with the correct High or below-High decision.

Time to detection starts immediately before the workload and ends at the first High assessment received by the monitor callback. It includes workload pacing, Watchdog delivery, and scoring. The dashboard polls roughly every second, and its refresh time is outside this measurement. The latency column reports the median across detected runs in each row.

## Classroom workloads

Measured on December 6, 2026 on Linux x86-64 with Python 3.14.10, Watchdog 6.0.0, and the default rules. Burst workloads used 12 generated files of at most 4 KiB each.

| Workload | Label | High runs | Peak score | Median detection |
| --- | --- | ---: | ---: | ---: |
| `normal` | Benign note edit | 0/3 | 0 | — |
| `backup` | Benign staged copies and renames | 0/3 | 3 | — |
| `rename-burst` | Positive existing-file rewrites and renames | 3/3 | 5 | 270.284 ms |
| `entropy-burst` | Positive change from low to high entropy | 3/3 | 4 | 20.680 ms |

The classroom runs yielded 6 detections, 6 correct benign outcomes, 0 misses, and 0 false alarms. The rewrite-and-rename latency includes a deliberate 250 ms pause before the rename phase.

## Matched canary comparison

| Workload | Label | Canary off, High runs (peak) | Canary on, High runs (peak) | Median detection off / on |
| --- | --- | ---: | ---: | ---: |
| `backup` | Benign staged backup with an untouched decoy | 0/3 (3) | 0/3 (3) | — / — |
| `decoy-edit` | Positive single edit to the decoy path | 0/3 (0) | 3/3 (4) | — / 1.437 ms |
| `entropy-burst` | Positive entropy changes with an untouched decoy | 3/3 (4) | 3/3 (4) | 20.248 / 21.308 ms |

Canary off yielded 3 detections, 3 misses, 3 correct benign outcomes, and 0 false alarms for 66.7% accuracy. Canary on yielded 6 detections, 0 misses, 3 correct benign outcomes, and 0 false alarms for 100% accuracy. All three misses came from the decoy edit. In the enabled runs, `Canary file changed` was the only rule for the decoy edit and contributed all 4 points.

## Additional benign workloads

These runs used the same host and default rules, with canary monitoring off. Each row uses three independently created fixture directories.

| Workload | Benign activity | High runs | Peak score | Rules at peak |
| --- | --- | ---: | ---: | --- |
| `backup` | Stage and rename 12 new copies | 0/3 | 3 | Rapid file writes (+2), File rename burst (+1) |
| `archive-extraction` | Extract 12 generated text handouts from a ZIP | 0/3 | 2 | Rapid file writes (+2) |
| `build-output` | Compile generated Python source in two passes and write 12 serialized bytecode files per pass over disposable zero-filled artifacts | 3/3 | 4 | Rapid file writes (+2), Sample entropy increased (+2) |

The benign suite had 3 false alarms in 9 runs (33.3%), all from `build-output`. The first High callbacks arrived at 28.735, 30.721, and 24.953 ms from workload start. Replacing zero-filled artifacts with compiled output raised sampled entropy on enough files to combine with the rapid-write rule.

## Limits of the comparison

The results cover three repeats per workload and mode, a single host, and small generated files chosen to exercise the rules. The rewrite and entropy timings include the specific pacing and I/O of these fixtures. Windows event delivery, file sizes, directory layout, and unrelated activity can change those timings and which events fall within the same window. The sample is too small and controlled to estimate real-world accuracy or false-alarm rates. Use ordinary activity from the intended folder when calibrating thresholds.
