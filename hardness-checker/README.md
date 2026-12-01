# Hardness checker

Run this checker on a Harbor task folder or ZIP to get a difficulty score from 1 to 10, verifier fairness findings, and locations of comments or hints that may disclose the solution. It reads the files locally with Python 3.11 or newer and uses only the standard library. A source audit takes no model calls or Docker setup.

## Check one task

Put `hardness-checker.zip` and your task ZIP in the same directory. The examples use `task.zip` as the input name. Substitute your own filename.

**Linux or macOS**

```bash
python3 -m zipfile -e hardness-checker.zip hardness-checker
cd hardness-checker
python3 -B tools/check_hardness.py "../task.zip"
```

**Windows PowerShell**

```powershell
Expand-Archive -LiteralPath .\hardness-checker.zip -DestinationPath .\hardness-checker
Set-Location .\hardness-checker
py -3 -B tools/check_hardness.py "../task.zip"
```

Use `python` if that is the command for Python 3.11 or newer on your machine. For an extracted task, pass its directory in place of the ZIP. The input must contain one task with `task.toml` and `instruction.md`. Keep the checker and its reports outside the task directory.

## Read the result

Add `--json` to print a machine-readable report. The first three fields are `total_score`, `max_score` (10), and `verdict`. The next field, `score_basis`, tells you whether the total comes from a design estimate or from blind trials. Existing integrations can also read the total from `score`.

| Status | Exit code | Meaning |
| --- | --- | --- |
| ACCEPT | 0 | The score is at least 8 and the required frontier evidence and controls qualify. |
| REJECT | 1 | A blocking finding or sufficient evidence puts the task below the acceptance standard. |
| Input error | 2 | Read the error on stderr and check the input path, archive or evidence format. |
| PROVISIONAL | 3 | The audit produced a score. The report lists the evidence or review still needed. |

An initial `PROVISIONAL 8/10` is a design estimate. The fairness section flags grading conditions that can accept a wrong answer or reject a correct one. The disclosure section gives a location, visibility and suggested edit for each match. Check `REVIEW` findings against what the learner can actually see. `CLEANUP` identifies author commentary. A missing verifier reward leaves that trial ungraded.

## Check several task ZIPs

Place the inputs in a folder named `incoming` beside the extracted checker. Run one of the examples below from the checker directory. Both keep going after a provisional or rejected task and write one JSON report per valid input. Use a fresh reports directory for each batch.

**Bash**

```bash
mkdir -p reports
for task in ../incoming/*.zip; do
  [ -f "$task" ] || continue
  name=$(basename "$task" .zip)
  status=0
  report=$(python3 -B tools/check_hardness.py "$task" --json) || status=$?
  case "$status" in
    0|1|3) printf '%s\n' "$report" > "reports/$name.json" ;;
    *) printf 'Check %s (exit %s)\n' "$task" "$status" >&2 ;;
  esac
done
```

**PowerShell**

```powershell
New-Item -ItemType Directory -Force reports | Out-Null
Get-ChildItem -LiteralPath ../incoming -Filter *.zip -File | ForEach-Object {
    $task = $_
    $report = py -3 -B tools/check_hardness.py $task.FullName --json
    $status = $LASTEXITCODE
    if ($status -in 0, 1, 3) {
        $path = Join-Path reports ($task.BaseName + ".json")
        $report | Set-Content -LiteralPath $path -Encoding utf8
    } else {
        Write-Warning "Check $($task.Name) (exit $status)"
    }
}
```

## Verify a release

For a build with a matching set of reviewed scores, the checker uses those points and generates its observations from the supplied task. For a new task it estimates the design score. To use your team's own review, export a worksheet with `--design-template`, complete it, and pass it back with `--design review.json`.

For a measured rating, supply complete blind Harbor job exports with `--trials` and reviewed zero-reward attempts with `--adjudications`. The default requires five valid blind attempts per selected frontier target plus current oracle and noop controls. Use `--target` to evaluate a single checkpoint. To require recorded checks for an alternate correct answer, a correct retry and a plausible wrong answer, pass both `--audit-evidence` and `--require-fairness-evidence`. Run `python -B tools/check_hardness.py --help` to list the options.

## Test the checker

Run the bundled tests from the extracted checker directory. They use temporary fixtures. On Windows, the same command works with `py -3` in place of `python3`.

```bash
python3 -B -m unittest discover -s tools/hardness -p "test*.py"
```
