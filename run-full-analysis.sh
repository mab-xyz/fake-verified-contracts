#!/bin/bash
# Detached server entry point; all inputs, checkpoints, logs and notifications are remote.
set -u
task_root=/home/martin/fake-verified-contracts-data
task_run="$task_root/full-analysis-20261113"
cd "$task_root" || exit 1
"$task_root/.venv/bin/python" "$task_run/code/full_analysis.py" \
    "$task_root/data" "$task_root/source-out-v2" "$task_run/out" \
    --verify-live --request-interval 1 --memory 8GB \
    >>"$task_run/run.log" 2>>"$task_run/run.err"
task_result=$?
echo "$task_result" >"$task_run/exit-status"
if [ "$task_result" -eq 0 ]; then
    "$HOME/bin/notify-operator.py" --project fake-verified-contracts \
        --message "Pellow full source analysis finished. Results: ~/fake-verified-contracts-data/full-analysis-20261113/out/summary.json and sources.csv. Categories are automated hypotheses; review unresolved cases and live lookup failures." \
        >>"$task_run/notification.log" 2>&1
else
    "$HOME/bin/notify-operator.py" --project fake-verified-contracts --priority high \
        --message "Pellow full source analysis failed (exit $task_result). Check ~/fake-verified-contracts-data/full-analysis-20261113/run.err and out/progress.json. Per-source checkpoints are retained." \
        >>"$task_run/notification.log" 2>&1
fi
exit "$task_result"
