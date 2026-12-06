"""Compatibility exports; the shared normal-user CLI runner lives outside web."""
import dacn.investigation_jobs as _shared

JobManager = _shared.JobManager
JobBusy = _shared.JobBusy
cli_command = _shared.cli_command
_start = _shared._start
_resume = _shared._resume
_kill_tree = _shared._kill_tree
JOB_TIMEOUT_S = _shared.JOB_TIMEOUT_S
KEEP_JOBS = _shared.KEEP_JOBS
REPO = _shared.REPO
time = _shared.time
