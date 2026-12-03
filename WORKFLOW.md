---
orchestrator: karo
max_concurrent: 1
poll_interval: 60
agent_engine: ki-adapter
agent_approval_mode: auto_edit
timeout_per_phase: 600
labels:
  trigger: mode:agent
  done: ashigaru-done
quality_gates:
  - test
definition_of_done:
  - tests_gruen
  - boundary_unverletzt
  - doku_nachgezogen
verify_env:
  type: worktree
  test: npm test
  timeout_sec: 600
overnight:
  max_turns: 35
  max_retries: 3
  max_tokens_local: 4000000
  max_tokens_cloud: 150000
---
# NT-Forensik-Repair Workflow Policy (Karo / Overnight)

Konfiguration für den autonomen Nachtlauf (`nt karo run --overnight`).

## Ablauf
- Issue mit Label `mode:agent` und Abschnitten `## Auftrag` + `## Abnahme` anlegen.
- Trockenlauf: `nt karo run --overnight --once --dry-run`
- Echtlauf: `nt karo run --overnight --once` (oder flottenweit `nt karo run --overnight --fleet --once`)
