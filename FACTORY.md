# Factory operating guide

## Seats

For new runs, use Codex with gpt-6.3-astra at low effort for the Coordinator, Optimizer and Reviewer. The fallback Builder and Tester use Codex gpt-6.3-astra at low effort. The mandate files in `mandates/` identify the matching BAND handles. All seats work in the result repository. Keep memory use and generation disabled and use the supplied room context. The matching mandate headers record the observed configuration.

The Coordinator owns planning, decisions and the factory log. The Builder owns implementation and integration. The Tester acts as Examiner and owns independent acceptance tests derived from requirements without reading implementation source. The Optimizer owns assigned policy modules, simulation and benchmarks. The Reviewer acts as Gatekeeper and owns the final independent review decision. No seat approves its own work.

## Handoffs and defects

1. The Coordinator sends the owner and relevant peers a direct room message with the complete applicable requirements, scope, allowed files, dependencies, acceptance criteria and verification commands. Confirm receipt and retry failed delivery. A board entry or message reference alone is insufficient.
2. The Builder reports the committed revision, changed files, build instructions and developer checks. The Tester independently exercises public interfaces and reports commands and results against that revision.
   When an improvement objective exists, the Optimizer supplies a measured candidate and reference fallback with a reproducible benchmark. The Builder integrates the assigned module and the Tester independently checks constraints.
3. A defect report includes the requirement, minimal reproduction, expected and observed behavior, revision and evidence. The Builder fixes confirmed implementation defects in a new commit. The Tester reruns affected and cumulative checks.
4. The Reviewer checks the integrated revision and independent evidence, records approval or a reproducible rejection, and rechecks fixes. The Coordinator resolves disputes using the requirement and records the rationale.
5. Cap repeated rejection rounds at three per work item. Record unresolved mandatory failures and retain the last independently verified passing candidate when available. Only close work after mandatory checks and independent approval.

If room delivery fails, retry for a bounded period and record unconfirmed handoffs. Reassign to a reachable seat with independent ownership preserved. If the room service is unavailable to all seats, report the blocker and verified work without claiming the handoff succeeded.

Record handoffs, decisions, defects, fixes, revisions and measured timings in the factory log. Record cost only when a tool reports it. Preserve history and keep credentials out of all artifacts.

## Evidence and tradeoffs

Separate testing from review to reduce self-verification. This adds handoffs and verification time. Measure actual elapsed time and usage during rehearsal and record the results with their sources.

## Runtime setup and continuity

The Optimizer owns measured policy improvement when the requirements define an improvement objective. The Builder integrates the module. Measure policy improvement, latency and constraint compliance against the supplied requirements.

Use subscription authentication where available. Configure the BAND seat templates and room overrides to match `factory-config/seats.json` and the corresponding mandates. This file documents the intended configuration and is not a BAND import file. Point each seat at the current result workspace and its mandate.

The fallback Builder and Tester are df-codex-builder and df-codex-tester. Verify effective model and effort from the session when available.

For the Coordinator, Optimizer and Reviewer, configure Codex with gpt-6.3-astra and low reasoning effort. Disable memory use, generation and external memory import in the Codex launch configuration. Use strict MCP configuration where supported and inspect loaded instructions and skills. Verify effective settings and model availability before dispatch.

Check provider availability and quotas before starting. If a runtime is unavailable, record the blocker and agree on a configuration change before launching a fresh run. Existing rooms retain their launch settings. A bounded silent-seat wait triggers Coordinator reassignment with ownership and independent review preserved. No automatic provider failover is configured.


