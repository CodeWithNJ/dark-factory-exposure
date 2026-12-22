# Factory

How our band of coding agents builds a multi-stage service without a human in the loop, how to stand it up yourself, what it cost, and how it catches bad results. The measured run log is [FACTORY-LOG.md](FACTORY-LOG.md); the seat instructions are in [mandates/](mandates/).

## The idea in one line

No seat signs off its own work. A builder never grades itself, a tester writes tests from the requirements before it reads any code, an optimiser competes against the reference policy with its own simulator, and a gate rebuilds every candidate in a clean, network-less container before a stage is final.

## Two rooms, one factory

The submitted run used two bands because the first one stalled on the event's last day. Both follow the same rules; the second is a leaner version of the first.

| | Room A: Codex band | Room B: Antigravity band |
|---|---|---|
| Stages built | 1 | 2, 3, 4 (one room per stage) |
| Room file | `room-1.json` | `room-2.json`, `room-3.json`, `room-4.json` |
| Seats | 5: Hackathon Coordinator, DF Codex Builder, DF Codex Tester, Hackathon Optimizer, Hackathon Reviewer | 3: builder, examiner, optimiser |
| Harness and model | Codex, gpt-6.3-astra, low effort | Antigravity, Gemini 4 Hydrogen (high for builder and examiner, medium for optimiser) |
| Machine | Neeraj's laptop | Aarjav's laptop |

Room A ran Stage 1 from 19:32 IST on 21 December. Its Reviewer rejected the first candidate at 20:00, and all seats ran out of Codex quota at 20:05 while the fix was being checked. It resumed at 10:16 the next morning, lost another 55 minutes to Band CLI permission prompts that no seat could approve, recovered by having the Coordinator run the Tester's unchanged checks, and the Reviewer approved Stage 1 at `a85910d` at 11:20. Room A then opened Stage 2, but every seat hit its Codex quota again at 11:31, before any Stage 2 code was committed; its seats stayed idle until they were stopped at 13:57. Room B started Stage 2 at 12:59 from the frozen `stage-1/` folder.

Room A received two human messages after its dispatch: a resume once quota renewed, and a nudge to apply its own stall-recovery rule. Neither carried technical content, and both are in `room-1.json`. Every committed stage folder was built by exactly one room, and each room's full Band download sits next to the folders it produced.

## Seats and ownership

### Room B (stages 2 to 4)

| Seat | Owns | Never does |
|---|---|---|
| `builder` | The plan for each stage (work items, owners, files each seat may edit, data model), the service, the dashboard, integrating promoted policies | Grade or approve its own work |
| `examiner` | Black-box acceptance tests written from the specification before reading any implementation; the single stage gate; the factory log | Edit implementation or policy code |
| `optimiser` | An independent simulator, the reference policy implemented literally, stronger policies behind a separated interface, benchmarks, dashboard review; backup builder or gate | Promote a policy that breaks a rule or the time limit |

Each stage arrives in a dispatch addressed to all three seats, so every seat holds the complete requirements from the first message. Handoffs then paste the complete task for the work item they delegate.

### Room A (stage 1)

The Coordinator owned planning, decisions and the log; the Builder implemented; the Tester acted as examiner; the Optimizer owned the planning policy and its benchmark; the Reviewer was the independent final gate. Their mandates are the five `mandates/df-codex-*.md` and `mandates/hackathon-*.md` files.

## How a stage runs (Room B)

1. **Dispatch.** The human posts one message: the stage, the result repository, which earlier folders are frozen, the specification files, and the official check command. Nothing else is sent until the stage closes.
2. **Plan.** `builder` copies the previous folder forward, commits it as the baseline and posts a plan of at most 15 lines. Core rules stay separate from replaceable decision logic, so later stages extend instead of rewriting.
3. **Parallel work.** `examiner` writes and commits its acceptance tests from the specification alone. `builder` implements. `optimiser` builds a simulator, measures the reference policy, then develops and benchmarks a better one.
4. **Integration.** `builder` merges the promoted policy behind the decision interface and applies `optimiser`'s dashboard review.
5. **Gate.** `examiner` rebuilds the integrated revision from a clean checkout in a container with no network, 2 CPUs and 3 GiB, then runs the official checker, its own suite, a crash-and-restart check, a headless-browser check of the dashboard, and the optimiser's benchmark. It answers PASS or FAIL with the observed output; a FAIL cites the clause and a minimal failing case.
6. **Close.** On PASS the folder is frozen, `examiner` appends the evidence to the factory log and posts the final report.

## Design choices and why

- **Tests before code, from requirements only.** The tester cannot copy the builder's mistakes into its tests if it has not seen the code.
- **One gate, rebuilt from scratch.** Every approval comes from a clean, network-less container build, never from the builder's working directory.
- **The optimiser competes, it does not tune.** It implements the reference policy literally, measures it, and only promotes a policy that wins across generated and adversarial scenarios with zero rule violations and a fallback that always finishes inside the time limit.
- **Dispatch to every seat.** Sending the stage to all seats removes a relay step and a source of truncated requirements, and cut Room B from five seats to three.
- **Takeover instead of waiting.** If the seat named in the last handoff is silent after one long wait, or reports a quota or capacity error, the next capable seat continues from the last commit. Provider quotas fail fast rather than queue, so waiting would stall the room.
- **Economy rules.** Post only on a state change, never poll in short loops, read only changed files and diffs, run tests in quiet failures-only mode, cap reviews at two rejection rounds, and never polish a passed stage.
- **Frozen folders.** A passed folder never changes again; the next stage copies it forward. Specifications for a later stage are not placed where any seat can read them until the earlier folder is final.

## How the factory catches a bad result

- **Stage 1, Room A: a 1 s limit breach found under load.** The Reviewer rejected revision `0e648dd` in round 1. Its own dense test (300 deployments x 600 advisories, no network, 2 CPUs, 3 GiB) showed 48 of 50 concurrent fleet summaries over 1 s, worst 18.6 s. The Tester reproduced it independently (p95 19.1 s). The Builder cached the summary per state revision (`a85910d`); the recheck measured a maximum of 11.9 ms for the same load and the stage was approved.
- **Stage 1, Room A: a planner regression.** The Coordinator's benchmark run caught one regression among 15 wins and a dense plan time of 596 ms against a 500 ms internal target, before integration.
- **Stage 2, Room B: tests corrected against the specification.** The examiner's first suite mis-ordered versions in one ecosystem; it fixed its own test from the specification text (`5d8a546`) before the implementation was even committed.
- **Stage 2, Room B: policy gated by its own benchmark.** The integrated shared-slot policy was accepted only after 20 scenarios with zero rule violations (worst plan 155.5 ms) and a 12.4% loss reduction against the reference.
- **Stage 4, Room B: tests checked against the specification.** Before the final gate, the optimiser verified the integrated build (`9e09b21`) and flagged two examiner tests in `stage-4/tests/` that contradict the specification text, so the gate is judged against the specification rather than the tests.

Gate evidence for stages 1 to 3 is in [FACTORY-LOG.md](FACTORY-LOG.md); Stage 4's verification of the integrated build is the optimiser's report in `room-4.json`.

## Measured time and cost

| Stage | Room | Dispatch to final gate | Model spend |
|---|---|---|---|
| 1 | A | 97 min of active work: 19:32 to 20:05 IST on 21 Dec, then 10:16 to 11:20 IST on 22 Dec, after an overnight quota stall | Codex gpt-6.3-astra: 467,296 input, 14,745,636 cached input, 29,214 output tokens over 2 matched sessions ([usage.json](usage.json)) |
| 2 | B | 12:59 to 13:42 IST (43 min) | Antigravity quota: 19% of one account's 5-hour window (builder) and 21% of the other's (examiner and optimiser) |
| 3 | B | 13:57 to 15:22 IST (85 min, of which 46 min idle after a lost handoff) | Antigravity quota: 21% of one account's 5-hour window (builder) and 44% of the other's (examiner and optimiser), measured across that account's 14:15 window reset |
| 4 | B | 15:40 to 18:27 IST (167 min, dispatch to the verified integrated build `9e09b21`) | Antigravity quota: 35% of one account's 5-hour window and 31% of the other's |

`harness usage` reads only Claude Code and Codex logs, so the Antigravity seats do not appear in `usage.json`. For them we report what the provider reports: the share of each Antigravity account's 5-hour quota window used per stage (`agy usage`), measured before and after each stage. The accounts are quota-based, with no per-token bill.

## What we tried that failed

- **A 5-seat Antigravity band on one account.** In rehearsal, five seats used 23% of the account's 5-hour window every 10 minutes. Splitting seats across two accounts and cutting to three seats made a stage fit inside one window.
- **Waiting out a quota stall.** At zero quota the provider returns `RESOURCE_EXHAUSTED` immediately and does not retry, so a stalled seat simply loses its turn. The takeover rule replaced waiting.
- **Band CLI permission prompts during an autonomous run.** Room A lost 55 minutes to prompts no seat could approve. Room B seats run with the needed Band grants set before the dispatch. During Stage 3 the operator briefly widened and then restored the computer-wide agent permission defaults so the supervising session could keep using the Band CLI; Band logs these as system notices in `room-3.json` ("can now / can no longer change permission rules"). They are settings changes, not messages to the seats.
- **A lost handoff after a runtime crash.** In Stage 3 the examiner's runtime crashed while Band was delivering the optimiser's gate handoff (14:29 IST). Band then refused to redeliver it, because it could not prove the first attempt had not been submitted, and the room sat idle for 46 minutes. After three restarts failed to recover it, the operator re-posted that one message verbatim, marked as a relay with no new instructions (15:15 IST); it is in `room-3.json`. The lesson: the takeover rule only helps while some seat is awake, and here every seat had finished its turn and gone dormant.
- **Restarting seats on Windows.** Every Antigravity ACP process unpacks a 314 MB folder in the temp directory and leaks it when force-killed; repeated restarts filled the system drive. Clear orphaned processes and their temp folders between rooms.
- **A seat joins a new room only when its worker starts.** Adding a seat to a room does not open a session there; stop and start the seat's worker after adding it, then dispatch.

## Stand it up yourself

1. Install Band Desktop, sign in, and install the Antigravity ACP connector (Room B) or Codex (Room A). On Windows run Docker and the official checker inside WSL2.
2. Create the seats as Band agents with ACP transport and give each a working folder holding its mandate as both `AGENTS.md` and `GEMINI.md`. Set the model and thinking level in the runtime template (`--runtime-model gemini-4-hydrogen --acp-options '{"thinking_level":"high"}'`). To spread quota, launch a seat through a small wrapper that points the ACP server at a second signed-in profile.
3. Grant the seats access to the result repository folder and approve-all permissions before dispatch.
4. Start every seat with empty memory: archive earlier ACP conversations so no practice context carries over.
5. Create one room per stage, add the three seats, restart their workers so they join, and post the stage dispatch to all three. Post nothing else until the examiner's final report.
6. After the last stage, download each room with **Download full session** and commit it unchanged as `room-N.json`.
