# Dark Factory Exposure

Exposure is a backend that tracks which software a fleet of deployments runs, which published advisories that software is exposed to, and which upgrades to make each day with the maintenance time available. Every line of it was written and tested by a band of coding agents working in BAND rooms, each stage starting from one human dispatch message.

## Stages

| Stage | Folder | What it adds | Built by | Final revision |
|---|---|---|---|---|
| 1 | [stage-1/](stage-1/) | The service and its API, durable state, retries, state transfer, a risk-minimising patch planner | Room A (Codex) | `a85910d` |
| 2 | [stage-2/](stage-2/) | Four version ecosystems, shared upgrade slots, yanks, freezes, Stage 1 import, the operations dashboard | Room B (Antigravity) | `a197a44` |
| 3 | [stage-3/](stage-3/) | Package dependencies, exposures traced to the top-level package that brings them in, reading the fleet as it stood on an earlier day | Room B (Antigravity) | `2e43a64` |
| 4 | [stage-4/](stage-4/) | Advisory and risk lifecycle: amended and withdrawn advisories, accepted risk, failed upgrades | Room B (Antigravity) | `9e09b21` |

Each folder builds and runs on its own. A passed folder is never edited again; the next stage copies it forward and extends it.

## Run a stage

Each folder has its own `RUN.md`. For example:

```sh
docker build -t exposure2 stage-2
docker run --rm -e PORT=8080 -p 8080:8080 exposure2
```

Then open `http://localhost:8080/dashboard` (Stage 2 onward) and enter the operations token from your reset request.

## Check it yourself

With the official [starfield-buildathon-2026](https://github.com/band-ai/starfield-buildathon-2026) kit installed:

```sh
python -m harness run --track exposure --repo . --stage 4 --mode isolated --out ./checks
python -m harness check --track exposure --repo .
```

Our own run of the isolated check on a fresh clone reported `stage 1: pass, stage 2: pass, stage 3: pass, stage 4: pass, highest contiguous stage: 4`.

## How it was built

- [FACTORY.md](FACTORY.md): the two rooms, the seats and their ownership, how a stage runs, how the factory catches bad results, measured time and cost, and how to stand it up yourself.
- [mandates/](mandates/): the instructions each seat runs with. Room A's five seats are the `df-codex-*` and `hackathon-*` files; Room B's three are `builder.md`, `examiner.md` and `optimiser.md`.
- [FACTORY-LOG.md](FACTORY-LOG.md): the gate evidence for each stage, appended by the seat that ran the gate.
- `room-1.json` (Room A, Stage 1) and `room-2.json` onward (Room B, one room per stage): unmodified full BAND session downloads.
- [usage.json](usage.json): Codex token usage for Room A from `harness usage`. Antigravity seats are not covered by that tool; their quota use per stage is in FACTORY.md.
- [HANDOVER.md](HANDOVER.md): the note that passed the run from Room A's operator to Room B's.
