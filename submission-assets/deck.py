"""Build the submission deck: python deck.py  ->  dark-factory.pdf (16:9, 960x540 pt).

Numbers for Stage 4 live in FINAL below; fill them in when Stage 4 closes.
"""
from pathlib import Path
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
from reportlab.pdfbase.pdfmetrics import stringWidth

FINAL = {
    "stage4_status": "built",
    "stage4_revision": "9e09b21",
    "stage4_time": "167 min",
    "stage4_quota": "35% and 31% of two 5-hour windows",
    "stage4_policy": "Stage 4 policy: 28% to 54% lower loss on random quarters, 0 violations, worst dense plan 201 ms",
    "highest_stage": 4,                  # highest contiguous stage passing the official isolated check
}
REPO = "github.com/CodeWithNJ/dark-factory-exposure"

P = Path(__file__).parent
W, H = 960, 540
BG, INK, MUTED, ACCENT, CARD, WARN = "#101B2B", "#EDF4FA", "#A9BBD0", "#4DE0C1", "#1B2C40", "#FFB86B"
c = canvas.Canvas(str(P / "dark-factory.pdf"), pagesize=(W, H))
c.setTitle("Dark Factory | Exposure")
TOTAL = 9
n = 0


def txt(x, y, s, size=16, color=INK, font="Helvetica"):
    c.setFillColor(HexColor(color)); c.setFont(font, size); c.drawString(x, y, s)


def wrap(x, y, s, width, size=15, color=INK, font="Helvetica", lead=1.35):
    """Draw s wrapped to width; return the y below the last line."""
    words, line = s.split(), ""
    for w in words:
        trial = (line + " " + w).strip()
        if stringWidth(trial, font, size) > width and line:
            txt(x, y, line, size, color, font); y -= size * lead; line = w
        else:
            line = trial
    if line:
        txt(x, y, line, size, color, font); y -= size * lead
    return y


def box(x, y, w, h, color=CARD):
    c.setFillColor(HexColor(color)); c.roundRect(x, y, w, h, 12, fill=1, stroke=0)


def slide(title, kicker):
    global n
    n += 1
    c.setFillColor(HexColor(BG)); c.rect(0, 0, W, H, fill=1, stroke=0)
    txt(48, 499, "DARK FACTORY  /  STARFIELD x BAND  /  TEAM SAITAMA", 12, ACCENT, "Helvetica-Bold")
    txt(48, 446, title, 30, INK, "Helvetica-Bold")
    wrap(48, 414, kicker, 864, 15, MUTED)
    txt(48, 22, "EXPOSURE  /  " + REPO, 10, MUTED)
    txt(880, 22, f"{n:02d} / {TOTAL:02d}", 10, MUTED)


def table(x, y, cols, rows, widths, size=13, row_h=30):
    box(x, y - row_h * len(rows) - 12, sum(widths) + 24, row_h * (len(rows) + 1) + 12)
    cx = x + 12
    for w, h in zip(widths, cols):
        txt(cx, y, h, size, ACCENT, "Helvetica-Bold"); cx += w
    for i, r in enumerate(rows):
        cx = x + 12
        for w, cell in zip(widths, r):
            txt(cx, y - row_h * (i + 1), cell, size, INK); cx += w


# 1. Title
s4 = FINAL["stage4_status"] == "passed"
slide("Dark Factory: Exposure", "A band of coding agents built a four-stage fleet security service in BAND rooms, starting each stage from one dispatch message.")
box(48, 95, 864, 270)
txt(76, 310, f"Stage reached: {FINAL['highest_stage']} of 4", 38, ACCENT, "Helvetica-Bold")
y = wrap(76, 262, "Exposure tracks which software a fleet runs, which advisories it is exposed to, and which upgrades to make each day with the maintenance slots available.", 800, 18, INK)
wrap(76, y - 14, "Every line of code was written and tested by agents. No seat approves its own work.", 800, 16, MUTED)
c.showPage()

# 2. The task
slide("The task: four cumulative stages", "Each stage extends the last. A passed folder is frozen and copied forward; every folder runs on its own in Docker.")
stages = [("1", "Service and API", "Deployments, scans, advisories, exposures, durable retries, state transfer, a daily patch planner under a 1 s limit"),
          ("2", "Ecosystems and dashboard", "Four version orderings, shared upgrade slots, yanks, freezes, Stage 1 import, an operations dashboard"),
          ("3", "Dependencies and history", "Which top-level package brings a vulnerable one in, and the fleet as it stood on an earlier day"),
          ("4", "Advisory and risk lifecycle", "Amended and withdrawn advisories, accepted risk and failed upgrades")]
for i, (num, title, desc) in enumerate(stages):
    x, y = 48 + (i % 2) * 440, 250 - (i // 2) * 140
    box(x, y, 424, 124)
    txt(x + 18, y + 94, "STAGE " + num, 12, ACCENT, "Helvetica-Bold")
    txt(x + 18, y + 68, title, 19, INK, "Helvetica-Bold")
    wrap(x + 18, y + 44, desc, 388, 12, MUTED)
c.showPage()

# 3. Factory design: two rooms
slide("Factory design: two rooms, one rulebook", "Room A built Stage 1; a leaner Room B built stages 2 to 4 from the frozen Stage 1 folder.")
table(48, 360, ["", "Room A", "Room B"],
      [["Stages built", "1", "2, 3, 4 (one room per stage)"],
       ["Seats", "5: coordinator, builder, tester, optimizer, reviewer", "3: builder, examiner, optimiser"],
       ["Harness and model", "Codex, gpt-6.3-astra, low effort", "Antigravity, Gemini 4 Hydrogen, high/medium"],
       ["Evidence", "room-1.json, usage.json", "room-2.json, room-3.json, room-4.json"]],
      [170, 330, 340], 13, 34)
c.showPage()

# 4. How a stage runs
slide("How a stage runs in Room B", "One dispatch reaches every seat with the full requirements; the seats coordinate the rest.")
steps = [("Dispatch", "One human message: stage, repo, frozen folders, spec files, check command"),
         ("Plan", "Builder copies the last folder forward and posts a plan of at most 15 lines"),
         ("Parallel work", "Examiner writes tests from the spec alone; builder builds; optimiser simulates and competes"),
         ("Integrate", "Builder merges the promoted policy and the optimiser's dashboard review"),
         ("Gate", "Examiner rebuilds in a clean container: no network, 2 CPUs, 3 GiB, official checker, crash and browser checks"),
         ("Close", "On PASS the folder is frozen and the evidence goes into FACTORY-LOG.md")]
for i, (t, d) in enumerate(steps):
    y = 360 - i * 52
    box(48, y - 14, 864, 44)
    txt(66, y + 2, f"{i + 1}", 16, ACCENT, "Helvetica-Bold")
    txt(96, y + 2, t, 16, INK, "Helvetica-Bold")
    wrap(250, y + 2, d, 640, 13, MUTED)
c.showPage()

# 5. Why it is shaped this way
slide("Design choices", "Each rule exists to stop one specific failure we saw in rehearsal or in the run.")
rules = [("Tests before code", "The examiner cannot copy the builder's mistakes into its tests if it has not seen the code."),
         ("One gate, rebuilt from scratch", "Approval comes from a clean network-less container build, never from the builder's folder."),
         ("The optimiser competes", "It implements the reference policy literally and promotes only a policy that wins with zero rule violations."),
         ("Takeover, not waiting", "Quota errors fail fast, so the next capable seat continues from the last commit."),
         ("Economy", "Post on state changes only, read only diffs, quiet test output, at most two rejection rounds."),
         ("Frozen folders", "A later spec is not readable by any seat until the earlier folder is final.")]
for i, (t, d) in enumerate(rules):
    x, y = 48 + (i % 2) * 440, 320 - (i // 2) * 100
    box(x, y, 424, 86)
    txt(x + 18, y + 58, t, 16, ACCENT, "Helvetica-Bold")
    wrap(x + 18, y + 36, d, 388, 12, INK)
c.showPage()

# 6. Bad result caught
slide("A bad result it caught", "Stage 1, Room A: the candidate passed all eight official sample checks, and the reviewer still rejected it.")
box(48, 90, 864, 280)
rows = [("Found", "Reviewer's own load test: 300 deployments x 600 advisories, no network, 2 CPUs, 3 GiB"),
        ("Failure", "48 of 50 concurrent fleet summaries took over the 1 s limit; worst 18.6 s"),
        ("Confirmed", "The tester reproduced it independently: p95 19.1 s, every risk value still correct"),
        ("Fix", "Builder cached the summary per state revision (a85910d)"),
        ("Recheck", "Same load, all 50 correct, worst 11.9 ms. Approved.")]
for i, (k, v) in enumerate(rows):
    y = 330 - i * 50
    txt(72, y, k, 17, ACCENT, "Helvetica-Bold")
    wrap(220, y, v, 670, 15, INK)
c.showPage()

# 7. More catches
slide("More it caught", "Gates that held: every promoted policy and every final build had to beat a check it had not written itself.")
catches = [("Stage 1", "Planner benchmark caught one regression among 15 wins and a 596 ms dense plan, before integration."),
           ("Stage 2", "Examiner found its own version-ordering test was wrong against the spec and fixed it before the implementation landed."),
           ("Stage 2", "Shared-slot policy promoted only after 20 scenarios with zero rule violations, worst plan 155.5 ms."),
           ("Stage 3", "Policy gated on 0 rule violations across unit, adversarial and fuzz cases; worst dense plan 120 ms.")]
for i, (stage, d) in enumerate(catches):
    y = 340 - i * 70
    box(48, y - 22, 864, 58)
    txt(70, y, stage, 16, ACCENT, "Helvetica-Bold")
    wrap(180, y, d, 710, 14, INK)
c.showPage()

# 8. Cost
slide("What it cost", "Time per stage, and model spend as the providers report it. Antigravity reports quota, not tokens.")
table(48, 350, ["Stage", "Room", "Time", "Model spend"],
      [["1", "A", "97 min active", "Codex: 467k input, 14.7M cached, 29k output tokens"],
       ["2", "B", "43 min", "19% and 21% of two 5-hour Antigravity windows"],
       ["3", "B", "85 min", "21% and 44% of two 5-hour windows"],
       ["4", "B", FINAL["stage4_time"], FINAL["stage4_quota"]]],
      [70, 70, 320, 380], 13, 40)
c.showPage()

# 9. Results
slide("Results", "Verified with the official isolated checker on a fresh clone, not only by the factory's own gate.")
box(48, 90, 864, 290)
lines = [f"Highest contiguous stage passing the official check: {FINAL['highest_stage']}",
         "Stage 1 planner: 8.9% lower simulated loss than the reference policy",
         "Stage 2 shared-slot policy: 12.4% lower loss, 0 rule violations in 20 scenarios",
         "Stage 3 policy: 26% to 60% lower loss, 0 violations, worst dense plan 120 ms"]
if FINAL["stage4_policy"]:
    lines.append(FINAL["stage4_policy"])
y = 340
for l in lines:
    y = wrap(72, y, l, 820, 17, INK) - 10
wrap(72, 120, "Repository, room downloads, mandates and the factory log: " + REPO, 820, 14, ACCENT)
c.showPage()

c.save()
print(P / "dark-factory.pdf")
