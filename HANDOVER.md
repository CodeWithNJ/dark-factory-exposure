# Dark Factory handover

## State and ownership

Work in `Dark Factory Hackathon`. The current judged checkout is `band-work/result/judged-codex`; do not mix it with the earlier `judged-run`, `judged-retry` or Toy repositories. Current HEAD at handover is `a85910d` (Stage 1 summary optimization), following `0e648dd` and `4b6716f`. The current Codex BAND room is `8d8de3cf-13af-48a7-a7a8-a0d3ba510c70`. The previous Claude room was `102da347`. Stage 1 at `a85910d` passed isolated checks in `band-work/checks/codex-s1-a859/report.json`. The earlier `0e648dd` report is in `band-work/checks/codex-s1-early/report.json`. Stage 1 received formal reviewer approval at 11:20 IST on 22 December after BAND Coordinator ran the Tester-authored unchanged QA suite and eight isolated checks. Stage 2 was dispatched at 11:22 IST; implementation is underway.

## Resume

1. Copy the entire workspace including hidden .git directories, or clone the public result repository at https://github.com/CodeWithNJ/dark-factory-exposure. Preserve original commit history. Check `git log --oneline`, `git status` and `git remote -v` in the judged checkout. The owner confirmed a push to GitHub main at a85910d. Clone the handover branch with `git clone -b handover https://github.com/CodeWithNJ/dark-factory-exposure.git`; main contains the latest published seat commits. Keep the handover branch as reference and resume implementation from main.
2. Install BAND Desktop and sign in with the teammate's own authorized account. Use the same room and seat identities only if access has been granted. Restore actual mandates and model settings from the room and factory guide. Check quotas, Git, Docker Desktop and Python 3.12+ in WSL. Do not copy credentials.
3. The lead coordinates remaining stages through BAND. Preserve the completed stage folders. Each stage uses its own spec, opened only after the previous one is final. Include full requirements in seat handoffs. Seats commit their own work. Do not steer an active judged dispatch. If a new room is required, export each stage room separately and document its provenance.
4. Use WSL Ubuntu with Docker integration. From the kickoff directory, create a virtual environment and install `harness/requirements.txt`. Run `python -m harness run --track exposure --repo ../band-work/result/judged-codex --stage 1 --mode isolated --out ../band-work/checks/unique-s1`. Repeat for completed stages using unique output paths. Run `python -m harness check <absolute-result-path> --track exposure` and `python -m harness usage <absolute-result-path> --out <absolute-result-path>/usage.json`. Inspect counted sessions and exclude unrelated ones. The existing usage file includes only two matched Astra sessions.
5. In Band Console choose the judged room menu, Download, Download full session. Save unchanged as `room.json` or per-stage `room-N.json`. Check credentials and private data before publishing. Never reconstruct a log. Update README and FACTORY with actual evidence and limitations. Commit documentation and evidence while preserving seat commits.
6. Create or restore the public GitHub repository and push the intact history. If the remote is missing, use `git remote add origin <public-repo-url>` and `git push -u origin main`. Clone into a fresh directory and rerun offline and isolated checks. Follow each RUN.md and verify the app.
7. Complete the PDF and video in `submission-assets` using actual judged results and genuine BAND footage. PDF under 50 MB, video under 5 minutes. Publish accessible video and submit title, summary, description, repository, PDF and video in the Starfield form. Verify the receipt before the organizer-extended deadline of 10:00 PM IST on 22 December 2026 (confirm in the live event portal). Check the live form for required fields. Contact support@starfieldlabs.ai before deadline if blocked.



## Reproduce the submission assets

Clone the official kickoff repository https://github.com/band-ai/starfield-buildathon-2026.git and check out eaa253c6a54a2c5bb65bc094519f5508f76f1979. The handover branch includes provisional presentation and narrated video assets under submission-assets. Install Python reportlab, FFmpeg and Poppler (pdftoppm) to regenerate using deck.py and build-narrated.py. Add actual Stage 2 application footage before finalizing. The folder also includes isolated Stage 1 validation evidence. 


