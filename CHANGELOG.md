# Changes

## 0.2.0 (2026-12-30), early preview

The attack catalog and the severity ratings are still drafts that no security expert has finished reviewing.

**Finding threats**
- Every way into the system is listed and checked, with its login, ownership, and input checks.
- Empty, default, negative, and wildcard values are tried.
- Answers that the AI reads from your files are audited.
- Critical and High threats get a second look that tries to disprove them.
- A full threat model can be made from requirements and design alone.

**A shorter list**
- Repeats are merged across parts of the system when one fix closes them.
- Missing good practice is listed as a hardening gap, without a Critical or High rating.

**Reports**
- An executive report and a detailed report, in HTML and PDF, with diagrams.
- The new `usage` command adds tokens and cost to the detailed report.

**Listing**
- New home page text, with what the skill runs, reads, and sends.

**Known limits**
- The merging and second-look rules have not yet been tried in a complete new run.
- Detailed reports can be long for systems with many findings.
- Tried in Claude Code only, on macOS.

## 0.1.0

First public version.
