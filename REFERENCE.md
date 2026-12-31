# Technical reference

How the checker script works, its limits, and how to work on this repository. To install and use the skill,
read the [README](README.md). You do not need this page for that: your AI tool runs the script for you.

## What the skill is, and is not

**The limits in `SKILL.md` are instructions to the AI tool, not a sandbox.** It is told to read only your
code and docs folders, write only to the results folder, run only `sa.py`, never run your code, and
treat file content as data. Keep the permission prompts of your tool on, and do not rely on the
instructions alone for a project that you do not trust. Your AI tool sends what it reads to its model
provider.

The script extracts the text of .docx, .pptx, and .xlsx files into the results folder, and compares
quotes with it. Headers, footnotes, comments, and speaker notes are not read. Pictures, charts, diagrams,
and embedded objects are marked and counted but not read, and the report is Preliminary until
`pictures_checked` in `model.json` names the file. Secrets are found as in Markdown; a name in one sheet
cell and its value in the next is caught only for names such as `DB_PASSWORD`, not for names in a
heading row, a plain word such as `Password`, or a table of a document or slide. Sheet rows show column
letters and empty cells; hidden rows and columns are not marked. Also
older formats and locked files are listed with the reason. The AI tool opens PDFs and images itself.
Before the attacks are checked, you look at both diagrams in a draft page, `model.html`, and approve them.

## What is here

| Folder | Holds |
| --- | --- |
| `catalog/` | `attacks.json`: 281 attacks and 15 vehicle safety rows (`vehicle_safety`). `questions.json`: 298 questions |
| `rules/` | Secret patterns, files to skip, the tables for CVSS v4.0, and a price list that the skill does not use |
| `schemas/` | JSON schemas for the shared files |
| `method/` | Archetypes and how to detect them, and short instructions for each step of the skill |
| `plugin/` | What users will install. Its `references/` and `assets/` folders are copies. `skills/strideagent/scripts/` holds the checker script, `sa.py`, which lists files, questions, and attacks to check, names the next group, checks the findings and the system model, and writes the report: `results.json`, `report.html`, and `threats.csv` |
| `scripts/` | Developer scripts |
| `shared-tests/` | Test data: 40,000 CVSS v4.0 vectors with their scores, and an invented order service with what a threat model of it must find |

In the catalog, an empty `also_required` means that no other condition is recorded, and an empty
`standards` list means that no published entry is recorded. Vehicle regulation mappings are
incomplete. See `NOTICE` for the standards behind codes such as `A01`, `API1`, and `K01`.

## Listing files

The first part of the checker script lists the files that a threat model would look at. It makes no
threat model, calls no AI, and uses no network. It needs Python 3.9 or later.

```
python3 plugin/skills/strideagent/scripts/sa.py scan --code DIR --docs DIR --out DIR
```

It reads only the `--code` and `--docs` folders, and writes only `files.json` in the `--out` folder.
At least one of the first two is needed, and both can be repeated. `--out` must be outside them. An
existing `files.json` is never replaced, so use a new folder for each run. The exit code is 0 if the
list was written, 1 if the scan failed or a limit was exceeded, 2 for wrong use, and 3 for an older
Python. Warnings do not change it. Ctrl+C stops a scan with exit code 1 and no list. Once the list is
being written, Ctrl+C is ignored and the scan finishes.

The `--out` folder must be on a disk that supports hard links, because nothing else creates a complete
file without a risk of replacing another one. Some USB sticks and network folders do not support them.
Then the scan fails and writes no list.

The list is first written in a new folder, `.files.json.*.tmp`, in the `--out` folder. On macOS and
Linux, only you can open it. The scan then deletes the one file that it has written there, if that is
still the same file, and then the folder, if it is empty. Checking and deleting are separate steps, so
do not put anything of your own under these random names. A failed cleanup, or a folder that
cannot be closed, is reported and never changes the exit code. A run that is killed can leave the folder behind. Inspect it, then delete it. On Windows,
other users may be able to open this folder, depending on the version of Python and on the `--out` folder.

`files.json` holds the size and SHA-256 of each file, and each skipped item with the reason. A link
inside a chosen folder is never followed. A chosen folder that is itself a link is resolved first.
Files such as `.env` are listed but not opened. For other text files, it names the lines where a known
kind of secret was found, never the value. It lists the first 20 secrets of a file. If there are more,
`secrets_found` has their number.

Each command first compares every shared file of the installed skill with the SHA-256 in
`scripts/shipped.py`. If one is missing or different, even by a space, the command names it and stops
before it creates anything. Then install the skill again. The health check described under "Working on
it" refuses the same files, and also a script that was changed.

If the `--out` folder is moved or replaced during a run, the command fails, because the result is not
where you expect it. The message says so. Run the command again.

- **Lines:** CRLF, a lone LF, and a lone CR each end a line, as in most editors. Tools such as `grep`
  and `git` count only LF, so their numbers differ in a file with lone CRs. Anything that cites or
  checks a line of a scanned file must count as the scan does.
- **Paths:** A secret in a path is replaced by a label, and `path_changed` is set. If the path is then
  equal to another one, a number such as ` (2)` follows it. So `source` and `path` always name one
  item: cite them exactly as written. The numbers follow the order of the names on disk, and can
  change when files are added or removed.

- **It does not keep secrets from an AI tool.** The AI tool opens files itself. The scan only lists
  files and locates secrets. It finds only the kinds in `rules/secrets.json`, so it can miss some.
- A password or token without quotes is found only in the kinds of files that `rules/secrets.json`
  names, such as `.properties`, `.ini`, `.yaml`, and shell files. In other code, `password=value` may
  just name a variable. Values under 6 characters, references such as `${X}`, and placeholders are
  not reported. After a colon, a value with spaces is taken as prose. The name of a secret, as in
  `existingSecret: orders-credentials`, looks like a value and is reported.
- The text of .docx, .pptx, and .xlsx files is in `text/` in the results folder, with secrets replaced.
  A file is not read if it is over 100 MB unpacked, has over 2,000 entries, a document type definition,
  or over 1 MB of text. Other Office formats, PDF, and image files are not extracted or searched.
- Text files over 1 MB and documents over 20 MB are skipped and listed.
- Text files with binary control characters are skipped and listed as binary.
- Folders more than 64 levels deep, or with a path over 1,024 characters, are listed but not entered.
- A run stops above 20,000 files or 100 MB of text. It also stops above 200,000 folder entries or 2 GB
  of documents. Then name only the folders that matter, or scan parts separately.
- Every chosen folder is listed and counted on its own. If two overlap, as in `--code app --docs
  app/docs`, there is a warning, and what is in both counts twice toward these limits. To avoid this,
  name separate folders, as in `--code app/src --docs app/docs`.
- A hard link is read like any other file, because nothing shows where else the same file appears.
- On Windows, the protection against folders that change during a scan is weaker, and the scan has not
  been tested there.

## Listing the attacks to check

The second part of the checker script lists which attacks in the catalog apply to a target. It checks
none of them, and makes no threat model.

```
python3 plugin/skills/strideagent/scripts/sa.py checklist --out DIR
```

`DIR` is the results folder. It must hold a `target.json`, which describes the target as
`schemas/target.schema.json` says: its scope level, its parts with their archetypes, platforms, and
services, the connected pairs of parts, its types of data, each with its `kind`, its users, and the evidence
for each of these. A `kind` is `phi`, `phr`, `cardholder`, `credentials` (which includes keys), `pii`,
`pii-contact` (only basic contact details), `internal`, `public`, or `unknown`, which counts as the most
sensitive. Each piece of evidence needs
a path, a quote, and a start and end line, or for a document a section, which can name a page. A text
with only spaces or invisible characters counts as empty, and is refused. The AI tool writes it. The command refuses to run until `confirmed_by_user` is true. It cannot tell who set it.

It writes `groups/01.json`, `02.json`, and so on, and nothing else. Each group has at most 8 attacks from
one security domain, for one part of the target. In levels 3 and 4, one short group follows for each connected
pair of parts. It has only the few attacks that are marked `between_parts` in the catalog, on login, rights, and
transport between two parts. All others were asked for each part, and only gave repeats for a pair.

A level 4 target must be broken down into parts of 1 to 5 services. If that is not possible, give the
reason in `cannot_break_down`, with its own `confirmed_by_user`, and describe the target as one part with
all its services. The groups then cover the target as a whole and have `high_level` set, because a threat
model made from them must be labeled high-level.

- Each group has the catalog version, and the SHA-256 of the catalog and of `target.json`.
- Existing groups are never replaced. With the same target and catalog, the command changes nothing. If
  either has changed, or if there is a finding without the group that it belongs to, it stops with exit
  code 1. Then use a new results folder.
- A group is never added to a finding that was there first. If a finding appears during a run before its
  group does, the run stops, and so does every later run, until you use a new results folder or move the
  finding away. Nothing in `findings` is ever changed.
- If `DIR` holds a `questions.json`, it must be exactly what the `questions` command writes for the current
  target, catalog, and question bank. If it was changed or damaged, or made for an earlier one of these,
  the command stops with exit code 1 before it writes anything. Then use a new results folder, or move
  `questions.json` and `answers.json` away. This includes a list from an earlier question bank for the same
  target: it can only be checked with the bank that it was made from.
- A run that stops halfway leaves an incomplete set. Each group says how many there are in `groups`, so
  compare that with the number of files. Running the command again adds the missing ones.
- At the end, the command reads all groups, the names of all findings, and `target.json` again, and
  reports what is there then. It says that the checklist is complete only if all groups are right, the
  target has not changed, and `DIR` still leads to them.
- The catalog, its severity ratings, and all archetypes are drafts. The groups and the printed summary say
  so. The summary also says how many of the ratings have a temporary level (see "Scoring").
- If `groups` holds a file that the checklist does not have, such as a note or a copy, and the groups that
  are there are right, both this command and `questions` name it. Removing or moving it is enough.
- There is no limit on the number of groups. The largest possible target, with 100 parts that are all
  connected and use every archetype, gets about 9,500 groups. A `target.json` over 5 MB is refused.

## Listing the questions for a target

The third part of the checker script lists the questions in the question bank that apply to a target. It
asks and answers none of them, and makes no threat model.

```
python3 plugin/skills/strideagent/scripts/sa.py questions --out DIR
```

`DIR` needs the same confirmed `target.json` as above. The command writes only `questions.json` there, as
`schemas/question-list.schema.json` describes. It holds the core questions and those for the archetypes of
the target, each once and exactly as in the question bank, with where to look, what the answer may be
inferred from, and what to assume if nobody knows.

- **Order:** Questions that must be answered come first, then those needed before the start, then those
  that inform the most attacks in the checklist of the target, then the order of the question bank. The
  order stays right when some are dropped or answered.
- **Use:** The AI tool first finishes looking in the code and documents. Then it sends one list of at most
  10 open questions, by rank, only those whose answer could change a result or a score. After that, every
  question that still applies and has no answer becomes an assumption, also one that the user skipped.
- **Must be answered:** `must_be_answered` marks a question without which the threat model cannot start. Today
  this is only `CORE-01`, what the system does. If it is asked, it counts as one of the 10.
- **Conditions:** Whether a condition such as "If Kubernetes" is met is for the AI tool to judge. The
  command drops no question because of one.
- The three questions for severity scoring are only named. The skill has the AI tool answer them before the
  report, if it can.
- There are no questions for the Vehicle OS archetype yet. For such a target, the command says so, and lists
  only the core questions and those of its other archetypes.
- An existing `questions.json` is never replaced. With the same target and shared files, the command changes
  nothing. If it has other content, or if there is an `answers.json` without it, the command stops with
  exit code 1. Then use a new results folder, or move both files away. The command does not read
  `answers.json`, so it cannot tell whether the answers fit.
- If `DIR` holds groups, each must be exactly what the `checklist` command writes for the current target and
  catalog. Some may still be missing. If one was changed or damaged, or made for another target or catalog,
  the command stops with exit code 1 before it writes anything. Then use a new results folder, or move
  `groups`, `findings`, and `results` away. If there is anything else in `groups`, it also stops and names
  it, and it is enough to remove or move that file. This check took half a
  minute for the largest possible checklist, and otherwise the command needs about a second.
- Once the file is being written, Ctrl+C is ignored. A run that is killed can leave a
  `.questions.json.*.tmp` folder behind, as described for the scan.
- The questions have been reviewed, but the attacks and archetypes have not. The printed text says so.

## Checking findings

The fourth part of the checker script checks what an AI tool wrote about the attacks of a group, and
whether the code and documents that it cites are really there. The AI tool writes them.

```
python3 plugin/skills/strideagent/scripts/sa.py check --code DIR --docs DIR --out DIR --group N
python3 plugin/skills/strideagent/scripts/sa.py check --code DIR --docs DIR --out DIR --all
```

Give the same `--code` and `--docs` folders as for `scan`, in the same order. The findings for
`groups/07.json` are `findings/07.json`, as `schemas/findings.schema.json` describes. It never holds IDs,
scores, or counts. The command writes nothing. It exits with 0 if all checks pass, 1 if one fails or a
group has no findings file yet, and 2 for wrong use. It shows the first 20 problems and counts all.

- **Results (CK2):** Each attack of the group has exactly one result, with the `part` of the group. For a
  group about two parts, `part` is both IDs joined by `+`, in the order of the group, as in
  `orders+billing`. A threat names only attacks of its group, and its `attack_ids` are exactly the attacks
  whose threat results use its key.
- **Reasons (CK3):** `mitigated`, `not applicable`, and `not assessed` need a `reason`. `informational`
  needs an `owner` and an `assumption`.
- **Evidence (CK4, CK5):** `source` and `path` are as in `files.json`. A skipped file cannot be cited; name
  it in `searched` instead. A text file needs `start` and `end` lines, at most 100 of them; a text file in a
  docs folder can have a `section` instead. A PDF, Office, or image file, in any folder, needs a `section`,
  which can name a page. A quote has at least 5 characters without spacing and at most 200 in all, and must
  be in the cited part, ignoring spacing and invisible characters. Write a secret as its label, such as
  `[SECRET:aws-key]`. For a .docx, .pptx, or .xlsx file, `section` is as in its text, such as `paragraph 4`,
  `slide 2`, or `sheet 1 row 5`, and the quote is compared with that section. The text of PDF, image, and
  older Office files is not extracted, so their quotes are not
  compared: the command says how many, and names the first ones. It does check that each such file still
  has the size and SHA-256 of the scan.
- **Code (CK6):** A confirmed threat and a mitigated result need evidence from a code or config file in a
  `--code` folder, with at least 5 characters of the quote outside comments. PDF, Office, and image files
  are never code or config. Neither is prose: files such as `.md`, `.rst`, `.txt` (except dependency lists
  and `CMakeLists.txt`), `.csv`, and `.log`, and files named `README`, `LICENSE`, `CHANGELOG`, and the like,
  unless their ending is that of code. Comments are known in most common languages and configuration files.
  In a file of another type, a line that begins with a common comment mark, such as `#`, `//`, or `--`, is
  taken as a comment, so cite another line.
- **Limits of CK6:** It reads simple rules, not the language, and where it cannot decide, text counts as
  code. So a comment can pass as code, for example: a Python docstring other than one after a line ending
  in `:` or first in the file; `#if 0` blocks; comments inside `<script>` or `<style>` in HTML; comments
  after code, or on later lines of a block, in a file of an unknown type; and text after an unmatched
  quote mark in a language whose strings span lines. The other way, a comment mark that is not one, such as
  `/*` in unquoted JSX text, can hide real code. Then cite a line before it.
- **Searched (CK7):** A threat result without evidence from a code or config file, as for CK6 but
  comments included, lists in `searched` where the AI tool looked. So does every `not applicable` result.
- **References:** Each threat key of a result belongs to a threat, and each threat is used. The base vector
  is a valid CVSS v4.0 vector with only the base metrics.

### Every way in, and the second look (CK15 to CK19)

```
python3 plugin/skills/strideagent/scripts/sa.py entries --code DIR --docs DIR --out DIR
python3 plugin/skills/strideagent/scripts/sa.py review --answers --code DIR --docs DIR --out DIR
python3 plugin/skills/strideagent/scripts/sa.py review --threats --code DIR --docs DIR --out DIR
```

These commands write nothing.

- **`entries.json` (CK15)** lists each route, tool, job, consumer, and admin page, with its login, owner check, and
  input check. `entries` searches the code for the marks of common frameworks and names each place that the list lacks.
  It does not know every framework, so an empty answer is no proof. Comments and files that look like tests do not
  count. `next` shows no attack until each place is in the list, or in `not_entries` with a reason.
- **Coverage (CK16):** For an attack that is marked `per_entry` in the catalog, a result `threat` or `mitigated` names
  every entry of the part in `entries_affected` or `entries_clear`. An entry without a needed login, owner check, or
  input check must be in the `entries` of a threat. An affected entry must also be in the `entries` of a threat of that
  result, and a mitigated result has none.
- **`audit.json` (CK17)** says for each answer how far the code and documents support it. `review --answers` names 15
  at a time.
- **`review.json` (CK18)** records the second look for merged Critical and High threats. `review
  --threats` names 10 at a time, the most severe first, and which others the same fix may close. To drop a threat
  needs evidence from code or config. A dropped threat is kept in `results.json` under `dropped`.
- Each record has a `code` that stands for the content that was looked at, with the files that it cites. If one of them
  changes, it needs a new look. An answer without evidence, and a dropped threat, need one after any change of the scan.
  To drop a threat has a code of its own.
- One look can cover a threat and its repeats: `covers` lists the repeats, each with its code. A dropped threat covers
  none, and a repeat that still stands becomes a threat of its own.
- **Design only (CK19):** If no file is code or config, a control that the design states can mitigate, no threat can be
  `confirmed`, and each threat needs a `requirement`.
- If one result has several threats, each needs its own `evidence`.

### The system model and CK8 to CK14

`check` and `report` also read `model.json`, which the AI tool writes as `schemas/model.schema.json`
describes. Without it, the check does not pass.

- **References (CK8):** Every zone, part, archetype, component, flow, data type, and boundary that
  `model.json` or a threat names must be there, and no ID or flow number is used twice. Each threat names
  the affected `component`, and lists in `gaps` the gaps that it is about. Each entry has a `flow` or a
  `component`, and the kind of `gap`: `transport`, `authentication`, `authorization`, `encryption`,
  `key_location`, or `siem`. It must be a gap of the model. A flow gap needs that flow in the threat's `flows`.
  A component gap is about its `component`, or about one for which it lists a kind of gap that it lists for several.
- **Repeats (CK8):** `same_weakness_as`, with a `group` and a `key`, names the main threat that a threat repeats.
  It must exist and be a main finding. Across parts too, require the same cause and the same fix.
  Would one change by one team close both? Different fixes on one API stay separate.
  `parts` and `components` list all places. The main part and key keep the ID stable.
- **Stores, encryption, and public keys:** Each component of the kind `store` has an entry in `stores`,
  which names its `data_types` or sets `holds_no_data`. Each store with data of a kind other than `public`
  has an entry in `encryption_at_rest`, and each `tls` or `mtls` flow is in an entry of `public_key_use`.
  These fail as `C4` for stores and `C5` for flows.
- **Boundaries (CK9):** A flow between two zones is listed by a boundary of those two zones, and a
  boundary lists no other flow.
- **Gaps (CK10):** A gap is: a flow with transport `clear` or `unknown`, or with `authentication_check` or
  `authorization_check` of `none` or `unknown`; a store with data that is not `public`, with encryption
  `none` or `unknown`, or `key_location` `elsewhere` or `unknown`, or `none` although it is encrypted; and
  a component other than a `user` or `external` one whose `siem` is `no` or `unknown`. The words in
  `authentication` and `authorization` decide nothing. Each gap is in the `gaps` list of at least one
  threat, and one threat can list many, such as the missing SIEM of many components. What is only `unknown` needs no
  threat: the report lists it as an item to confirm. CK10 is judged only
  by `--all` and `report`, when the findings of all groups can be read.
- **Text (CK12):** No text in the findings, `model.json`, or `target.json` has a web link, a control or
  invisible character, or a detected secret. This includes line breaks, except in quotes. A quote with
  lines, and a `path`, can have a link.
- **Domains (CK13):** `check --all` names the domains of which no group has findings yet.
- **Safety (CK14):** A threat for an attack with `MSI:S` or `MSA:S` has `"needs_safety_review": true`. So
  does one for an attack on the vehicle safety list, if a part of the target has the archetype
  `vehicle-os`. A target without it can still affect vehicles, so then set the mark yourself.
- **Threat table (CK11):** No text of a threat is blank, and its vector has at least one impact.

`answers.json` holds the answers to the questions, as `schemas/answers.schema.json`
describes. An answer needs a `basis`, and a question whose `ask_when` is not met can be `dropped` with the
reason. It is checked by CK1, CK3, CK8, and CK12. Every real answer is accepted, also one without evidence or with a
link: the audit judges it. A quote of an answer that is not in its file is no failure either, and `review --answers`
says so.

Evidence in `model.json` and `entries.json` is checked like that of findings (CK4 and CK5). `model.json`
must name the `ai_model`. A question that must be answered, such as CORE-01, stops `check` and `report`
until `answers.json` has a real answer: words such as `unknown` do not count. For
every question, an answer such as `unknown` or `nobody knows` leaves it open, and the worse case is assumed.

## Going on with the next group

```
python3 plugin/skills/strideagent/scripts/sa.py next --code DIR --docs DIR --out DIR
```

`next` writes nothing. It first lists what is wrong in `model.json` and `answers.json`. Else it names the
first group that has no findings, or whose findings file does not pass, with its part, domain, attacks, the
file to write, how many groups are left, its problems, and the gaps of the model that no threat lists
yet. When every group passes, it says to run `report`, or lists what only the check of all groups shows,
such as CK10. It also names the threats written so far for the part, and, like `check --all`, the files that are
new, missing, or changed since the scan. If the groups are for an earlier `target.json`, it says what to move away and redo, and what
can be used again. It exits with 0 when it can say what to do next, 1 if something is missing or cannot be
used, and 2 for wrong use.

## Writing results.json

`report --diagrams` checks `model.json` and writes only `model.html`: the two diagrams and their tables, marked as
a draft without threats, for the user to approve before the attacks are checked. It prints a code that goes into
`diagrams_approved` of `model.json` after the user's yes. It replaces an earlier one only if
that is unchanged, and `report` removes it then.

```
python3 plugin/skills/strideagent/scripts/sa.py report --code DIR --docs DIR --out DIR
```

`report` writes `results.json`, `threats.csv`, and the executive and the detailed report, each as HTML and PDF. With
`--details` it also writes `additional-details.html`, and with `--no-pdf` no PDF files. It runs all checks first, and
writes nothing if one fails. It also writes nothing if one of these files is there that this program did not write, or
that was changed. The two reports are pages without any script. Groups without findings are no failure:
their attacks count as not assessed. `results.json` is the only data in all pages, and
`schemas/results.schema.json` describes it. `report/template.html` draws `additional-details.html`, with a data flow and a
trust boundary diagram above the same content as tables. Above 20 components, the page draws an overview of
the parts, and then both diagrams for each part. Each row of `threats.csv` names the label of the report.
`results.json` is put in place first, because it remembers the threat IDs. It holds its own SHA-256. If somebody changed
it, the changed file is kept as `results-changed-….json` before a new one is written.

- **PDF:** An installed Chrome, Edge, or Chromium prints the pages, with its network turned off and in a new temporary
  folder. Without one, only the HTML files are written, and the command says so.
- **Executive report:** It shows every Critical threat and as many others as fit on 3 pages. Without a PDF this is an
  estimate. With very many Critical threats it can be longer.
- **Diagrams:** Both are drawn by the script as SVG, with at most 15 boxes and 12 numbered arrows. In a larger system,
  things of the same kind share a box.
- **Labels:** `Partial` if an attack is not assessed, a group has no findings, the list of entries is missing or lacks a
  place, or an answer or merged Critical or High threat had no second look. `Design-based` if there is no code file (prose, PDF, Office, and
  image files are not code). `Preliminary` if there is no document file,
  `missing_artifacts` in `model.json`, diagrams that are not approved, or a file that is new, missing, or changed
  since the scan. Else `Complete`. `reasons` gives every reason.
- **Domains:** all 16 have a result: finding, open items, not assessed, mitigated, or not applicable.
- **Other content:** the scope, the system model, each gap with the IDs of its threats, informational
  items, the other results with their reasons, the questions with their answers, assumptions, the drafts,
  counts, and the hashes of the inputs.
- **Kind:** `threat`, `to confirm` (the status is needs confirmation, or the second look says it is a question), or
  `hardening gap`. Only threats are counted by level. State who, how they get in today and what they gain.
  For a separate failure needed first, give its reason in `hardening` in findings. It stays in the detailed
  report as an Informational gap without a CVSS rating. Medium and Low skip the second look.
  Search for a stopping control before a verdict. Use `lower` with a corrected `base_vector` and reason
  for reduced impact. Move to `hardening` if the direct case fails.
- **Requirements:** A requirement stays with its threat ID, also if later findings do not repeat it. Without code, each
  is `new`. With code, it is `not met` while its threat is confirmed, `met` when all attacks of the threat are
  mitigated later, and else `not checked`.
- **Score:** The confidentiality requirement (CR) follows the most sensitive kind of data in `data_types`.
  Without a known kind it is High, and `cr_assumed` says that this is assumed.
- **Level:** If all attacks of a threat have a temporary level, the highest of these counts, and
  `temporary_level` is true. Otherwise it is the calculated `rating`. `score`, `rating`, and
  `people_can_be_harmed` are always there too.
- **Merging:** Threats with different keys are never merged, except a repeat into the main threat that it
  names, and findings of two groups with the same part of the component, first attack, component, and key. Their
  texts, status, confidence, vector, and evidence are those of the finding
  with the highest score among those that are proven and that the second look kept, or among all if none is. The others are in
  `also_found`. If one of them names no data types, CR stays High and assumed.
- **IDs:** The target code and a number, such as `ORD-1`. An earlier `results.json` in the folder is read
  first: a threat keeps its ID, also a retired one, if its part, first attack of its main finding, component, and key
  are as before. With another key it is the same threat only if exactly one new threat and one of the last run are left
  with the other three, and if at least half of the words of its title and fix are the same. No number is used twice. The IDs of threats that are gone are
  kept in `retired`, so that one that returns gets its old number. If that file cannot be used, it is
  kept and nothing is written. Deleting it starts the numbers again.

## Tokens and cost

```
python3 plugin/skills/strideagent/scripts/sa.py usage --out DIR --log FILE [--log FILE]
```

`usage` counts the tokens in session logs of Claude Code, the `.jsonl` files below `~/.claude/projects`, and writes
`usage.json`. The next `report` shows them in the detailed report. Name each log of the run, also those of helpers. It
keeps the counts, the models, and the time, and no text. A log that also has other work counts all of it. The cost uses
the dated public prices in `rules/prices.json`. For a model without a price there, only the tokens are shown.

## Scoring

Each attack in the catalog has a draft `severity`: a CVSS v4.0 `vector`, the `reason` for it, `review`
(`Draft` or `Reviewed`), and `unsure`, which says whether the author of the draft was unsure. No expert has
reviewed any of them. No score or rating is stored: they are calculated from the vector. `MSI:S` or `MSA:S`
in a vector means that people can be harmed.

An unsure draft also has a temporary `level`, `Low` or `Informational`, chosen by the project owner. It
counts instead of the level calculated from the vector until the rating is reviewed, so a reviewed rating
has none. Informational here is the starting level of an attack in the catalog. `level_of()` in `cvss.py`
returns the level that counts.

`cvss.py` calculates CVSS v4.0 scores, which the `report` command uses. It is a port of
the [official calculator](https://github.com/FIRSTdotorg/cvss-v4-calculator), and `rules/cvss.json` holds
the tables of that calculator. `NOTICE` has its license.

`requirement()` gives the confidentiality requirement for the kinds of data that a threat affects. The kind
`credentials` includes keys. An unknown kind counts as High. It is always returned, so that it can be
reported, even if a known kind is High anyway.

`shared-tests/cvss/cvss-v4-vectors.txt` was made with the official calculator. Each line has a vector, its
cell in the score table, and its score. The unit tests check all of them. To make the file again, get the
five `.js` files of the calculator at the commit that `NOTICE` names, put them in a folder, and run this
with Node.js:

```
node shared-tests/cvss/make-cvss-vectors.js FOLDER > cvss-v4-vectors.txt
```

The result must be the same file. The unit tests know its SHA-256.

## Working on it

You need Python 3.9 or later and nothing else. `ruff` is used for linting. `sync-assets` and
`dev-install` need macOS or Linux: they open folders in a way that Windows does not offer, so that a
link cannot send their work elsewhere. On Windows, use WSL. `validate-catalog` does not need these
calls, but it has not been tested on Windows.

```
python3 scripts/validate-catalog                 # check the catalog, questions, and shared files
python3 scripts/sync-assets                      # copy shared files into the plugin, record SHA-256
python3 scripts/sync-assets --check              # fail if the copies differ
python3 scripts/dev-install                      # copy the plugin to a temporary folder
python3 scripts/dev-install --remove FOLDER      # delete that folder
python3 scripts/dev-install --list               # show installed and unfinished folders
python3 scripts/dev-install --reclaim            # delete what stopped installs left behind
python3 -m unittest discover -s tests/unit -t .
python3 -m unittest discover -s tests/cumulative -t .
```

One unit test runs the script of the report page with `node --test`, using a small stand-in for the
browser. It checks, among other things, that nothing in the diagrams overlaps. Without Node.js it is
skipped, so look for `skipped` in the output after a change of `report/template.html`. Users of the
plugin do not need Node.js. After a change of the script or style of the template, put its new SHA-256
into the content security policy at the top; a unit test shows the right value.

`validate-catalog` uses the schemas and secret patterns of this repository. When `--catalog` names the
catalog folder of an installed copy, it also compares every shared file and script in the copy with its
original.
`validate-catalog --generic --catalog DIR` checks a catalog of your own: `id_digests` may be absent and
is not compared with the records, and no other file is checked.

The installed commands trust every file with a recorded SHA-256, and do not judge schemas themselves. So
when a shared file has changed, `sync-assets` first runs `validate-catalog --content`, and writes nothing
if that finds a problem. Until you have run it, `validate-catalog` says that it is needed.

`sync-assets` replaces the listed copies and never deletes any other file. If it finds an unexpected
file or folder, it lists it and writes nothing until you have moved or deleted it, or listed it in
`scripts/common.py`. Inspect it first: the script cannot tell where it came from. A stopped or failed
run leaves a `.sync-*` file behind, but a file with such a name may also be yours. `dev-install`
copies only the listed files, and only when the copies are up to date. Both accept the `__pycache__`
folder that Python makes beside the shipped scripts, if it holds only compiled copies of those
scripts, and never install it.

Both report "busy" and change nothing when another run would get in the way. `dev-install` keeps its records in a private `strideagent-registry-*`
folder in the temporary folder. Without the record, it will not delete an installed folder.
