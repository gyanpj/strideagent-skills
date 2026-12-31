# StrideAgent

**AI-assisted threat modeling, from design to code.**

Point it at your design documents, your code, or both. StrideAgent finds threats using STRIDE, rates how severe
they are, and suggests fixes, in a short executive report and a detailed one.

It is a skill for AI coding tools. It guides the AI through a fixed catalog of 281 attacks. From requirements and
a design alone, before there is code, it turns each threat into a new requirement.

> **Early preview: a security expert must check every result.** The attack catalog and the severity ratings are
> drafts that no security expert has finished reviewing. The AI can miss threats and can be wrong, and a report is
> no proof that a system is safe.

## What you get

| File | Content |
| --- | --- |
| `Executive_Summary_Threat_Model_Report_<name>_<version>_<date>` | At most 3 pages: the product, what was reviewed, and the threats with severity and fix. HTML and PDF |
| `Detailed_Threat_Model_Report_<name>_<version>_<date>` | Scope, coverage, architecture and data flow diagrams, security at a glance, every threat, what to confirm, and how risk was rated. HTML and PDF |
| `threats.csv` | The same threats, for a spreadsheet |
| `results.json` | The same data, for other programs. It also keeps the threat IDs for the next run |
| `additional-details.html` | Only if you ask for it: evidence, all flows, answers, and every other result |

A script checks what the AI writes. For example, it refuses a quote that is not in the cited file, and an
attack that the AI skipped without saying so.

## What you need

- **An AI coding tool that supports skills.** StrideAgent has been tried in Claude Code only. It should also
  load in other tools that read `SKILL.md` files, but that has not been tested.
- **Python 3.9 or later.** Check with `python3 --version`. There is nothing else to install.
- **Google Chrome, Microsoft Edge, or Chromium** for the PDF files. Without one you get the HTML files, which any
  browser can print to PDF.
- **macOS or Linux.** It was developed on macOS. Linux and Windows have not been tested yet.
- **The code of your service**, and if possible its design documents. It reads text files, Word, PowerPoint,
  Excel, PDF, and images.

## What it runs, reads and sends

| | |
| --- | --- |
| **Reads** | The code and document folders that you name. For the cost section, also the Claude Code session log that the AI names |
| **Writes** | The results folder that you choose |
| **Runs** | Its own Python scripts, which use only the standard library. For the PDF files it starts your installed Chrome, Edge, or Chromium without a window and with network access blocked |
| **Sends** | The scripts send nothing and collect no usage data. Your AI tool sends what it reads to its model provider, as in any session |

It adds no hooks, no MCP server, and nothing that runs in the background. It does not run your code.

## Install

**From Claude's plugin directory:** if you found StrideAgent there, use its Install button, then start a new
session. Otherwise, use one of the ways below.

### Claude Code in the terminal

Type this in a Claude Code session (version 2.1.275 or later):

```
/plugin install strideagent --marketplace gyanpj/strideagent-skills
```

With an older version, use two commands:

```
/plugin marketplace add gyanpj/strideagent-skills
/plugin install strideagent@strideagent
```

Then start a new session.

### Claude desktop app, or without the plugin system

Copy the skill into your personal skills folder. In a terminal on macOS or Linux:

```bash
git clone https://github.com/gyanpj/strideagent-skills.git
mkdir -p ~/.claude/skills
cp -R strideagent-skills/plugin/skills/strideagent ~/.claude/skills/
```

Then open a new session in the Code tab.

### Codex (not tested)

Codex reads skills from `~/.agents/skills`. After `git clone` as above:

```bash
mkdir -p ~/.agents/skills
cp -R strideagent-skills/plugin/skills/strideagent ~/.agents/skills/
```

### Check that it works

Start a new session and ask: "Which skills do you have for threat modeling?" The answer should name
`strideagent`.

## Use

**1. Open a session in the folder of your service, and ask for a threat model.** For example:

> Make a STRIDE threat model of this service with StrideAgent. The design documents are in `~/work/orders-docs`.

If the skill does not start by itself, type `/strideagent:strideagent` if you installed the plugin, or
`/strideagent` if you copied the folder.

**2. Say where the results go.** StrideAgent suggests a folder such as `~/strideagent-results/orders/`. It must
be outside your code and documents.

**3. Answer when it stops.** It stops three times:

| Stop | What you do |
| --- | --- |
| Scope | Confirm or correct what it understood: the parts of the system, the data, and the users |
| Questions | Answer up to 10 questions that the files do not answer. "I don't know" is fine: it then assumes the worse case and says so. Every answer is accepted, and later compared with the code |
| Diagrams | Open the draft page `model.html`, and approve or correct both diagrams |

**4. Let it work.** It goes through all attacks that fit your system, in small groups. A small service has well
over 100 attacks to check, so this takes a while and can use a lot of your AI plan's allowance.

**5. Open the executive report.** The AI tells you where it is and what to look at first. Before that, it takes a
second look at each Critical and High threat and tries to disprove it, to keep false alarms out. Missing good
practice that nobody can use today is listed separately as a hardening gap.

**You can stop at any time.** To go on, open a new session and say: "Go on with the StrideAgent threat model in
`~/strideagent-results/orders/`", and name the code and document folders again.

### What to choose for a first try

Take one service, or a system of up to five services, whose code you know. If an expert has already made a
threat model of it, keep that out of the folders, and compare afterwards.

## Read the report

| Label | Meaning |
| --- | --- |
| Complete | Every attack on the list has a result. It does not mean that every threat was found |
| Partial | Some attacks could not be checked, or the work is not finished |
| Preliminary | Something was missing, such as part of the code or your approval of the diagrams |
| Design-based | There was no code. The threats come from the requirements and the design |

A report can have several labels, and gives the reasons. That is normal when code or deployment files
are missing.

- **Confirmed** means that the code or configuration shows the weakness. **Needs confirmation** means that the AI
  could not prove it, so somebody has to look. These stand under "Items to confirm" and are not counted as threats.
- Severity uses CVSS v4.0. Some ratings are marked as temporary: do not rely on those levels yet.
- When one weakness opens several attacks, the report shows it once and lists the others inside it.

## Before you use it on real code

- **Your AI tool sends what it reads to its model provider.** Use it only on code and documents for which your
  organization allows that.
- **The report describes real weaknesses.** Keep it private, and never commit it to a public repository.
- **The skill tells the AI to only read your files and never run your code, but that is an instruction, not a
  sandbox.** Keep the permission prompts of your tool on, and do not use it on a project that you do not trust.
- **It replaces the secrets that it recognizes** in its own files, but can miss some. Check a report before you
  share it.

## Known limits

- It checks a whole service, not a single change or pull request.
- Headers, footnotes, comments, and speaker notes in Office files are not read. Pictures in them are marked, and
  the AI asks you what they show.
- It stops above 20,000 files or 100 MB of text. Then name only the folders that matter.
- The two diagrams show at most 15 boxes, so a large system is drawn in groups. All parts are in the tables.
- For vehicle software, there are no questions and no safety records. The result is not a vehicle threat analysis.

## If something goes wrong

| Problem | What to do |
| --- | --- |
| The skill is not found | Start a new session. Then check the install folder or, for the plugin, the list in `/plugin` |
| It says that Python is missing or too old | Install Python 3.9 or later, then try again |
| It says that an installed file is damaged or missing | Remove the skill and install it again |
| The code changed during the work | Say so. The AI scans again into a new folder, and keeps your answers and the threat IDs |

## Update or remove

**Plugin**, in a terminal:

```bash
claude plugin marketplace update strideagent
claude plugin update strideagent@strideagent
```

To remove it: `claude plugin uninstall strideagent@strideagent`

**Copied folder:** delete `~/.claude/skills/strideagent`. To update, run `git pull` in the cloned folder, then copy
the skill again.

## Tell us how it went

Testing it for us? [TESTING.md](https://github.com/gyanpj/strideagent-skills/blob/main/TESTING.md) says what to try and what to report.

Open an [issue](https://github.com/gyanpj/strideagent-skills/issues). Most useful are:

- threats that it missed or got wrong, described in general terms
- places where it got stuck, was confusing, or asked the wrong questions
- your AI tool and its version, and your operating system

**Issues are public.** Never paste a report, code, secrets, or the name of a customer into one. For a security
problem in StrideAgent itself, follow [SECURITY.md](https://github.com/gyanpj/strideagent-skills/blob/main/SECURITY.md).

## More

- [CHANGELOG.md](https://github.com/gyanpj/strideagent-skills/blob/main/CHANGELOG.md): what changed in each version
- [REFERENCE.md](https://github.com/gyanpj/strideagent-skills/blob/main/REFERENCE.md): how the checker script works, all limits, and how to work on this repository
- [CONTRIBUTING.md](https://github.com/gyanpj/strideagent-skills/blob/main/CONTRIBUTING.md): rules for changes
- [NOTICE](https://github.com/gyanpj/strideagent-skills/blob/main/NOTICE): the sources behind the catalog and the CVSS calculator

Apache License 2.0. See [LICENSE](https://github.com/gyanpj/strideagent-skills/blob/main/LICENSE).
