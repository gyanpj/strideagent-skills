# Testing StrideAgent

Thank you for trying it. This is an early preview: expect wrong and missed threats.

## Try it

1. Install version 0.2.0 as described in [README.md](README.md#install). If you installed an earlier version,
   [update it](README.md#update-or-remove).
2. Pick one service, or up to five, whose code you know and are allowed to send to your AI provider.
3. Ask: "Make a STRIDE threat model of this service with StrideAgent."
4. A run can take more than half an hour and use much of your AI plan's allowance. You can stop and go on later.

## Try it with Codex

We have only checked that Codex finds the skill. **No complete threat model has been run in Codex**, so your run is
the first test.

1. Install the skill for Codex:

   ```bash
   git clone https://github.com/gyanpj/strideagent-skills.git
   mkdir -p ~/.agents/skills
   cp -R strideagent-skills/plugin/skills/strideagent ~/.agents/skills/
   ```

   To update, run `git pull` in the cloned folder, delete `~/.agents/skills/strideagent`, and copy it again.

2. Make a results folder outside your code, and start Codex in the folder of your service. The second line lets
   Codex write the results there:

   ```bash
   mkdir -p ~/strideagent-results/my-service
   codex --add-dir ~/strideagent-results/my-service
   ```

3. Ask: "Which skills do you have for threat modeling?" The answer should name `strideagent`.
4. Ask: "Make a STRIDE threat model of this service with StrideAgent. Put the results in
   `~/strideagent-results/my-service`."

**What may differ from Claude Code**

- In the Codex sandbox the PDF files may not be made, because the browser cannot start there. The HTML reports are
  still written. Print them to PDF from your browser.
- The `usage` command reads Claude Code logs only, so the report shows no tokens or cost for a Codex run.
- Also tell us your Codex version and model, and every place where Codex did not follow the steps: did it stop for
  scope, questions, and diagrams, and did it check the groups one by one?

## What helps most

- How many threats did you check, and how many were **wrong**?
- Which threats that you know about did it **miss**?
- Which threats were **repeats** of each other, or were merged although they need different fixes?
- Which **severity** ratings were clearly too high or too low?
- Was the **executive report** understandable to someone who did not run it?
- How long did the run take, which AI model did you use, and what did it cost or use of your plan?

## How to report

Open an [issue](https://github.com/gyanpj/strideagent-skills/issues). **Issues are public.** Describe threats in
general terms, such as "missed a missing ownership check". Never paste a report, code, secrets, or the name of a
customer or company. Do not post weaknesses of a real system.
