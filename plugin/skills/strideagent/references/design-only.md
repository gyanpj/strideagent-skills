# A threat model without code

This is for a system that has only requirements and a design. The threats become new requirements.

- Scan with `--docs` only. The steps are the same. Cite the section of the document for everything.
- **Say what you do not know.** What the design does not mention is `unknown`, not `none`. Ask the user first for the
  facts that matter most: who logs in and how, who may see which data, what is encrypted, what is logged.
- **Entries:** the planned routes, tools, jobs, and pages.
- **`threat`:** the design leaves out the control that must stop the attack, or describes a weak one. Cite where the
  design describes the action or data. **`mitigated`:** the design states the control for every path. Cite it.
- **`status`:** `design-level` if the design itself shows the weakness, or `needs confirmation` if it only says
  nothing about it. Never `confirmed`.
- **`requirement`:** needed for each threat. Write what the system must do, so that a test can show whether it does:
  "The service must reject a change of an order whose owner is not the caller." Not "Improve authorization". One
  requirement can prevent several threats: then use the same words in each.
- Do not write a threat only because no code exists yet. Name the action, the attacker, and the harm.
- When code exists later, scan it into a new results folder and copy the other files there. The threat IDs stay, and
  the report says which requirements are met.
