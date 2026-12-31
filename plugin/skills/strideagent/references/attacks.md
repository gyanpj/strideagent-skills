# Checking attacks and writing threats

## Each attack
Read its `attack_path`, `what_to_check`, `expected_control`, and `how_verified` in the group file. Search for the
entry point and then for the control. Give one result, and do not skip or reword the attack.

- `threat`: a finding, including a hardening gap. For a threat, name who can act, the way in today
  and what they gain. If a separate failure has to happen first (a poisoned package, stolen key or
  another takeover), set `hardening` on the finding to a sentence explaining why. Keep the evidence,
  gaps and fix. The report lists it under hardening without a threat rating.
- `threat` is not the end of the look: go on after the first hit. For an attack with a list of entries, look at
  each entry, and put it in `entries_affected` or `entries_clear`.
- `mitigated`: you saw the control in code or config, on every path that the attack can take. A document, a
  comment, a name such as `safeQuery`, or a control on another path is not enough.
- `not applicable`: the thing attacked does not exist here. The reason says why, and `searched` says what you looked
  for and where. A missing control is never a reason.
- `informational`: only the part that someone else owns (provider, third party, process), with `owner` and
  `assumption`. Record a local omission in findings. Set `hardening` if another failure is needed.
- `not assessed`: you could not check it. Say why. Honest is better than a guess.

If `also_required` or the attack needs several conditions, check each, and list in `conditions` which are blocked.

## Unusual values
For each entry that takes input, ask what happens with an empty, missing, or null value, zero, a negative or very
large number, a wildcard such as `%` or `*`, a list instead of one value, and the same request twice or at the same
time. Compare like with like: a check of one item does not cover a request for ten. A code or token that is empty on
both sides is equal. Look also at which fields a response gives out, and which fields a request can set.

## Finding a missing control
Follow the request from the entry point to the data. Also look at gateways, middleware, shared libraries, service
mesh, database rules, cloud policies, and deployment files. Put each place you looked in `searched`. A control
that may sit in something you cannot see (another repository, a console) makes the status `needs confirmation`.
If a document promises a control that the code does not have, that is a finding.

## Evidence and status
Cite the few lines that show the fact, in a quote of 5 to 200 characters. Write a space for a line break in it.
`confirmed`: code or config shows the weakness. `needs confirmation`: it depends on something you did not see.
`design-level`: there is no code, only documents. `confidence` says how sure you are, and never lowers the vector.

## The threat
- Look at every flow that crosses a boundary, not only the first that fits.
- `affected`: how many users or records, and which, or that the number is not known.
- Missing monitoring alone is hardening. Explain what cannot be investigated.
- One threat for one cause with one fix. Several attacks, or several entries, that one change closes use the same key,
  and `entries` names all these entries. Two problems on the same entry with different fixes are two threats.
- If one result has several threats, give each threat its own `evidence`, which shows just that weakness.
- What you only do not know is a question, not a threat: `needs confirmation` needs a sign of a weakness.
- **The same weakness in a later group:** same cause and same fix means the same weakness. Still write the threat,
  and add `"same_weakness_as": {"group": 9, "key": "change-no-owner"}` with the group and key that `next` shows.
  The report shows it inside that main threat and counts it once. Name the main threat, not another repeat. A
  different fix means its own threat. Across parts too, ask whether one change by one team closes both.
  Compare earlier groups before review, including those omitted from the short list in `next`.
- `attacker`: a specific user type or way in, such as "Customer with a valid login" or "Anyone on the network
  that reaches the queue", not "attacker" or "hacker".
- `description`: the weakness and where it is. `impact`: what happens then, and which data or action.
- `mitigation`: what this team can change. If a customer or third party must also act, put that in
  `other_party_action`. One STRIDE category; a second threat only if it needs a different fix.
- `gaps`: the gaps of `model.json` that this threat is really about, such as the clear flow that the attacker
  reads. A gap without a fitting threat gets its own threat in a group whose attack fits it (missing monitoring:
  the logging domain). Never attach a gap to an unrelated threat to satisfy the check. A gap is written as
  `{"flow": 3, "gap": "transport"}`, with 3 also in `flows` (or `authentication`, `authorization`), or for a store or monitoring as
  `{"component": "orders-db", "gap": "encryption"}` (or `key_location`, `siem`).
- A gap that is only `unknown` needs no threat. The report lists it as a question for the team.
- `flows`, `boundaries`, `data_types`: all that the threat touches. No data type scores as the most sensitive.
- `notes`: only what the reader must know and no other field says, in at most two short sentences.
- `needs_safety_review`: true if people can be harmed, also indirectly. Then `impact` traces component effect,
  physical behaviour, and harm, apart from the security risk.
- The script accepts only the attacks of the group. Tell the user about other attacks you see, apart from the
  report, and call them candidates that no expert has approved.
