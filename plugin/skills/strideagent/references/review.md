# The second look: audit.json and review.json

A second look finds what the first one got wrong. Work in the small batches that `review` prints, read only what a
batch needs, and save after each batch. If your tool can start a fresh session or helper, use one for this, because
it does not know the reasons of the first look. Copy each `code` as it is printed. A later change of the answer, the
threat, or a file that it cites makes the code wrong, and it needs a new look: replace the old record.

## Answers: audit.json
Every answer is accepted. The audit says how far the code and documents support it. Ask nobody to change an answer.

- `supported`: the cited lines, or others that you found, show it. `partly supported`: only a part of it.
- `contradicted`: code or config shows something else. Say what in `note`. The code counts, not the answer: look
  again at the results that relied on it.
- `no evidence`: nothing shows it. It stays what the user said. This is no fault.
- `note` says in one sentence what you saw. Never copy a secret into it.

## Threats: review.json
Merge first across all parts. Only Critical and High threats at their merged report level need a second look.
For each, search for the control that stops it. Record where you looked and what you found in `checks`:

- `control`: is there a control on the way that the first look missed (gateway, middleware, base class, database)?
- `reachable`: can the attacker reach this code, with the login that the threat names?
- `settings`: do the shipped settings switch it on? Look at defaults and at the deployment files.
- `data`: is the data that is read or changed really what the threat says?

Then give one `verdict`:

- `lower`: the control limits harm. Give the corrected `base_vector` for each place separately and explain why.
- `keep`: you looked at all four, and the threat still stands.
- `drop`: something disproves it. Cite the lines in `evidence` and say why in `reason`. That it is unlikely, or
  minor, disproves nothing. Use the second code, the one to drop it. After any change of the code or documents, a
  dropped threat needs a new look.
- `question`: it depends on a fact that you cannot see. Say in `reason` what the team should check.
- `hardening`: the case needs another failure first. Explain that prerequisite.

## Repeats of a threat
`review` prints the repeats of a threat below it. Look at each of these places too: another route can have a control
or setting of its own. Where the same verdict holds, add the repeat to `covers`, with its group, key, and code. Where it
does not, give it a record of its own. If you drop the main threat, each repeat needs its own record, and one that
stands becomes a threat of its own.

## The same fix twice
`review` names threats that may need the same fix. If the cause matches and one change by one team closes both, add `same_fix_as` with
the group and key of the main threat: the one with the higher score, and never a repeat itself. The report shows them
as one. Two problems on the same API with different fixes stay two threats. Apply this test across parts too.
