# Scope and target.json

- Names (of the system, parts, data types, users) cannot hold / \ : * ? " < > | or start or end with a dot or space.
- `description`: what the product does, in one or two sentences for a manager. `use_cases`: the 3 to 6 most critical
  ones, one short line each. `version`: only if a document, a build file, or the user names it. Leave it out if not.
- Read every document before the code, and every document before you ask anything.
- Also weigh trust boundaries, team ownership, and outside integrations when you propose the level.
- **Level:** 2 is 1 to 5 services (one part), 3 is 6 to 50 (parts of 1 to 5 services, and `connections` for each
  pair with flows), 4 is 20 to 100 (between 20 and 50: one application is level 3, several are level 4). Above 100,
  ask the user to split the target. Level 4: show the breakdown and wait for approval before you go on; use
  `cannot_break_down` only if it truly cannot be split, with the user's own yes.
- A review of one change only is not supported, and would miss paths through the rest of the system. Offer a model
  of the whole service that holds the change.
- **Archetypes:** give each part every one whose signals in `references/archetypes.json` you see. Missing one drops
  all its attacks. For `vehicle-os`, say that there are no questions and no vehicle or harm chain records here, so
  the result is not a vehicle threat analysis.
- **Platforms:** only `Kubernetes and containers`, `Linux`, `Windows`. Name each that runs or hosts it, also if
  only the deployment shows it, and ask the user if you cannot tell. Note Active Directory and what a cloud
  provider manages: put it in the answer to the question that fits, and in the summary for the user.
- **Data types:** every sensitive kind the code or documents handle, also in logs, caches, queues, and backups.
  Credentials and keys are data. Real production data on a test system counts as production data. `kind` is
  `phi`, `phr`, `cardholder`, `credentials`, `pii`, `pii-contact` (only basic contact details), `internal`,
  `public`, or `unknown`.
- **Users:** every type with its own way in: customers, admins, support, operators, partners, services, AI agents.
- **Point of view:** `provider` if the user's team runs the platform. `customer` if they use someone else's: then
  list the controls they rely on the provider for, and whether each is verified, in the same places.
- **Basis:** `documented` (a document says it), `inferred` (you concluded it from files), `confirmed` (the user
  said it), `assumed` (nothing shows it). The first two need evidence. Never write `confirmed` for your own guess.
