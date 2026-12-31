# The list of ways in: entries.json

Every way into the system gets one entry, so that each can be checked and none is forgotten.

- One entry for each route with its method, tool of an agent, job, queue consumer, and admin or debug page. Also
  those that a framework adds by itself, that a loop creates, or that only a gateway or a deployment file opens.
  Two methods on one path are two entries.
- If there is really no way in, as in a library, leave `entries` empty and say why in `none_because`.
- `SA entries` names places in the code to start with. It knows common frameworks only, so read the code too. Each
  place needs an entry that cites its line, or a line in `not_entries` with the reason (such as a client call).
- Follow each entry to the data before you fill in its checks:
  - `login`: `yes` if code or config demands one before anything happens.
  - `owner_check`: `yes` if the code compares the caller with the owner of the record, or the caller's tenant or
    role. A valid login alone is `none`.
  - `input_check`: `yes` if the code checks type, range, length, and allowed values. `not enforced` if a rule is
    declared but nothing runs it, or a needed one is missing.
  - `not needed`: only for what is meant to be public or has no owner. Say why in `note`.
  - `unknown`: you could not see it. This is a question for the team, not a threat.
- `accepts`: the fields that a caller can set, also those that the code copies from the request without a list.
  `returns`: the fields that go out, also internal ones that a serializer adds by itself.
- `unusual_values`: which of these the entry takes, and what happens: empty, missing, null, zero, negative, very
  large, a wildcard such as `%` or `*`, a list instead of one value, the same request twice or at the same time.
- `login` or `owner_check` `none`, and `input_check` `not enforced`, each need a threat that names the entry in
  `entries`. If that is wrong, correct the entry, not the threat.
- Without code, take the entries from the design: each planned route, tool, job, and page. What the design does not
  say is `unknown`.
