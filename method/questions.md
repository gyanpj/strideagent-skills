# Questions and answers.json

- Drop a question only if its `ask_when` condition is clearly not met, and say why. `Always` cannot be dropped.
- The list can be long: read it in pieces. Answer all that the files answer. What is still open after that becomes
  an assumption.
- Search where `where_to_look` says before you ask. Answer from what you read, with `documented` or `inferred` and
  evidence. Infer only where `can_be_inferred` allows it (`Yes` or `Partly`).
- If code and documents disagree, answer with what the code does, and say that the document differs.
- Ask only what the files do not answer and what could change a result or a score. Use `ask_the_team` for the
  wording, put it in plain words, and say why it matters.
- Do not turn silence or "I don't know" into an answer. Leave the question out. `confirmed` is only what the user
  said. An answer such as "none" means that the user knows there is none.
- A user's answer does not replace code: it cannot make an attack `mitigated`.
