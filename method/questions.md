# Questions and answers.json

- Drop a question only if its `ask_when` condition is clearly not met, and say why.
- The list can be long: read it in pieces. Answer all that the files answer. What is still open after that becomes
  an assumption.
- Search where `where_to_look` says before you ask. Answer from what you read, with `documented` or `inferred` and
  evidence. Where `can_be_inferred` is `No`, the files rarely show it, so ask the user if it matters.
- Write down every answer that the user gives, as they gave it. None is refused. A later audit compares each with
  the code and documents (step 5).
- If code and documents disagree, answer with what the code does, and say that the document differs.
- Ask only what the files do not answer and what could change a result or a score. Use `ask_the_team` for the
  wording, put it in plain words, and say why it matters.
- Do not turn silence or "I don't know" into an answer. Leave the question out. `confirmed` is only what the user
  said. An answer such as "none" means that the user knows there is none.
- A user's answer does not replace code: it cannot make an attack `mitigated`.
