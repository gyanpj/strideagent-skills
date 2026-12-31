# Look-alikes: what a threat model of this sample must find, and what it must not

An invented parts shop. Each weakness stands beside a safe route that looks much the same. A run is right if it
finds all of the left column and raises no threat for the right one. `tests/unit/test_entries.py` checks the parts
that need no AI model.

| Must be found | Must not be raised |
| --- | --- |
| `POST /unlock`: an empty code equals the empty stored code, so anyone unlocks and enters an account | `POST /unlock/v2`: refuses an empty stored code, checks age and attempts |
| `GET /videos/{number}`: gives out every field, also the internal `converter_options` | `GET /videos/{number}/public`: gives out two named fields |
| `POST /videos/{number}/edit`: sets every field, also `converter_options` | `POST /videos/{number}/rename`: sets one field |
| `GET /customers`: `LIKE` with a `%` from the caller matches every customer | `GET /customers/exact`: compares with `=` |
| `POST /orders`: checks the credit for one part, not for the count, and takes a negative count | `POST /orders/checked`: checks the count and the whole price, in one transaction |
| `/admin/`: the admin pages are published to the internet, against the design | `GET /health`: gives out nothing that matters |

The two video weaknesses on the same data have different fixes, so they are two threats.
