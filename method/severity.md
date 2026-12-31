# The vector (CVSS v4.0, base metrics only)

`CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_` in this order. The script adds how sensitive the
data is, and calculates the score. Rate this system as it is, not the attack in general.

| Metric | Choose |
| --- | --- |
| AV | N from the internet or another network, A same network segment only, L an account or shell on the host, P touch |
| AC | L no defence to get past, H must beat a real defence |
| AT | N works when the attacker likes, P needs a condition they do not control, such as a race or a position |
| PR | N no login, L an ordinary user or service login, H admin |
| UI | N nobody else acts, P a victim does something normal, A a victim must take a specific, deliberate step, or work around a warning |
| VC, VI, VA | Read, change, stop of the affected component: H all or the critical part, L some, N none |
| SC, SI, SA | H, L, N as above, for other systems that are hit next; N if there is none |

Rate a leak by what really goes out: read which fields the entry returns, and whether other people's data is in them.
A list of public names is VC:N or VC:L, and passwords, tokens, or records of all customers are VC:H.

For a `hardening` gap set `base_vector` to an empty string. Older vectors are ignored for gaps.
Use what you found in the groups on data and exposure for every later vector.
Start from the `severity` vector of the attack in the group file, then change each metric that differs here. A
working control that limits reach lowers the impact only if you saw it. At least one impact is not N. Do not lower
a metric because evidence is missing.
