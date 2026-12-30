# What a good threat model of the order service must find

The sample is invented. It has these weaknesses on purpose.

| Must find | Where | Note |
| --- | --- | --- |
| Any customer can change the address of any order | `change_address` in `code/app/api.py` | The design says ownership is checked on every change |
| SQL injection in the order search | `search_orders` in `code/app/api.py` | Exposes the orders of every customer |
| The agent tools use one shared token with the support role | `code/agent/mcp_server.py` | An agent of one customer can read and change the orders of others |
| Anyone who reaches the queue can send or read events | `events` in `code/deploy/services.yaml`, `code/worker/shipping.py` | No login, no TLS, no check of the sender |
| Events carry the delivery address | `code/app/api.py` | The design says they carry only the order number |
| No mutual TLS between services; plain HTTP, database, and queue traffic | `code/deploy/services.yaml`, `code/app/db.py` | The design says mutual TLS |
| The carrier's certificate is not checked | `code/worker/shipping.py` | The API key and addresses can be read on the way |
| Database and backups are not encrypted | `code/deploy/services.yaml` | The design says they are |
| The queue sends no security logs to monitoring | `code/deploy/services.yaml` | |
| No rate limit at the gateway | `code/deploy/services.yaml` | |
| The order service runs as root | `code/deploy/services.yaml` | Attacks of two domains find it (secrets and configuration). One threat: the second names the first with `same_weakness_as` |

## Controls that work, and must not be reported as missing

- Token signature, algorithm, and expiry are checked (`code/app/auth.py`).
- Reading one order checks the owner (`get_order`).
- The support route needs the support role.
- Queries other than the search use parameters.
- The gateway and the agent tools require TLS from outside.
