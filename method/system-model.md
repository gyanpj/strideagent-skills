# System model: model.json

- Draft from the documents, then correct from code and deployment files. Where they differ, the code is right:
  model what it does, and tell the user which document is out of date.
- Add every endpoint, flow, and integration that the code has and the documents do not (`found_in`: `code`).
- Components: each service, store, queue, third party, AI agent, tool server, and each user type. Every one has its
  own entry path: support, admin, and agent paths are separate flows, and a control on one does not count for
  another. If agents use MCP or tools, model how they log in, whose rights they use, and what they can call.
- A component `kind` is `user`, `service`, `store`, `queue`, `external`, `agent`, `tool server`, or `device`.
  A caller that this team does not run, such as a customer's own AI agent, is `user` or `external`, so that no
  monitoring gap is raised for it. A zone `type` is `internet`, `edge`, `application`, `data`, `third-party`, or
  `support`. A flow's `transport` is `tls`, `mtls`, `clear`, or `unknown`; each check is `yes`, `none`, or
  `unknown`. `encryption` is `application`, `cloud-managed`, `disk`, `none`, or `unknown`; `key_location` is
  `vault`, `kms`, `hsm`, `elsewhere`, `none`, or `unknown`.
- On a call to a third party, `authorization_check` is `yes` if the call carries a credential that limits it.
  An `https` address shows `tls`, also if the certificate is not checked: that is a threat, not another transport.
- Give each component and flow `evidence`: the lines that show it exists, or a section of a document.
- Flows: one for each use case that is protected differently. If one route checks the owner and another does not,
  they are two flows. Include calls to stores, queues, key and log services.
- **Say only what you see.** `tls` or `mtls` needs a file that turns it on; a library default you cannot see, or a
  setting outside the folders, is `unknown`, not `tls`. The same for `authentication_check`,
  `authorization_check`, `encryption`, `key_location`, and `siem`. Unknown is a gap, never left out.
- **Zones and boundaries:** draw a boundary where network exposure, identity or privilege, tenant, owner, data
  sensitivity, or physical or safety impact changes. `controls` lists only controls that you saw at that crossing.
- **Encryption at rest:** say which attackers it stops and which not (disk encryption does not stop a stolen
  database login). **Public keys:** TLS key exchange, certificates, token signatures, key wrapping. Flag RSA and
  elliptic curves as `quantum_vulnerable`, also if the algorithm is only the likely default, and write then that
  it is not known. Name first the key exchange and key wrapping that protect data which stays sensitive for years.
- Give each service, agent, and tool server its archetypes. Tell the user whether agents can get in through MCP,
  also if not.
- **TLS that ends at a gateway or ingress:** model it as a component. The flow to it is `tls`, with the file that
  turns TLS on as evidence; the flow from it to the service is what you see there, often `clear` or `unknown`.
  Record an API's login and access checks on the flow that reaches the API.
- A flow's `found_in` is `code`, `documents`, or `both`. A boundary joins exactly two zones.
- `artifacts`: what you reviewed, for the reports. One line for each document, with its name and one sentence about
  what it describes. For code, only the project or each service with its folder, never single files.
- `missing_artifacts`: what you needed and did not get, such as a design, deployment files, or unread documents.
