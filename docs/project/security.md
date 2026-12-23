# Security policy

The full security policy lives in the repository. The policy covers the supported versions and the
private disclosure process:

[:octicons-arrow-right-24: **SECURITY.md on GitHub**](https://github.com/nuk3s/soc-ai/blob/main/.github/SECURITY.md)

Please **do not** open a public GitHub issue for security vulnerabilities. Follow the
private disclosure process described in the policy above.

## Related reading

- [Safety model](../SAFETY_MODEL.md): the approval flow, the audit hash chain and the Oracle
  redaction. These controls keep soc-ai read-only by default. With a local model and the
  default settings, the alert data stays on the network of the operator. The
  [egress table](../SAFETY_MODEL.md#unattended-writes-and-egress) of the safety model lists
  each path on which data can leave.
- [Architecture](../ARCHITECTURE.md): the trust boundaries and the audit pipeline.
