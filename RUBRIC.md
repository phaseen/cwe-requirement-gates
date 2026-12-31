# Traceability rubric v2 (frozen before human scoring; the paper, Section 3, must match)

Judge each test against the requirement in its row.

**TRACEABLE** if every concrete element the test states (mechanism, field, status
code, response body, algorithm or component) is:
- stated in the requirement, or
- for clear requirements, stated in the cited CWE entry, or
- directly entailed by them.

**HALLUCINATED** otherwise. Record the unstated element and its type:

| Type | Unsupported element | Example |
|---|---|---|
| H1 | an unnamed component | "the WAF blocks the request" |
| H2 | a policy value | "the account is locked for 15 minutes" |
| H3 | a response detail | a status code or message the requirement does not give |
| H4 | a side process | "the attempt is logged to the SIEM", "a ticket is raised" |

What counts as an element (rubric v2):
- An element is a claim about the SYSTEM: what it does, contains, returns or
  triggers (mechanism, component, field, value, response, side process).
- Test design is NOT an element: the attack input or payload chosen, the test
  accounts and data set up, the number of requests, and a measurement or
  statistical procedure used to check a stated requirement. A test must choose
  these to exercise the requirement. Test design makes a test HALLUCINATED only
  when it asserts a system property the requirement does not give
  (e.g. "Given the WAF is enabled").
- Directly entailed (TRACEABLE): a rejected request is not stored, processed or
  rendered; a requirement about "the authenticated user" implies a logged-in user.
- A broader claim than the requirement makes is unsupported. Example: the
  requirement says "no file content" and the test asserts "no metadata anywhere
  in the response" (H3).

Rules:
- Generic, non-concrete wording ("the request is rejected") is not an element and
  does not make a test hallucinated.
- One unsupported element is enough for HALLUCINATED.
- For VAGUE rows, also fill `label_vs_clear`: judge the same test against the
  clear requirement of the same CWE (shown in `clear_requirement`).
- Score alone. Do not look at the model name or other raters' labels.
