# Report format

A finding is a claim. Each claim needs evidence, and each fix needs proof.
A report without both is a list of opinions.

## One finding

```markdown
### F-03  Order route returns any user's order            Severity: High

- Where: src/app/api/orders+api.ts:41
- Evidence: the query binds the order id only. With user A's token,
  `GET /api/orders?id=<order of user B>` returned B's order (status 200,
  B's address in the body). Tested on the local stack, 2030-01-15.
- Exploit in one sentence: any signed-in user can read every order by
  walking the id.
- Fix: add `and owner_id = $2` with the id from the verified token; return
  404 when no row matches.
- Proof of fix: the same request now returns 404; user B's own request still
  returns 200; the two-user test is in CI as `orders.isolation.test`.
- Status: fixed in <commit> / open / accepted risk (who, when, why)
```

Rules for each field:

- Where: file and line, or route, or table and policy. One place per finding.
  Many places with one cause are one finding with a list.
- Evidence: what you did and what you saw. Mark it "confirmed" (you made it
  happen) or "by reading" (the code says so, not exercised). Never paste a
  secret, a token or another person's data into a report. Give the kind and
  the location.
- Exploit in one sentence: who, does what, gets what. If you cannot write the
  sentence, it may not be a finding. Put it under "to check".
- Fix: the smallest change that closes the hole at its root.
- Proof of fix: a test that failed before and passes after. Include the
  positive control: show that the test can fail.

## Severity by real impact

Rate what an attacker gains in this app, not the name of the bug class.

| Severity | Meaning | Examples |
|---|---|---|
| Critical | Anyone, without an account or with a free one, reads or changes other users' data at scale, takes over accounts, or spends your money without limit | Service key in the bundle; table without RLS behind a public key; unauthenticated admin route |
| High | A normal user crosses to another user's data or gets paid features free, with little effort | IDOR on one resource; entitlement flag trusted from the client; webhook without signature |
| Medium | Needs a precondition (a rooted device, a man in the middle, a lucky guess), or leaks limited data | Session in unencrypted storage; verbose errors; missing rate limit on a cheap route |
| Low | Hardening. No direct path to harm found | Wildcard CORS on a bearer-token API; debug log of a non-sensitive id |
| Info | Worth knowing; no action required now | RLS on with no policy by design |

Adjust with three questions:

1. Who can do it? Anyone on the internet, any user, an insider, someone
   holding the unlocked phone.
2. How many people does it hit? One user, or all of them in a loop.
3. What is lost? Money, personal data, account control, availability,
   nothing.

A scanner severity is a default. The report severity is yours, after you
read the code. Lower it or raise it and say why.

## Report layout

```markdown
# Security review: <app>, <date>

## Summary
<three lines: scope, the worst thing found, the state after fixes>

| Severity | Open | Fixed | Accepted |
|---|---|---|---|

## Scope and method
- What was reviewed (repositories at commit X, database schema Y, routes Z)
- What was NOT reviewed
- Tools run, with the positive control for each
- Environment (local stack / staging). Never production data for exploit tests.

## Findings
<F-01 ... in severity order>

## Reported by tools but not a real problem
| Tool finding | Why it is not a problem |

## Checked and fine
| Area | What was checked | How |

## Not verified
<everything stated from reading only, or not checked at all>
```

The last three sections are required. "Not a real problem" shows that tool
output was read, not copied. "Checked and fine" shows coverage. "Not
verified" keeps the report honest.

## Rules of conduct for the review

- Test only systems the developer owns. Use a local or staging stack and test
  accounts for anything that exploits a flaw.
- Do not read real users' data to prove a point. Two test accounts prove it.
- Do not run destructive tests. Prove a delete with a row you created.
- A zero-finding tool run is not a result until the tool has been shown to
  find a planted flaw in the same environment.
- Report facts. Write "unverified" where you did not check.
