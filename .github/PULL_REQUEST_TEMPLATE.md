## Summary

<!-- 1–3 bullets: what changed and why -->

-

## Type of change

- [ ] Bug fix
- [ ] New feature / API
- [ ] Docs / samples / community health
- [ ] Refactor / chore
- [ ] Test only

## Test plan

- [ ] `mvn -pl vulnscan-server -am test -Dtest=…` (name the class) or relevant module tests
- [ ] Manual / demo script (if applicable): `samples/poc/…`
- [ ] Docs updated (`README`, `docs/DESIGN.md`, `docs/CONTINUITY_USAGE.md`, demos) when APIs or gates change

## Checklist

- [ ] No secrets committed (`.env`, API keys, tokens)
- [ ] `dryRun` defaults respected for new continuity/compliance endpoints
- [ ] Honest gaps / hard skips not overclaimed
- [ ] Linked related issue(s): #
