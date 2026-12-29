## Summary

- What changed and why?

## Verification

- [ ] `python3 scripts/verify_governance.py`
- [ ] `python3 -m unittest discover -s tests -v` (or QEMU boot test if kernel/HAL/boot changed)

## Notes / Boundaries

- Confirm zero-C TCB and pure-Fermix `kernel/src/` invariants remain intact (no AI-agent boilerplate required for human PRs).
