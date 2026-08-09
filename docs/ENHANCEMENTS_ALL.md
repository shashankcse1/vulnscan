# VulnScan — enhancement backlog (all lists)

**Status: COMPLETE**

| List | IDs | Doc | Phase |
|------|-----|-----|-------|
| Wave-1 | E0001–E1000 | [ENHANCEMENTS_1000.md](ENHANCEMENTS_1000.md) | 13 |
| Wave-2 | E1001–E2000 | [ENHANCEMENTS_2000.md](ENHANCEMENTS_2000.md) | 14 |
| Wave-3 | E2001–E3000 | [ENHANCEMENTS_3000.md](ENHANCEMENTS_3000.md) | 15 |
| Waves 4–8 | E3001–E8000 | [ENHANCEMENTS_8000.md](ENHANCEMENTS_8000.md) | 16 |

**Batch completion**
- Catalog JSON: `enhancements-1000.json` count=**8000**, all `shippedDedicated=true`
- Dedicated deepen: registrars cover E0001–E8000 (`nextDedicatedE=8001`)
- Operational batches: `POST /api/v1/enhancements/batch/enhance-all` (Wave 1303)
- Offline: `python3 scripts/enhance_all_batches.py --batch-size 100` → 80/80 OK
- Gate: `failOn:ENH` (API wave 530)

Hard skips unchanged (ENISA live filing, eIDAS/HSM/Rekor, Harbor blob daemon, MSSP TDE, Wiz/Falcon pixel-parity, notified-body, Gartner MQ, SOAR, etc.).
