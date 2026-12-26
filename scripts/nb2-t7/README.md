# NB2 files used by the testnet package

The paired qualification lane that lived here cannot run on the current contracts and was removed. Live bridge trials run on the
testnet package, with `deploy/testnet/bridge/nb2/smoke_nb2.py`.

- `pins.json`: the reviewed artifact hashes that `deploy/testnet/bridge/nb2/deploy_nb2.py` checks.
- `seal_spacing.py`: reads the certified block interval for `deploy/testnet/bridge/nb2/release_nb2.py`.
- `check-qualification.py`: attaches a reviewed admission envelope to a matching generation (see `deploy/testnet/bridge/README.md`).
