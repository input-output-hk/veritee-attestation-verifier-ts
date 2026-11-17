# Security

This library verifies remote attestation evidence and binds a channel to the
attested machine. Weaknesses in it can let a wallet trust a proof server it
should not.

## Reporting a vulnerability

Please do not open a public issue for security problems. Email
stefan.contiu@iohk.io with a description of the issue, the affected version
and, where possible, steps to reproduce. You will get an acknowledgement
within five working days.

## Scope

- Phase 3 local verification (SNP report, VCEK chain, TPM quote, PCR checks)
- Phase 5 channel binding (SPKI pin and the AKX attested channel)
- Ledger decoding of the on-chain registration state

The Warden, the proof server and the smart contracts are separate projects;
report issues in those to their own maintainers.
