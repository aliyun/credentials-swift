# Changelog

## 1.0.4 - 2026-12-14

- Credential snapshots now include the optional `credentialPath`, which describes where the credential came from and how it was obtained.
- SDK consumers can use the path from the returned snapshot without invoking the credential provider a second time.
