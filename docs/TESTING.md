# Tests

Run fixtures from a fresh checkout with Node.js 24. Give tests only a disposable source copy. Do not point them at existing production configuration, installed executables, state, or journals.

```powershell
node tests/retained/verify-controller-continuity.mjs (Resolve-Path candidate).Path
node --test research/notifications/correlate.test.mjs research/notifications/protocol.test.mjs
```

The remaining retained harnesses document their original isolation and acceptance flows. They may require an isolated native App Server, preserved paired-release fixtures, or exact Windows privilege and file-identity witnesses. The source archive does not ship those runtime assets or production receipts. Syntax checking the retained Windows sources does not qualify an installer. P01 is intentionally held as an overlay. It must remain outside the default Host fixture.
