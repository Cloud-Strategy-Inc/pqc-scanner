# Contributing to bulwark-scan

New rules, languages, fixes and better migration advice are all welcome.
Please send them here as pull requests rather than keeping a fork: the
license (AGPL-3.0-only) requires modified versions that you distribute or run
as a network service to be published anyway, and a pull request gets your
change to every user.

## Before you start

- For a new language or a large change, open an issue first so we can agree
  on the approach.
- Report security problems privately through the repository's **Security →
  Report a vulnerability** form, not in a public issue.

## Making a change

```bash
npm install
npm run typecheck
npm test
npm run build      # commit the rebuilt dist/ with your change
```

- The scanner must stay read-only: never execute, build or import scanned
  code, and never follow symbolic links.
- No runtime dependencies. Source files may import only Node built-ins and
  other files in `src/`; a test enforces this.
- Add a test for every new rule or behavior, including what must *not* match
  (comments, strings, imports).
- Rules go in `src/scanner/rules.ts`, statuses in `src/crypto-classify.ts`,
  advice in `src/scanner/recommend.ts`.

## Contributor license agreement

Cloud Strategy Inc. also uses this scanner inside its own products. So that
it can keep doing that, every contributor must agree, by opening a pull
request, that:

1. You wrote the contribution, or have the right to submit it.
2. You license it to everyone under AGPL-3.0-only, and you also grant Cloud
   Strategy Inc. a perpetual, worldwide, royalty-free, irrevocable license to
   use, modify, distribute and sublicense it under other terms, including in
   proprietary products.
3. You keep your copyright.

Add `Signed-off-by: Your Name <you@example.com>` to each commit
(`git commit -s`) to confirm this.
