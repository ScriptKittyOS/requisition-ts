# Contributing

This file says how to report a bug or ask a question, how to propose a change, and what a change comes with.

## Reporting a bug or asking a question

Open an issue in this repository on GitHub. Say which version or commit you used, what you ran, what you expected and
what happened.

Do not report a suspected vulnerability in an issue. Report it privately, as [`SECURITY.md`](SECURITY.md), "Reporting a
vulnerability", describes.

## Proposing a change

Open an issue that describes the change, or open a pull request with it.

## What a change comes with

- Tests for new behaviour, in `test/`.
- The repository's own checks pass. Run these from the root folder of a clone (Node.js 22.18.0 or later):

```
npm ci
npm run typecheck
npm test
npm run build
```

  The tests include the checks of licence headers (`test/licence-headers.test.ts`), of machine paths and private text
  (`test/no-machine-paths.test.ts`) and of the documents (`test/doc-claims.test.ts`).

## Style

The style rules a tool of this repository enforces are these:

- The TypeScript compiler's `strict` mode (`npm run typecheck`).
- Every source file starts with the SPDX identifier and the copyright line (`test/licence-headers.test.ts`).
- No tracked file names a home directory, a private working folder or the source files of Requisition's server
  (`test/no-machine-paths.test.ts`).

## Licence

A contribution is made under the Apache License 2.0, the licence of this repository ([`LICENSE`](LICENSE)).

## How a change reaches `main`

The maintainer reviews a proposed change and applies the changes it accepts. An accepted change arrives on `main` in a
commit made by the maintainer, and [`CHANGELOG.md`](CHANGELOG.md) credits the contributor. Releases are signed as
[`RELEASING.md`](RELEASING.md) describes.

See [`GOVERNANCE.md`](GOVERNANCE.md) for who maintains the repository.
