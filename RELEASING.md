# Releasing requisition-ts to npm

The checks around `npm publish`. Each one has an expected result written down; a different result stops the
release, and nothing is published until it is explained.

Before these steps, `package.json` holds the version to publish (`V` below) and the commit to publish is tagged.

## 1. The tests

```sh
npm ci
npm test
```

Expected: 0 failed, 0 skipped.

## 2. The dry run, before publishing

```sh
npm publish --dry-run
npm pack --dry-run --json
```

Neither uploads anything, and the second writes no package file. Expected in what the first prints:

- `name: requisition-ts` and `version: V`;
- the files `package.json`, `README.md`, `LICENSE`, `NOTICE`, and files under `dist/src/` and `dist/bin/`: no file
  from `src/`, `test/`, `tools/` or `node_modules/`;
- no line that says the upload is staged, held for review or made under another version.

Write down the `integrity` value the second command prints. The first command's report cuts that value short
(`sha512-...[...]...`); `npm pack --dry-run --json` prints it whole (seen with npm 12.2.0), for the same package
file built from the same files.

## 3. The versions on the registry, before

```sh
npm view requisition-ts versions --json
```

Expected, as of 2026-11-19, exactly:

```json
["0.0.0-stage", "0.1.0"]
```

`0.1.0` is the published release. `0.0.0-stage` is a placeholder that npm's staged publishing created on 2026-11-17,
one minute before `0.1.0`: it holds a `package.json` and a `README.md` and no code. It was not meant to exist.
Staged publishing is not used for this package.

When a release is published, this list in this file gains its version, in the same commit that sets the next
version.

## 4. Publish

```sh
npm publish
```

## 5. The versions on the registry, after

```sh
npm view requisition-ts versions --json
```

Expected: exactly the list of step 3 with `V` added, and no other entry. For `V` = `0.2.0`:

```json
["0.0.0-stage", "0.1.0", "0.2.0"]
```

Then:

```sh
npm view requisition-ts@V dist.integrity
npm view requisition-ts dist-tags --json
```

Expected: the `integrity` value written down in step 2, and `{"latest": "V"}`.

An entry that step 3 plus `V` does not account for is a version nobody reviewed. Do not unpublish it in a hurry
(an unpublished version number cannot be used again): read what it holds with
`npm view requisition-ts@<that version> dist.tarball`, download and unpack that file without installing it, and
decide then between `npm deprecate` (reversible) and `npm unpublish`.
