# Elixir differential fixtures

Byte copies of the four fixture files of requisition-aws (`tests/fixtures/elixir_differential/`). They were
generated 2026-11-09 by a script kept in Requisition's repository, run once against the compiled
modules of the Requisition version of 2026-10-26, with plain `elixir -pa` under `env -i`: the application is not
started, no database is opened, nothing in that tree is written. `env -i` leaves every configured-secret variable
unset, so the redactor's configured-secret step is a no-op (as in this port's default).
The run used the Erlang/OTP build that the asdf version manager names `28.5.0.8-openssl-3.5.9` (the command set
`ASDF_ERLANG_VERSION` to that value); no Elixir version was written down.

* `redact_cases.json` -> `redact_out.json`: Requisition's redactor over 4,010 strings
  (random concatenations of secret-shaped words and separators, plus named cases).
* `enc_cases.json` -> `enc_out.json`: Requisition's canonical payload encoder (version 3) over 1,500 random float-free
  terms (base64 of the bytes), including control characters, non-BMP keys and U+2028.

Not effector material. `test/canonical.test.ts` pins this port to these answers.

## Integers beyond the safe range (`int_cases.json`)

Generated 2026-11-19 the same way (plain `elixir -pa`, writing nothing, the application not started), against
the compiled modules of a Requisition checkout of that day: 16 terms through the same encoder, the issuing
server's canonical version 3 writer, each with the base64 of the bytes it wrote. An integer
is written in the file as `{"$integer": "<decimal digits>"}`, because a JSON reader in JavaScript cannot
hold one beyond 2^53 - 1 as a number; every other value is itself. Version 3 writes any integer as its
decimal digits: 2^53, 2^64 - 1, 10^40 and 10^400 are among the cases. `test/canonical-v3-terms.test.ts`
gives each integer to `encode` as a `bigint` and compares the bytes.
