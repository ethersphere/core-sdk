# ACT vectors

These files prove that the ACT module is compatible with Bee in both directions:

| File | Written by | Checked by |
| --- | --- | --- |
| `act-vectors.json` | Bee, via `TestGenerateActVectors` in `generate_test.go` | `test/act-vectors.test.ts` |
| `client-vectors.json` | core-sdk, via the `client vectors for Bee` test in `test/act-vectors.test.ts` | Bee, via `TestClientActVectors` in `generate_test.go`, and `test/act-vectors.test.ts` |

`generate_test.go` is a test of Bee's `pkg/accesscontrol` package. It isn't built or run by this repository. The
vectors were last generated with Bee v2.8.5, the first release with ACT nonces (`actnonce`) and version 1 references.

## Regenerating

You need Go and a Bee checkout. Go's `-overlay` flag compiles `generate_test.go` into Bee's package without
copying it into the checkout.

```sh
CORE_SDK=$PWD                      # this repository
BEE=/path/to/bee                   # a Bee checkout, e.g. at tag v2.8.5
OVERLAY=$(mktemp)
printf '{"Replace":{"%s/pkg/accesscontrol/zz_core_sdk_vectors_test.go":"%s/test/vectors/act/generate_test.go"}}' \
  "$BEE" "$CORE_SDK" > "$OVERLAY"

# 1. Bee writes act-vectors.json
(cd "$BEE" && ACT_VECTORS_OUT="$CORE_SDK/test/vectors/act/act-vectors.json" \
  go test -count=1 -overlay "$OVERLAY" -run TestGenerateActVectors ./pkg/accesscontrol/)

# 2. core-sdk writes client-vectors.json from the scenario in act-vectors.json
ACT_CLIENT_VECTORS_OUT="$CORE_SDK/test/vectors/act/client-vectors.json" pnpm vitest run test/act-vectors.test.ts

# 3. Bee reads client-vectors.json
(cd "$BEE" && ACT_CLIENT_VECTORS="$CORE_SDK/test/vectors/act/client-vectors.json" \
  go test -count=1 -overlay "$OVERLAY" -run TestClientActVectors ./pkg/accesscontrol/)
```

Run the steps in this order and commit both files together. The scenario in `act-vectors.json` uses Bee's own
random keys and nonces, so step 1 rewrites its `scenario` section every time.

To check compatibility without changing the committed files, run step 3 alone against the committed
`client-vectors.json`.
