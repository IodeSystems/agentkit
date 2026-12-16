# Signing manifest: agentkit v0.51.0

The release notes beside this file are [`plan/release-v0.51.md`](release-v0.51.md). This manifest is the
retrospective record of the tag: which commit it names, which module zip hashes belong to it, and the exact
commands the owner (Carl) runs to sign and to verify. Nothing here is signed yet.

## The tag

| | |
|---|---|
| tag | `v0.51.0` |
| module | `github.com/iodesystems/agentkit` |
| version | `v0.51.0` |
| commit | `7802ca126a32877073f1add77b92163954370fb0` |
| ref the module was fetched from | `refs/tags/v0.51.0` |

`v0.51.0` and `v0.51.0-rc.1` name the same commit; they are two tag objects over one tree, and their module
zips hash differently because the version string is part of what the zip records.

## The module-zip h1: lines (measured)

Measured by `go mod download -json github.com/iodesystems/agentkit@v0.51.0`, run in this checkout at
`main@1f8527ad3` on 2026-12-16. The version resolved, so the tag is published and these are the hashes a
consumer's `go.sum` will hold:

```
Sum:      h1:h3YYQYoLgfzpSbPpUta67PxrubgSJX/0hle8TjDKpOo=
GoModSum: h1:55NugC69O+Jer+8pMZhpXatYsHTe7YiPJtSqJPczVMM=
```

Re-measure with:

```sh
go mod download -json github.com/iodesystems/agentkit@v0.51.0
```

## The owner's signing commands

The key is `iode-release-1`, id `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`. That id and key are as claimed to the agent;
**confirm both against your own key file before signing** — no key material is in this repository, and the
key path below is the owner's file, not one the tree knows.

Install the tool at the tag being signed, so the signer is the released code:

```sh
go install github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0
```

Ask for the signature (file, key path, signature file):

```sh
trust-sign request \
  --product agentkit \
  --version v0.51.0 \
  -m plan/release-v0.51-manifest-v0.51.0.md \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -x plan/release-v0.51-manifest-v0.51.0.md.minisig \
  --reason "signing manifest for the agentkit v0.51.0 tag"
```

Verify it, with the key named and never read from the current directory:

```sh
trust-sign verify \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -m plan/release-v0.51-manifest-v0.51.0.md \
  -x plan/release-v0.51-manifest-v0.51.0.md.minisig
```

Or verify by fingerprint alone, with no key file on disk:

```sh
trust-sign verify \
  -P RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ \
  -m plan/release-v0.51-manifest-v0.51.0.md \
  -x plan/release-v0.51-manifest-v0.51.0.md.minisig
```

Key: `iode-release-1`, fingerprint `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`, key path `$HOME/.minisign/iode-release-1.pub`.
