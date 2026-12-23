# Signing manifest: agentkit v0.51.0-rc.1

The release notes beside this file are [`plan/release-v0.51.md`](release-v0.51.md). This manifest is the
retrospective record of the tag: which commit it names, which module zip hashes belong to it, and the exact
commands the owner (Carl) runs to sign and to verify. Nothing here is signed yet.

## The tag

| | |
|---|---|
| tag | `v0.51.0-rc.1` |
| module | `github.com/iodesystems/agentkit` |
| version | `v0.51.0-rc.1` |
| commit | `7802ca126a32877073f1add77b92163954370fb0` |
| ref the module was fetched from | `refs/tags/v0.51.0-rc.1` |

## The module-zip h1: lines (measured)

Measured by `go mod download -json github.com/iodesystems/agentkit@v0.51.0-rc.1`, run in this checkout at
`main@1f8527ad3` on 2026-12-16. The version resolved, so the tag is published and these are the hashes a
consumer's `go.sum` will hold:

```
Sum:      h1:6VTCMu46D5f4W/UWD6aEAaDjEKa951aT/oT0ARZjm6U=
GoModSum: h1:55NugC69O+Jer+8pMZhpXatYsHTe7YiPJtSqJPczVMM=
```

Re-measure with:

```sh
go mod download -json github.com/iodesystems/agentkit@v0.51.0-rc.1
```

## The owner's signing commands

The key is `iode-release-1`, id `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`. That id and key are as claimed to the agent;
**confirm both against your own key file before signing** — no key material is in this repository, and the
key path below is the owner's file, not one the tree knows.

The nested module `trust/minisign` had **no tag at the RC** — the only nested tag is `trust/minisign/v0.51.0`,
cut at the final commit — so there is no `@v0.51.0-rc.1` version of the signer to install. Measured on
2026-12-16, and both failures are worth knowing before reaching for a form:

```
go install .../trust/minisign/cmd/trust-sign@v0.51.0-rc.1
  → module github.com/iodesystems/agentkit@v0.51.0-rc.1 found, but does not contain
    package github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign
go install .../trust/minisign/cmd/trust-sign@v0.0.0-20261216041028-7802ca126a32   (the RC commit)
  → the go.mod file for the module providing named packages contains one or more replace
    directives  (trust/minisign's go.mod still had `replace => ../..` at 7802ca126)
```

Install the signer at the nested module's final tag instead — measured to build — and note that it is the
`trust/minisign/v0.51.0` code, not the RC's:

```sh
go install github.com/iodesystems/agentkit/trust/minisign/cmd/trust-sign@v0.51.0
```

Or, to build the RC's own signer, from a source checkout at `7802ca126a`, where `trust/minisign` is the main
module and its `replace => ../..` is honoured:

```sh
cd trust/minisign && go build -o /tmp/trust-sign ./cmd/trust-sign
```

Ask for the signature (file, key path, signature file):

```sh
trust-sign request \
  --product agentkit \
  --version v0.51.0-rc.1 \
  -m plan/release-v0.51-manifest-v0.51.0-rc.1.md \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -x plan/release-v0.51-manifest-v0.51.0-rc.1.md.minisig \
  --reason "signing manifest for the agentkit v0.51.0-rc.1 tag"
```

Verify it, with the key named and never read from the current directory:

```sh
trust-sign verify \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -m plan/release-v0.51-manifest-v0.51.0-rc.1.md \
  -x plan/release-v0.51-manifest-v0.51.0-rc.1.md.minisig
```

Or verify by fingerprint alone, with no key file on disk:

```sh
trust-sign verify \
  -P RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ \
  -m plan/release-v0.51-manifest-v0.51.0-rc.1.md \
  -x plan/release-v0.51-manifest-v0.51.0-rc.1.md.minisig
```

Key: `iode-release-1`, fingerprint `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`, key path `$HOME/.minisign/iode-release-1.pub`.
