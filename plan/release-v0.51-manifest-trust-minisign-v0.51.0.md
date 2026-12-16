# Signing manifest: agentkit/trust/minisign v0.51.0

The release notes beside this file are [`plan/release-v0.51.md`](release-v0.51.md). This manifest is the
retrospective record of the nested module's tag: which commit it names, which module zip hashes belong to it,
and the exact commands the owner (Carl) runs to sign and to verify. Nothing here is signed yet.

## The tag

| | |
|---|---|
| tag | `trust/minisign/v0.51.0` |
| module | `github.com/iodesystems/agentkit/trust/minisign` (subdirectory `trust/minisign`) |
| version | `v0.51.0` |
| commit | `305e133a4fcbaddb4b5f7b09852a6fbcf52bf7dd` |
| ref the module was fetched from | `refs/tags/trust/minisign/v0.51.0` |

The nested module's tag is one commit behind the root `v0.51.0` tag's commit (`7802ca126…`): it names
`main@305e133a4`, the tip the nested module was cut at.

## The module-zip h1: lines (measured)

Measured by `go mod download -json github.com/iodesystems/agentkit/trust/minisign@v0.51.0`, run in this
checkout at `main@1f8527ad3` on 2026-12-16. The version resolved, so the tag is published and these are the
hashes a consumer's `go.sum` will hold:

```
Sum:      h1:mLbwPwAEJL3GD/XYZ4BfKnmvSPeuckGgoDdMxpxL8z8=
GoModSum: h1:ISLW5Br9vekq+tdzpB7XeqU9tnJMMxHUZ9YDbeVUfks=
```

Re-measure with:

```sh
go mod download -json github.com/iodesystems/agentkit/trust/minisign@v0.51.0
```

## The owner's signing commands

The key is `iode-release-1`, id `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`. That id and key are as claimed to the agent;
**confirm both against your own key file before signing** — no key material is in this repository, and the
key path below is the owner's file, not one the tree knows.

`--product` names the product whose key trust holds; `agentkit` signs the root module's tags. If trust holds
the nested module's key under a different product name, substitute it here — the name has to be one trust
knows, and only the owner can say which that is.

```sh
trust-sign request \
  --product agentkit \
  --version v0.51.0 \
  -m plan/release-v0.51-manifest-trust-minisign-v0.51.0.md \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -x plan/release-v0.51-manifest-trust-minisign-v0.51.0.md.minisig \
  --reason "signing manifest for the agentkit/trust/minisign v0.51.0 tag"
```

Verify it, with the key named and never read from the current directory:

```sh
trust-sign verify \
  -p "$HOME/.minisign/iode-release-1.pub" \
  -m plan/release-v0.51-manifest-trust-minisign-v0.51.0.md \
  -x plan/release-v0.51-manifest-trust-minisign-v0.51.0.md.minisig
```

Or verify by fingerprint alone, with no key file on disk:

```sh
trust-sign verify \
  -P RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ \
  -m plan/release-v0.51-manifest-trust-minisign-v0.51.0.md \
  -x plan/release-v0.51-manifest-trust-minisign-v0.51.0.md.minisig
```

Key: `iode-release-1`, fingerprint `3DA91297622A0607`, public key
`RWQHBipilxKpPZso4UeqaeCVImrvDh1hVAn6Y2D1A4GZhwji05Nv8NvQ`, key path `$HOME/.minisign/iode-release-1.pub`.
