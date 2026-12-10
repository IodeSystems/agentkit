# Test plan: st_1m9ay7jpq9429r30fbdgz9

The tree is gofmt-clean: this block runs `gofmt -w` over the one file the
review found unformatted (`llm/profiles_phrases_test.go`), then re-runs
`gofmt -l .` over the whole module; the block's final command is the emptiness
check, so the block fails if anything is still listed.

```sh
gofmt -w llm/profiles_phrases_test.go
echo "files gofmt -l still lists (want none):"
gofmt -l .
[ -z "$(gofmt -l .)" ]
```
