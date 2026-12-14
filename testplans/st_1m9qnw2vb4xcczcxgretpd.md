# Test plan: st_1m9qnw2vb4xcczcxgretpd

Check how `go list -deps` reports the securelink package's dependencies: whether the Standard field works, what a non-stdlib filter yields, and the package's own import path.

```sh
go list -deps -f '{{.ImportPath}} {{.Standard}}' ./securelink/ | awk '$2=="false"' || true
echo "---"
go list -deps ./securelink/ | wc -l
echo "---"
go list -f '{{.ImportPath}}' ./securelink/
```

The new guard test passes on the tree, the file is gofmt-clean, and `go vet` is happy. The test itself cannot pass vacuously: it asserts the package's own non-stdlib path is present and flagged, and that certainly-imported stdlib packages appear in the enumeration.

```sh
go test ./securelink/ -run TestSecurelinkAddsNoThirdPartyDependency -v
echo "---"
gofmt -l securelink/deps_test.go
echo "gofmt clean"
echo "---"
go vet ./securelink/
```

Format the new test file with gofmt and prove the whole securelink package is gofmt-clean, then re-run the guard test on the formatted file.

```sh
gofmt -w securelink/deps_test.go
left=$(gofmt -l securelink/)
if [ -n "$left" ]; then echo "STILL UNFORMATTED: $left"; exit 1; fi
echo "gofmt -l lists nothing"
go test ./securelink/ -run TestSecurelinkAddsNoThirdPartyDependency -count=1
```
