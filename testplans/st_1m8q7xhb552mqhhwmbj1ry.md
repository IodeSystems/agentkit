# Test plan: st_1m8q7xhb552mqhhwmbj1ry

The declared check (`go vet ./...`) passes and the files this change touches are gofmt-clean.

```sh
set -e
unformatted=$(gofmt -l agent/outputbudget.go agent/outputbudget_test.go agent/session.go)
if [ -n "$unformatted" ]; then echo "gofmt needed: $unformatted"; exit 1; fi
go vet ./...
echo "gofmt clean; vet clean"
```

The named tests pass: `TestOutputBudgetPerEndpoint` (window − prompt − reserve per endpoint, same helper instance serving two endpoints with different windows), `TestOutputBudgetAbsenceAddsNothing` (no budget declared → no max_tokens added, length-cut reply delivered unchanged), `TestOutputBudgetHostCapWins`, `TestOutputBudgetReserveAndFullWindow`. Each is asserted present and passing in the run log; any FAIL fails the block.

```sh produces=outputbudget.log inputs=agent/outputbudget.go,agent/outputbudget_test.go,agent/session.go
set -e
go test ./agent -run 'TestOutputBudget' -v -count=1 > "$OUT/outputbudget.log" 2>&1
for t in TestOutputBudgetPerEndpoint TestOutputBudgetAbsenceAddsNothing TestOutputBudgetHostCapWins TestOutputBudgetReserveAndFullWindow; do
  grep -q -- "--- PASS: $t" "$OUT/outputbudget.log" || { echo "MISSING: $t"; exit 1; }
done
if grep -q -- "--- FAIL" "$OUT/outputbudget.log"; then echo "a test failed"; exit 1; fi
echo "all 4 output-budget tests pass"
```
