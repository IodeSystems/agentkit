package secretstore

import (
	"context"
	"fmt"

	"github.com/iodesystems/agentkit/isolation"
)

// Env resolves "env:NAME" from this process's environment.
func Env() isolation.SecretResolver { return unbuilt("Env") }

// File resolves "file:<path>" for a path inside dir.
func File(dir string) isolation.SecretResolver { return unbuilt("File") }

// OnePassword resolves "op://vault/item/field" with `op read` under
// account.
func OnePassword(account string) isolation.SecretResolver { return unbuilt("OnePassword") }

type unbuilt string

func (u unbuilt) Resolve(ctx context.Context, ref string) (map[string]string, error) {
	return nil, fmt.Errorf("secretstore: %s: %w (design §9)", string(u), isolation.ErrNotImplemented)
}
