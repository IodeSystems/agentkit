package adapt

import "sync"

// Cache keeps one verdict per backend (a key the caller chooses: corrallm's
// served model name, a client's endpoint+model), with the fingerprint it was
// taken on. A verdict is returned only for the fingerprint it describes, so
// when what answers changes (a new build, new weights, a new template) the old
// verdict stops applying without anyone clearing it.
//
// It holds no policy of its own beyond Verdict.Outranks. A host that persists
// verdicts stores what Put reports as changed, and seeds them back with Put.
type Cache struct {
	mu sync.Mutex
	m  map[string]Verdict
}

// Get is key's verdict for fingerprint fp. A verdict taken on no fingerprint
// (a family row, an endpoint that sent none) applies to any fp; one taken on
// a fingerprint applies only to that fingerprint.
func (c *Cache) Get(key string, fp Fingerprint) (Verdict, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	if !ok || !v.Known() {
		return Verdict{}, false
	}
	if v.Fingerprint != "" && v.Fingerprint != fp {
		return Verdict{}, false
	}
	return v, true
}

// Put records v for key when it outranks what is held (Verdict.Outranks), and
// reports whether it did.
func (c *Cache) Put(key string, v Verdict) bool {
	if !v.Known() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]Verdict{}
	}
	if old, ok := c.m[key]; ok && !v.Outranks(old) {
		return false
	}
	c.m[key] = v
	return true
}

// All is every held verdict, for a host to show or store.
func (c *Cache) All() map[string]Verdict {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Verdict, len(c.m))
	for k, v := range c.m {
		out[k] = v
	}
	return out
}
