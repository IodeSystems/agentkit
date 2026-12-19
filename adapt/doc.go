// Package adapt makes one best request work on whatever serves it.
//
// The rule (Carl, 2026-12-19): a client always sends the best request it can
// build, and the request is adjusted to what actually answers, at one of two
// places:
//
//	at the route  a gateway (corrallm) that knows the final backend applies
//	              the transform before it forwards, keyed on that backend's
//	              fingerprint, so the request never fails and is never retried
//	at the retry  a client talking straight to an endpoint (OpenRouter, a bare
//	              llama-server, vLLM) applies the same transform from what it
//	              learned: a refusal, a probe, the server's own /props
//
// Both sides import this module, so a fix to a detector or a transform reaches
// every consumer as a dependency upgrade, with no host code to change. It is
// its own module (tags adapt/vX.Y.Z) and stdlib only, so a gateway takes it
// without taking the rest of agentkit.
//
// What a verdict is about is named by a Fingerprint: the build, weights and
// template that answered, not the model's name. A name is reused across packs
// (the same id served a Qwen4 pack and then its Swift finetune), so a verdict
// keyed on a name outlives the thing it describes; one keyed on the
// fingerprint goes stale exactly when what answers changes.
//
// The first transform is reasoning replay: an assistant message's earlier
// reasoning (reasoning_content, reasoning, reasoning_details) sent back within
// a tool loop. A model whose template renders it plans from it; one whose
// template ignores it gets an identical prompt either way; one whose API
// refuses it answers 400. So the best request carries it, and the route or the
// retry removes it where it refuses (or, to save bytes, where it is ignored).
package adapt
