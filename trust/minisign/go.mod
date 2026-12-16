module github.com/iodesystems/agentkit/trust/minisign

go 1.27.5

require (
	github.com/iodesystems/agentkit v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.62.0
)

require golang.org/x/sys v0.51.0 // indirect

replace github.com/iodesystems/agentkit => ../..
