package main

import "fmt"

// version is this build's identity. "dev" is the honest default for local
// builds nobody stamped; release.yml injects the tag (v stripped) and the CI
// docker-edge job injects "edge-<short-sha>" via the Dockerfile's VERSION
// build-arg. Keep the injection points in sync: .github/workflows/release.yml,
// .github/workflows/ci.yml (docker-edge), Dockerfile.
var version = "dev"

// runVersion prints the build identity and returns 0. Useful for support and
// dogfood ("which build produced this digest?") — every release binary and
// every edge image carries its own.
func runVersion() int {
	fmt.Printf("rackreport %s\n", version)
	return 0
}
