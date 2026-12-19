//go:build copa_workers

package discovery

import _ "embed"

// These are compiled from this checkout by `make lifecycle-workers`. The
// helper itself is built without this tag, so it never embeds another helper.
//
//go:embed workerbin/amd64.gz
var linuxAMD64 []byte

//go:embed workerbin/arm64.gz
var linuxARM64 []byte

func init() {
	bundledWorkers = map[string][]byte{"amd64": linuxAMD64, "arm64": linuxARM64}
}
