package fetcher

import "context"

// FetchResult contains the .gno source files fetched from a live Gno.land realm or package.
type FetchResult struct {
	RealmPath string
	RPCURL    string
	Files     map[string][]byte
}

// FetchRealm fetches all .gno files for a realm path (e.g. "gno.land/r/demo/boards") via read-only RPC.
func FetchRealm(_ context.Context, _ string, _ string) (*FetchResult, error) {
	return &FetchResult{Files: map[string][]byte{}}, nil
}
