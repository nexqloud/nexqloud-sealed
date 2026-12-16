//go:build sealedprod

package main

import "net/http"

// Production builds have no passkey reset route at all.
func registerPasskeyReset(_ *http.ServeMux, _ *server) {}
