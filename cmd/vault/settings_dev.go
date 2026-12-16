//go:build !sealedprod

package main

func init() { allowedHostSettings["NEXQLOUD_ALLOW_PASSKEY_RESET"] = true }
