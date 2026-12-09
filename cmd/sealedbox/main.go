package main

import (
	"flag"
	"fmt"
	"os"

	pkgverify "nexqloud-sealed/pkg/verify"
)

func main() {
	challenge := flag.String("challenge", "", "expected freshness nonce (hex)")
	flag.Parse()

	args := flag.Args()
	if len(args) > 0 && args[0] == "verify" {
		args = args[1:]
	}
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "usage: sealedbox verify [--challenge <hex>] <receipt.json>\n")
		os.Exit(1)
	}

	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read receipt: %v\n", err)
		os.Exit(1)
	}

	catalog, err := pkgverify.LoadHardwareRootsCatalog()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load AMD roots: %v\n", err)
		os.Exit(1)
	}

	result := pkgverify.VerifySwapReceipt(data, pkgverify.VerifyOpts{
		ChallengeHex: *challenge,
		RootsCatalog: catalog,
	})

	if result.Error != "" {
		fmt.Fprintf(os.Stderr, "%s\n", result.Error)
		os.Exit(1)
	}

	fmt.Printf("schema:      %s\n", result.Schema)
	fmt.Printf("receipt_id:  %s\n", result.ReceiptID)
	fmt.Printf("log_index:   %s\n", result.LogIndex)
	fmt.Printf("overall_ok:  %v\n", result.OverallOK)
	for _, c := range result.Checks {
		status := "PASS"
		if !c.OK {
			status = "FAIL"
		}
		fmt.Printf("  [%s] %s: %s\n", status, c.Label, c.Detail)
	}

	if !result.OverallOK {
		os.Exit(1)
	}
}
