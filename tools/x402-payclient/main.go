// x402-payclient is a test-network bot that pays anvil's x402 offers.
//
// It exists for one manual check before any real use of anvil's x402 gate:
// a real payment, signed by a real wallet, verified and settled by a real
// facilitator on a test network. Use a throwaway wallet that only ever holds
// test-network USDC. Never point it at a key that holds real funds.
//
//	x402-payclient -new-key payer.key          # writes a fresh key (mode 600), prints its address
//	x402-payclient -key payer.key -url http://127.0.0.1:18088/
package main

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	x402 "github.com/x402-foundation/x402/go/v2"
	x402http "github.com/x402-foundation/x402/go/v2/http"
	evm "github.com/x402-foundation/x402/go/v2/mechanisms/evm/exact/client"
	evmsigners "github.com/x402-foundation/x402/go/v2/signers/evm"
)

func main() {
	newKey := flag.String("new-key", "", "write a fresh private key to this file (mode 600) and print its address")
	keyFile := flag.String("key", "", "file holding the payer's hex private key")
	url := flag.String("url", "", "URL to fetch")
	ua := flag.String("ua", "anvil-testbot/1.0 (+bot)", "User-Agent to send; must look like a bot to anvil")
	noPay := flag.Bool("no-pay", false, "fetch without paying, to see the 402 offer")
	flag.Parse()

	if *newKey != "" {
		if err := writeKey(*newKey); err != nil {
			fail(err)
		}
		return
	}
	if *url == "" {
		fail(fmt.Errorf("-url is required"))
	}

	httpClient := http.DefaultClient
	if !*noPay {
		if *keyFile == "" {
			fail(fmt.Errorf("-key is required unless -no-pay is set"))
		}
		raw, err := os.ReadFile(*keyFile)
		if err != nil {
			fail(fmt.Errorf("read key: %w", err))
		}
		signer, err := evmsigners.NewClientSignerFromPrivateKey(strings.TrimSpace(string(raw)))
		if err != nil {
			fail(fmt.Errorf("load key: %w", err))
		}
		client := x402.Newx402Client().Register("eip155:*", evm.NewExactEvmScheme(signer, nil))
		httpClient = x402http.WrapHTTPClientWithPayment(http.DefaultClient, x402http.Newx402HTTPClient(client))
	}

	req, err := http.NewRequest(http.MethodGet, *url, nil)
	if err != nil {
		fail(err)
	}
	req.Header.Set("User-Agent", *ua)
	resp, err := httpClient.Do(req)
	if err != nil {
		fail(fmt.Errorf("request: %w", err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	fmt.Printf("status: %s\n", resp.Status)
	for _, h := range []string{"Payment-Required", "Payment-Response"} {
		if v := resp.Header.Get(h); v != "" {
			fmt.Printf("%s: %s\n", h, decode(v))
		}
	}
	fmt.Printf("body: %d bytes\n", len(body))
	if resp.StatusCode == http.StatusPaymentRequired && len(body) > 0 {
		fmt.Printf("body text: %s\n", strings.TrimSpace(string(body)))
	}
}

func writeKey(path string) error {
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := fmt.Fprintf(f, "0x%s\n", hex.EncodeToString(crypto.FromECDSA(key))); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("address: %s\n", crypto.PubkeyToAddress(*key.Public().(*ecdsa.PublicKey)).Hex())
	return nil
}

func decode(v string) string {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return "(not base64)"
	}
	return string(b)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "x402-payclient:", err)
	os.Exit(1)
}
