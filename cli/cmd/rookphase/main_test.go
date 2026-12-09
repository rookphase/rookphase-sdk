package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyReceiptValidAndTampered(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	payloadHash := hex.EncodeToString(sha256.New().Sum([]byte("test")))
	preimage := fmt.Sprintf("GENESIS|%d|%s|%s", 1, payloadHash, ts.Format(time.RFC3339Nano))
	sum := sha256.Sum256([]byte(preimage))
	chainHash := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, []byte(chainHash))

	doc := receiptBundleDoc{
		Workspace:          "demo",
		SignerPublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		Snapshots: []receiptSnapshot{{
			Seq:           1,
			Kind:          "scan_completed",
			PayloadSHA256: payloadHash,
			PrevChainHash: "GENESIS",
			ChainHash:     chainHash,
			SignatureB64:  base64.StdEncoding.EncodeToString(sig),
			CapturedAt:    ts,
		}},
	}
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.json")
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(validPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runVerifyReceiptCommand(validPath); code != 0 {
		t.Fatalf("expected valid bundle exit 0, got %d", code)
	}

	// Tamper with payload hash
	doc.Snapshots[0].PayloadSHA256 = "0000"
	tamperedPath := filepath.Join(dir, "tampered.json")
	rawBad, _ := json.Marshal(doc)
	_ = os.WriteFile(tamperedPath, rawBad, 0o600)
	if code := runVerifyReceiptCommand(tamperedPath); code == 0 {
		t.Fatalf("expected tampered bundle to fail verification")
	}
}
