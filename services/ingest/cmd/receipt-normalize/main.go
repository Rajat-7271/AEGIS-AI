// receipt-normalize converts one committed Windows receipt using the ingest normalizer.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/beenuar/aisoc/services/ingest/internal/config"
	"github.com/beenuar/aisoc/services/ingest/internal/normalizer"
)

func run() error {
	var event normalizer.RawEvent
	input := json.NewDecoder(io.LimitReader(os.Stdin, 16384))
	if err := input.Decode(&event); err != nil {
		return err
	}
	if err := input.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("expected one receipt")
	}
	if event.ConnectorType != "windows_event" || event.SourceFormat != "raw_json" {
		return fmt.Errorf("expected the Windows receipt envelope")
	}
	n, err := normalizer.New(&config.Config{NormalizerMode: "strict"})
	if err != nil {
		return err
	}
	result, err := n.Normalize(&event)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Windows receipt normalization failed")
		os.Exit(1)
	}
}
