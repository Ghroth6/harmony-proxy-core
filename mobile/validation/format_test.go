package validation_test

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/mobile/validation"
)

func TestFormatReceiptReportsTheBoundaryOfMihomoDecode(t *testing.T) {
	input := []byte("mode: rule\nrules:\n  - MATCH,DIRECT\n")
	result := validation.Validate("fixture", input)
	if result.OperationID != "fixture" || result.InputDigest != "sha256:b5b6c946599ba24dcbd5ae949a411bf7322d8e2ccb5376eae4c8fe27a4fd1833" {
		t.Fatalf("receipt does not identify the tested bytes: %+v", result)
	}
	if result.Category != "incomplete" || len(result.Covered) != 1 || result.Covered[0] != "mihomo-format" || len(result.Uncovered) != 1 || result.Uncovered[0] != "semantic-validation" {
		t.Fatalf("format check overstated or omitted its coverage: %+v", result)
	}
}

func TestInvalidConfigurationDoesNotEchoPrivateInput(t *testing.T) {
	result := validation.Validate("fixture", []byte("port: private-fixture-value\n"))
	if result.Category != "invalid" || len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "FORMAT_INVALID" {
		t.Fatalf("bad configuration did not return a format error: %+v", result)
	}
	if strings.Contains(result.Diagnostics[0].Message, "private-fixture-value") {
		t.Fatal("format diagnostic disclosed the input")
	}
}
