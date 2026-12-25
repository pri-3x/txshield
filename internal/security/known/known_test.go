package known

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// A typing mistake in an address would silently trust the wrong contract.
func TestAddressesAreChecksummed(t *testing.T) {
	n := 0
	for _, list := range contracts {
		for a, c := range list {
			n++
			if c.Name == "" || c.Bridge && !c.Deposits {
				t.Errorf("%s: incomplete entry %+v", a, c)
			}
		}
	}
	if n != len(raw) {
		t.Errorf("%d entries, %d in the source: an address is listed twice", n, len(raw))
	}
	for a := range raw {
		if common.HexToAddress(a).Hex() != a {
			t.Errorf("%s fails its checksum; it should be %s", a, common.HexToAddress(a).Hex())
		}
	}
}
