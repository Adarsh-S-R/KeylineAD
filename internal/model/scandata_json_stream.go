//go:build go1.27

package model

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// MarshalJSONTo is the encoding/json/v2 form of MarshalJSON. Without it v2 calls MarshalJSON,
// which builds the whole scan as one []byte before anything is written.
func (d ScanData) MarshalJSONTo(enc *jsontext.Encoder) error {
	out, err := d.shared()
	if err != nil {
		return err
	}
	return json.MarshalEncode(enc, out)
}
