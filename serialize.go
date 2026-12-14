// Copyright (c) 2026 Tamás Gulácsi.
// Copyright (c) 2022 oreparaz
// Copyright (c) 2014 Coda Hale
//
// SPDX-License-Identifier: AGPL-3.0

package sskg

import (
	"crypto"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

var _ json.MarshalerTo = (*Seq)(nil)
var _ json.UnmarshalerFrom = (*Seq)(nil)

type serSeq struct {
	Alg   string `json:"alg"`
	Nodes []node `json:"nodes"`
}

func (s Seq) MarshalJSONTo(enc *jsontext.Encoder) error {
	return json.MarshalEncode(enc, serSeq{Nodes: s.nodes, Alg: s.alg.String()})
}

// UnmarshalJSON returns a hydrated state Seq from its JSON representation
func (s *Seq) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var tmp serSeq
	if err := json.UnmarshalDecode(dec, &tmp); err != nil {
		return err
	}

	s.nodes = tmp.Nodes
	var err error
	if s.alg, err = hashOf(tmp.Alg); err != nil {
		return err
	}
	s.new = s.alg.New
	s.size = s.alg.Size()
	return nil
}

func hashOf(s string) (crypto.Hash, error) {
	switch s {
	case "MD4":
		return crypto.MD4, nil
	case "MD5":
		return crypto.MD5, nil
	case "SHA-1":
		return crypto.SHA1, nil
	case "SHA-224":
		return crypto.SHA224, nil
	case "SHA-256":
		return crypto.SHA256, nil
	case "SHA-384":
		return crypto.SHA384, nil
	case "SHA-512":
		return crypto.SHA512, nil
	case "MD5+SHA1":
		return crypto.MD5SHA1, nil
	case "RIPEMD-160":
		return crypto.RIPEMD160, nil
	case "SHA3-224":
		return crypto.SHA3_224, nil
	case "SHA3-256":
		return crypto.SHA3_256, nil
	case "SHA3-384":
		return crypto.SHA3_384, nil
	case "SHA3-512":
		return crypto.SHA3_512, nil
	case "SHA-512/224":
		return crypto.SHA512_224, nil
	case "SHA-512/256":
		return crypto.SHA512_256, nil
	case "BLAKE2s-256":
		return crypto.BLAKE2s_256, nil
	case "BLAKE2b-256":
		return crypto.BLAKE2b_256, nil
	case "BLAKE2b-384":
		return crypto.BLAKE2b_384, nil
	case "BLAKE2b-512":
		return crypto.BLAKE2b_512, nil
	case "ML-DSA μ message representative":
		return crypto.MLDSAMu, nil
	default:
		return 0, fmt.Errorf("unknown hash %s", s)
	}
}
