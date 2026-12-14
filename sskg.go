// Copyright (c) 2026 Tamás Gulácsi.
// Copyright (c) 2022 oreparaz
// Copyright (c) 2014 Coda Hale
//
// SPDX-License-Identifier: AGPL-3.0

// Package sskg provides a Go implementation of Seekable Sequential Key
// Generators (SSKGs). Specifically, this package provides an HKDF-based
// implementation of a binary tree-based SSKG as described by Marson and
// Poettering (https://eprint.iacr.org/2014/479.pdf) which features fast key
// advancing (~6μs) and low memory usage (O(log N)).
//
// An example of SSKG usage is cryptographically protected local logs. In this
// scenario, logs on a computer are secured via MACs. If the MAC key is
// constant, an attacker can extract the key and forge or modify log entries in
// the past.
//
// The traditional solution to this is to use a foward-secure solution like a
// hash chain, but this presents a large computational expense to auditors: in
// order to verify the MAC using the Nth key, the auditor must calculate N-1
// hashes, which may be cumbersome. An SSKG, in contrast, allows quickly seeking
// forward to arbitrary points of time (specifically, Marson and Poettering's
// tree-based SSKG can perform O(log N) seeks).
package sskg

import (
	"crypto"
	"crypto/hkdf"
	"hash"
	"math"
)

// A Seq is a sequence of forward-secure keys.
type Seq struct {
	new   func() hash.Hash
	nodes []node
	alg   crypto.Hash
	size  int
}

// New creates a new Seq with the given hash algorithm, seed, and maximum number
// of keys.
func New(alg crypto.Hash, seed []byte, maxKeys uint) Seq {
	size := alg.Size()
	f := alg.New
	return Seq{
		alg:  alg,
		size: size,
		new:  f,
		nodes: []node{{
			K: prf(f, size, []byte("seed"), seed),
			H: uint(math.Ceil(math.Log2(float64(maxKeys) + 1))),
		}},
	}
}

// Key returns the Seq's current key of the given size.
func (s *Seq) Key(size int) []byte {
	return prf(s.new, size, []byte("key"), s.nodes[len(s.nodes)-1].K)
}

// Next advances the Seq's current key to the next in the sequence.
//
// (In the literature, this function is called Evolve.)
func (s *Seq) Next() {
	k, h := s.pop()

	if h > 1 {
		s.push(prf(s.new, s.size, right, k), h-1)
		s.push(prf(s.new, s.size, left, k), h-1)
	}
}

// Seek moves the Seq to the N-th key without having to calculate all of the
// intermediary keys. It is equivalent to, but faster than, N invocations of
// Next().
func (s *Seq) Seek(n int) {
	k, h := s.pop()

	delta := n
	for delta >= (1<<h)-1 && len(s.nodes) > 0 {
		delta -= (1 << h) - 1
		k, h = s.pop()
	}
	n = delta

	for n > 0 {
		h--

		if h <= 0 {
			panic("keyspace exhausted")
		}

		pow := 1 << h
		if n < pow {
			s.push(prf(s.new, s.size, right, k), h)
			k = prf(s.new, s.size, left, k)
			n--
		} else {
			k = prf(s.new, s.size, right, k)
			n -= pow
		}
	}

	s.push(k, h)
}

func (s *Seq) pop() ([]byte, uint) {
	node := s.nodes[len(s.nodes)-1]
	s.nodes = s.nodes[:len(s.nodes)-1]
	return node.K, node.H
}

func (s *Seq) push(k []byte, h uint) {
	s.nodes = append(s.nodes, node{K: k, H: h})
}

type node struct {
	K []byte `json:"k"`
	H uint   `json:"h"`
}

var (
	right = []byte("right")
	left  = []byte("left")
)

func prf(alg func() hash.Hash, size int, label, seed []byte) []byte {
	b, err := hkdf.Key(alg, seed, nil, string(label), size)
	if err != nil {
		panic(err) // FIPS or key size
	}
	return b
}
