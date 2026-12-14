// Copyright (c) 2026 Tamás Gulácsi.
// Copyright (c) 2022 oreparaz
// Copyright (c) 2014 Coda Hale
//
// SPDX-License-Identifier: AGPL-3.0

package sskg_test

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	"math/rand"
	"testing"
	"time"

	"github.com/UNO-SOFT/sskg"
)

func TestNext(t *testing.T) {
	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	for range 10000 {
		seq.Next()
	}

	if v := seq.Key(32); !bytes.Equal(expected, v) {
		t.Errorf("Key was %#v, but expected %#v", v, expected)
	}
}

func TestSeek(t *testing.T) {
	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	seq.Seek(10000)

	if v := seq.Key(32); !bytes.Equal(expected, v) {
		t.Errorf("Key was %#v, but expected %#v", v, expected)
	}
}

func TestSeekTooFar(t *testing.T) {
	defer func() {
		e := recover()
		if e != "keyspace exhausted" {
			t.Errorf("Unexpected error: %+v", e)
			panic(e)
		}
	}()

	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	seq.Seek(1 << 33)

	t.Fatal("expected to exhaust the keyspace")
}

func assertEqualSeq(t *testing.T, s1 sskg.Seq, s2 sskg.Seq) {
	v1 := s1.Key(32)
	v2 := s2.Key(32)
	if !bytes.Equal(v1, v2) {
		t.Errorf("not equal %+v != %v", v1, v2)
	}
}

func TestSuperseek(t *testing.T) {
	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	seq.Seek(10000)

	seq2 := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	seq2.Seek(5000)
	seq2.Seek(5000)

	seq3 := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	for range 10 {
		seq3.Seek(1000)
	}

	assertEqualSeq(t, seq, seq2)
	assertEqualSeq(t, seq, seq3)
}

func helperTestSuperseekRandom(t *testing.T) {
	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	seq2 := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)

	count := 0
	for i := 0; i < rand.Intn(10); i++ {
		n := rand.Intn(1000)
		count += n
		seq2.Seek(n)
	}
	seq.Seek(count)
	assertEqualSeq(t, seq, seq2)
}

func TestSuperseekRandom(t *testing.T) {
	rand.Seed(time.Now().UnixNano())
	for range 10000 {
		helperTestSuperseekRandom(t)
	}
}

func BenchmarkNext(b *testing.B) {
	seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
	b.ResetTimer()
	b.ReportAllocs()

	for b.Loop() {
		seq.Next()
	}
}

func BenchmarkNext1000(b *testing.B) {
	b.ReportAllocs()

	for b.Loop() {
		seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
		for range 1000 {
			seq.Next()
		}
	}
}

func BenchmarkSeek1000(b *testing.B) {
	b.ReportAllocs()

	for b.Loop() {
		seq := sskg.New(crypto.SHA256, make([]byte, 32), 1<<32)
		seq.Seek(1000)
	}
}

var (
	expected = []byte{
		0x46, 0x36, 0x7f, 0x8f, 0x2b, 0x62, 0xc8, 0x4d, 0x8d, 0x40, 0xb5, 0x36,
		0x7b, 0xac, 0x77, 0xc8, 0xae, 0xb2, 0xde, 0x72, 0x7e, 0x50, 0xb5, 0x1a,
		0x9e, 0xae, 0x22, 0xa3, 0xe0, 0x21, 0xb4, 0x6f,
	}
)
