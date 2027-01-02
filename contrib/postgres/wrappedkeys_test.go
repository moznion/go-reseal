package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/moznion/go-reseal/contrib/postgres"
)

// The signature a provider of real keys reads wrapped keys with.
var _ func(context.Context, string) ([]byte, error) = (*postgres.WrappedKeyStore)(nil).Load

func TestWrappedKeyStoreArguments(t *testing.T) {
	ctx := context.Background()
	if s, err := postgres.NewWrappedKeyStore(nil); !errors.Is(err, postgres.ErrInvalidArgument) || s != nil {
		t.Fatalf("nil database: %v", err)
	}
	fake := &fakeDB{}
	s, err := postgres.NewWrappedKeyStore(sql.OpenDB(fake), postgres.InSchema("reseal"))
	if err != nil {
		t.Fatal(err)
	}
	w := []byte{1}
	for name, id := range map[string]string{"empty": "", "invalid UTF-8": "k\xff", "NUL": "k\x00k"} {
		if got, err := s.Load(ctx, id); !errors.Is(err, postgres.ErrInvalidArgument) || got != nil {
			t.Errorf("Load, %s: %v", name, err)
		}
		if err := s.Add(ctx, id, w); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Add, %s: %v", name, err)
		}
		if err := s.Replace(ctx, id, w, []byte{2}); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Replace, %s: %v", name, err)
		}
	}
	for name, wrapped := range map[string][]byte{"nil": nil, "empty": {}, "too large": make([]byte, 65537)} {
		if err := s.Add(ctx, "k1", wrapped); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Add, %s: %v", name, err)
		}
		if err := s.Replace(ctx, "k1", wrapped, w); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Replace, old %s: %v", name, err)
		}
		if err := s.Replace(ctx, "k1", w, wrapped); !errors.Is(err, postgres.ErrInvalidArgument) {
			t.Errorf("Replace, new %s: %v", name, err)
		}
	}
	if err := s.Replace(ctx, "k1", []byte{1, 2}, []byte{1, 2}); !errors.Is(err, postgres.ErrInvalidArgument) {
		t.Errorf("Replace by itself: %v", err)
	}
	if n := fake.queries.Load(); n != 0 {
		t.Fatalf("%d statements for arguments that need none", n)
	}

	// The driver's error is wrapped, and is none of the store's answers.
	broken := errors.New("connection lost")
	s, err = postgres.NewWrappedKeyStore(sql.OpenDB(&fakeDB{err: broken}), postgres.InSchema("reseal"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(ctx, "k1"); !errors.Is(err, broken) || errors.Is(err, postgres.ErrNoWrappedKey) || got != nil {
		t.Errorf("Load: %v", err)
	}
	if err := s.Add(ctx, "k1", w); err == nil || errors.Is(err, postgres.ErrWrappedKeyExists) || errors.Is(err, postgres.ErrInvalidArgument) {
		t.Errorf("Add: %v", err)
	}
	if err := s.Replace(ctx, "k1", w, []byte{2}); err == nil || errors.Is(err, postgres.ErrWrappedKeyChanged) || errors.Is(err, postgres.ErrInvalidArgument) {
		t.Errorf("Replace: %v", err)
	}
}
