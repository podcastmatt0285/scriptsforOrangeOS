package door

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
)

// TestPGStore runs against a real Postgres when SSH_VAULT_TEST_PG holds its
// URI, for example postgresql://postgres@127.0.0.1:55433/postgres.
func TestPGStore(t *testing.T) {
	uri := os.Getenv("SSH_VAULT_TEST_PG")
	if uri == "" {
		t.Skip("set SSH_VAULT_TEST_PG to test against a real Postgres")
	}
	ctx := context.Background()
	s := PGStore{DB: catalog.DB{URI: uri}}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	id := "test-" + hex.EncodeToString(rnd[:])
	if err := s.Put(ctx, id, ModeTransfer, []byte{0, 1, 2, 255}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, id)
	if err != nil || string(got) != string([]byte{0, 1, 2, 255}) {
		t.Fatalf("Get = %v, %v", got, err)
	}
	live, err := s.Live(ctx)
	if err != nil || live == nil {
		t.Fatalf("Live: %v", err)
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, id); !errors.Is(err, ErrHoleGone) {
		t.Fatalf("after Delete: %v, want ErrHoleGone", err)
	}
}
