package catalog

import (
	"context"
	"os"
	"strings"
	"testing"
)

// These tests need a throwaway database. Set SSH_VAULT_TEST_PG to its URI,
// for example postgresql://postgres@127.0.0.1:55432/orangevault_test.
// Every table the schema makes is emptied first.
func testDB(t *testing.T) DB {
	t.Helper()
	uri := os.Getenv("SSH_VAULT_TEST_PG")
	if uri == "" {
		t.Skip("SSH_VAULT_TEST_PG not set")
	}
	d := DB{URI: uri}
	ctx := context.Background()
	if err := d.InitSchema(ctx); err != nil {
		t.Fatal(err)
	}
	// The schema is safe to apply twice, as the bash version did on each
	// Host & Publish.
	if err := d.InitSchema(ctx); err != nil {
		t.Fatal("second InitSchema:", err)
	}
	if err := d.ExecScript(ctx, "TRUNCATE hosted_items, remote_requests, audit_log RESTART IDENTITY"); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestCatalogRoundTrip(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	if !d.Ping(ctx) {
		t.Fatal("ping failed")
	}
	evil := "x'); DROP TABLE vault_hosted_items; --"
	items := []HostedItem{
		{Owner: "matt", Name: "song.mp3", Path: "/home/m/Music/song.mp3", Type: "media", Size: 4096},
		{Owner: "matt", Name: "notes.txt.v512", Path: "/home/m/notes.txt.v512", Type: "file", Encrypted: true, Epoch: 3, Size: 77},
		{Owner: evil, Name: evil, Path: "/tmp/" + evil, Type: "file"},
	}
	for _, it := range items {
		if err := d.Publish(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	tab, err := d.ListHosted(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.Rows) != 3 {
		t.Fatalf("want 3 rows, got %d:\n%s", len(tab.Rows), tab.Format())
	}
	out := tab.Format()
	if !strings.Contains(out, "song.mp3") || !strings.Contains(out, "(3 rows)") {
		t.Errorf("unexpected table:\n%s", out)
	}
	media, err := d.ListMedia(ctx)
	if err != nil || len(media.Rows) != 1 {
		t.Fatalf("media list: %v %v", err, media)
	}
	p, enc, found, err := d.Item(ctx, 2)
	if err != nil || !found || !enc || p != "/home/m/notes.txt.v512" {
		t.Fatalf("Item(2) = %q %v %v %v", p, enc, found, err)
	}
	p, _, found, _ = d.Item(ctx, 3)
	if !found || p != "/tmp/"+evil {
		t.Fatalf("quoted path came back as %q", p)
	}
	if _, _, found, _ := d.Item(ctx, 99); found {
		t.Fatal("Item(99) found")
	}
}

func TestApprovalFlow(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	if ok, _ := d.Approved(ctx, "matt", "shell"); ok {
		t.Fatal("approved before any request")
	}
	if err := d.RequestControl(ctx, "matt", "shell", ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.Approved(ctx, "matt", "shell"); ok {
		t.Fatal("pending request counted as approved")
	}
	changed, err := d.SetRequest(ctx, 1, "approved")
	if err != nil || !changed {
		t.Fatalf("SetRequest: %v %v", changed, err)
	}
	if ok, _ := d.Approved(ctx, "matt", "shell"); !ok {
		t.Fatal("approval not seen")
	}
	if ok, _ := d.Approved(ctx, "matt", "tmux"); ok {
		t.Fatal("approval for shell opened tmux")
	}
	if changed, _ := d.SetRequest(ctx, 42, "approved"); changed {
		t.Fatal("SetRequest on a missing id reported a change")
	}
	reqs, err := d.ListRequests(ctx)
	if err != nil || len(reqs.Rows) != 1 {
		t.Fatalf("ListRequests: %v %v", err, reqs)
	}
	d.Audit(ctx, "matt", "REMOTE_APPROVE", "#1")
	v, err := d.Query(ctx, "SELECT count(*) FROM audit_log WHERE event_type = $1", "REMOTE_APPROVE")
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := v.Value(); s != "1" {
		t.Fatalf("audit rows = %q", s)
	}
	if _, err := d.Backends(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdatePubkey(ctx, "matt", "ssh-ed25519 AAAA test", 3); err != nil {
		t.Fatal(err)
	}
}

func TestUnreachable(t *testing.T) {
	d := DB{URI: "postgresql://nobody@127.0.0.1:1/none"}
	if d.Ping(context.Background()) {
		t.Fatal("ping to a closed port succeeded")
	}
}
