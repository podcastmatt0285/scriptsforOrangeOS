package door

import "testing"

func TestWordList(t *testing.T) {
	if len(words) != 256 {
		t.Fatalf("word list has %d words, want 256", len(words))
	}
	seen := map[string]bool{}
	for _, w := range words {
		if seen[w] {
			t.Fatalf("duplicate word %q", w)
		}
		seen[w] = true
	}
}
