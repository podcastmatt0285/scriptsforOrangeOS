package door

import (
	"fmt"
	"testing"
	"time"
)

// TestGateCountsStayBounded sends bad packets from many addresses. The
// host keeps a bounded number of them and forgets them once their minute
// is over, unless it is still ignoring them.
func TestGateCountsStayBounded(t *testing.T) {
	h := &Host{counts: map[string]*ipCount{}}
	for i := 0; i < maxCounted+500; i++ {
		h.strike(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
	}
	if len(h.counts) != maxCounted {
		t.Fatalf("tracking %d addresses, want %d", len(h.counts), maxCounted)
	}
	for i := 0; i <= badPerMinute; i++ {
		h.strike("10.0.0.0")
	}
	if !h.ignored("10.0.0.0") {
		t.Fatal("a flooding address isn't ignored")
	}
	later := time.Now().Add(2 * time.Minute)
	h.mu.Lock()
	h.pruneCounts(later)
	n := len(h.counts)
	h.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d addresses left after their minute, want only the ignored one", n)
	}
	h.mu.Lock()
	h.pruneCounts(time.Now().Add(ignoreFor + time.Minute))
	n = len(h.counts)
	h.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d addresses left after the ignore time", n)
	}
}
