package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestLoggerConcurrencyTruncationAndDroppedCount(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Emit(Event{
				Transport: "http",
				Principal: strings.Repeat("a", 800),
				Method:    "tools/call",
				Allowed:   true,
			})
		}()
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 20 {
		t.Fatalf("expected 20 NDJSON audit lines, got %d", len(lines))
	}
	var ev Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("invalid audit JSON: %v", err)
	}
	if len(ev.Principal) >= 600 {
		t.Errorf("expected oversized Principal to be truncated, got len=%d", len(ev.Principal))
	}

	fl := NewLogger(failWriter{})
	fl.Emit(Event{Method: "ping"})
	if fl.DroppedCount() != 1 {
		t.Errorf("expected DroppedCount=1 on write failure, got %d", fl.DroppedCount())
	}
}
