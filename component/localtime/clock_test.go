package localtime

import (
	"testing"
	"time"
)

func TestLocalTimestampFollowsSystemZoneWithoutMovingTheInstant(t *testing.T) {
	zone := "Asia/Kathmandu"
	saved := current.zoneName
	t.Cleanup(func() { current.zoneName = saved })
	current.zoneName = func() string { return zone }
	now := time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC)
	check := func(at time.Time, want string) {
		t.Helper()
		got := At(at)
		if !got.Equal(at) || got.Format(time.RFC3339) != want {
			t.Fatalf("at %s: got %s, want %s", at, got.Format(time.RFC3339), want)
		}
	}
	check(now, "2026-03-08T12:45:00+05:45")
	zone = "America/New_York"
	check(now.Add(-time.Second), "2026-03-08T01:59:59-05:00")
	check(now, "2026-03-08T03:00:00-04:00")
	zone = ""
	check(now, "2026-03-08T07:00:00Z")
}
