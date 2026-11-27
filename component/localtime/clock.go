// Package localtime projects core timestamps into the system zone without
// changing the instant or the Go process's shared time.Local pointer.
package localtime

import (
	"sync/atomic"
	"time"
)

var current = systemClock{zoneName: platformZoneName}

// At projects an instant into the current device zone for display.
// Outside OHOS the original time is preserved.
func At(t time.Time) time.Time { return current.at(t) }

type systemClock struct {
	zoneName func() string
	last     atomic.Pointer[time.Location]
}

func (c *systemClock) at(t time.Time) time.Time {
	if c.zoneName == nil || t.IsZero() {
		return t
	}
	name := c.zoneName()
	if name == "" || name == "Local" {
		return t.UTC()
	}
	zone := c.last.Load()
	if zone == nil || zone.String() != name {
		var err error
		zone, err = time.LoadLocation(name)
		if err != nil {
			return t.UTC()
		}
		c.last.Store(zone)
	}
	return t.In(zone)
}
