package constant

import "time"

// InitialDialTimeout returns the total timeout requested for a cold dial.
// Zero means the ordinary dial timeout applies.
func InitialDialTimeout(adapter ProxyAdapter) time.Duration {
	if cold, ok := adapter.(interface{ InitialDialTimeout() time.Duration }); ok {
		return cold.InitialDialTimeout()
	}
	return 0
}
