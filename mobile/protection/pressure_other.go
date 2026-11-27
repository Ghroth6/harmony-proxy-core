//go:build !linux

package protection

import "syscall"

// OHOS builds target Linux. Host platforms without that descriptor model
// retain their own socket allocation behavior.
func checkDescriptorBudget(syscall.RawConn) error { return nil }
