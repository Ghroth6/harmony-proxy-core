//go:build ohos

package log

import (
	"github.com/metacubex/mihomo/component/localtime"
	"github.com/sirupsen/logrus"
)

type deviceTimeHook struct{}

func (deviceTimeHook) Levels() []logrus.Level { return logrus.AllLevels }

func (deviceTimeHook) Fire(entry *logrus.Entry) error {
	entry.Time = localtime.At(entry.Time)
	return nil
}

func init() { logrus.AddHook(deviceTimeHook{}) }
