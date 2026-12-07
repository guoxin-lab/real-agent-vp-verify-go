// Package validity 提供闭区间时间窗校验工具。
package validity

import (
	"errors"
	"time"
)

var (
	ErrExpired     = errors.New("validity: now is after validUntil")
	ErrNotYetValid = errors.New("validity: now is before validFrom")
)

// CheckWindow 校验 now 是否落在 [from, until] 闭区间。
// from 或 until 为 zero value 时跳过对应边界。
func CheckWindow(now, from, until time.Time) error {
	if !from.IsZero() && now.Before(from) {
		return ErrNotYetValid
	}
	if !until.IsZero() && now.After(until) {
		return ErrExpired
	}
	return nil
}
