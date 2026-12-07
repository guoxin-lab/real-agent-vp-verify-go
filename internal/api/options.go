package api

import "time"

// VerifyConfig 是 Option 应用后的配置。
// 字段导出是因为兄弟包 internal/codec 需要读取;
// 根包 vpsdk 不再导出 VerifyConfig 类型本身,用户只能通过 With* 函数间接构造。
type VerifyConfig struct {
	Nonce            string
	Aud              string
	VerifyValidityAt *time.Time
}

// Option 用于向 VerifyVP/VerifyVC 传递可选参数。
type Option func(*VerifyConfig)

// WithNonce 期望的 nonce 值,空字符串(默认)表示跳过校验。
func WithNonce(nonce string) Option {
	return func(c *VerifyConfig) { c.Nonce = nonce }
}

// WithAud 期望的 aud 值,空字符串(默认)表示跳过校验。
func WithAud(aud string) Option {
	return func(c *VerifyConfig) { c.Aud = aud }
}

// WithValidityAt 指定校验有效期的时间点;不调用表示跳过所有时间校验。
func WithValidityAt(t time.Time) Option {
	return func(c *VerifyConfig) {
		tt := t
		c.VerifyValidityAt = &tt
	}
}

// NewConfig 应用所有 Option,返回不可空 *VerifyConfig。
func NewConfig(opts []Option) *VerifyConfig {
	c := &VerifyConfig{}
	for _, o := range opts {
		o(c)
	}
	return c
}
