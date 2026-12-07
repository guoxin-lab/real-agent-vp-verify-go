// Package sm3 封装 SM3 摘要算法,统一返回大写 hex。
package sm3

import (
	"encoding/hex"
	"strings"

	"github.com/emmansun/gmsm/sm3"
)

// Digest 计算 SM3 摘要,返回 32 字节。
func Digest(data []byte) [32]byte {
	return sm3.Sum(data)
}

// HexDigest 计算 SM3 摘要并返回大写 hex 字符串。
func HexDigest(data []byte) string {
	sum := Digest(data)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
