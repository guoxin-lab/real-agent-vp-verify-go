package vpsdk_test

import (
	"context"
	"errors"
	"flag"
	"testing"
	"time"

	vpsdk "realagent/vp-sdk"
)

// 端到端验证 flag 集合。用法:
//
//	go test -v -vp='<VP SD-JWT>' -issuer-pub='<issuer 公钥 hex>'
//	go test -v -vp='<VP SD-JWT>' -issuer-pub='<issuer 公钥 hex>' -nonce='<期望 nonce>' -aud='<期望 aud>' -validity-at='now'
//
// -issuer-pub 必填,须与签发方当前配置的公钥一致。
// -validity-at 接受 "now" 或 RFC3339 字符串(如 2026-07-21T01:32:00Z);空则跳过时间校验。
var (
	vpFlag         = flag.String("vp", "", "VP SD-JWT to verify end-to-end")
	issuerPubFlag  = flag.String("issuer-pub", "", "issuer public key hex (required with -vp)")
	nonceFlag      = flag.String("nonce", "", "expected nonce (empty=skip)")
	audFlag        = flag.String("aud", "", "expected aud (empty=skip)")
	validityAtFlag = flag.String("validity-at", "", "validity reference time: 'now' or RFC3339 (empty=skip)")
)

// TestVerifyVP 入口测试:用 flag 传入的真实 VP 跑完整 VerifyVP。
// 成功时打印解析出的关键字段(配合 go test -v 查看)。
func TestVerifyVP(t *testing.T) {
	if *vpFlag == "" {
		// 半截参数:传了 -issuer-pub/-nonce/-aud/-validity-at 但漏了 -vp,大概率是误操作,报错而不是静默 skip
		if *issuerPubFlag != "" || *nonceFlag != "" || *audFlag != "" || *validityAtFlag != "" {
			t.Fatal("-vp is empty but -issuer-pub/-nonce/-aud/-validity-at are set; did you forget -vp=<vp-sd-jwt>?")
		}
		t.Skip("pass -vp=<vp-sd-jwt> -issuer-pub=<issuer-public-key-hex> to run end-to-end VP verification")
	}
	if *issuerPubFlag == "" {
		t.Fatal("-issuer-pub is required: pass the issuer public key currently configured (hex)")
	}

	opts := buildOpts(t)

	res, err := vpsdk.VerifyVP(context.Background(), *vpFlag, *issuerPubFlag, opts...)
	if err != nil {
		var ve *vpsdk.VerifyError
		if errors.As(err, &ve) {
			t.Fatalf("VerifyVP failed: stage=%s reason=%s field=%q: %s",
				ve.Stage, ve.Reason, ve.Field, ve.Message)
		}
		t.Fatalf("VerifyVP failed: %v", err)
	}

	// 结构性断言
	if res.Holder == "" {
		t.Errorf("Holder is empty")
	}
	if res.InnerVC == nil {
		t.Fatalf("InnerVC is nil")
	}

	// 打印解析结果供人工检查(go test -v 可见)
	t.Logf("PASS")
	t.Logf("  Holder:   %s", res.Holder)
	t.Logf("  Nonce:    %s", res.Nonce)
	t.Logf("  Aud:      %s", res.Aud)
	if res.IssuedAt != nil {
		t.Logf("  IAT:      %s", res.IssuedAt.UTC())
	}
	if res.ExpiresAt != nil {
		t.Logf("  EXP:      %s", res.ExpiresAt.UTC())
	}
	if res.InnerVC != nil {
		t.Logf("  Inner VC:")
		t.Logf("    Issuer:     %s", res.InnerVC.Issuer)
		if res.InnerVC.ValidFrom != nil {
			t.Logf("    ValidFrom:  %s", res.InnerVC.ValidFrom.UTC())
		}
		if res.InnerVC.ValidUntil != nil {
			t.Logf("    ValidUntil: %s", res.InnerVC.ValidUntil.UTC())
		}
		t.Logf("    Subject:    %v", res.InnerVC.CredentialSubject)
	}
}

// buildOpts 把命令行 flag 转成 Option 列表(空 flag 对应的项被跳过)。
func buildOpts(t *testing.T) []vpsdk.Option {
	t.Helper()
	var opts []vpsdk.Option
	if *nonceFlag != "" {
		opts = append(opts, vpsdk.WithNonce(*nonceFlag))
	}
	if *audFlag != "" {
		opts = append(opts, vpsdk.WithAud(*audFlag))
	}
	if *validityAtFlag != "" {
		var at time.Time
		if *validityAtFlag == "now" {
			at = time.Now()
		} else {
			parsed, err := time.Parse(time.RFC3339, *validityAtFlag)
			if err != nil {
				t.Fatalf("bad -validity-at %q: %v (use 'now' or RFC3339 like 2026-07-21T01:32:00Z)", *validityAtFlag, err)
			}
			at = parsed
		}
		opts = append(opts, vpsdk.WithValidityAt(at))
	}
	return opts
}
