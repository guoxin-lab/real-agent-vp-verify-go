# Real-Agent VP 验证 SDK(Go)

**VP (Verifiable Presentation) 验证** Go SDK。

## 安装

把本目录源码放到使用方项目的 `third_party/real-agent-vp-verify-go/`,在使用方 `go.mod` 里加:

```
require realagent/vp-sdk v1.0.0

replace realagent/vp-sdk => ./third_party/real-agent-vp-verify-go
```

## 环境要求

- Go 1.26.3+(`go.mod` 声明 `go 1.26.3`)

## 签名验证模型

没有 resolver,公钥来源固定:

- **VP 签名**:holder 公钥取自 VP JWT header 的 `kid`,该 `kid` 必须本身就是未压缩 SM2 公钥 hex。
- **内层 VC 签名**:使用编译期写死的 issuer 公钥(`internal/codec/issuer.go`),不可配置,只认该 issuer。
- **VC disclosure 位置**:内层 VC 的 disclosure digest 需出现在 VC JWT payload 的顶层 `_sd` 中。
- `kid` / `holder` / `issuer` 都不做 DID 解析,使用方如需要 DID 归属校验,请拿到结果后自行处理。

## 验证VP

```go
import (
    "context"
    "time"

    vpsdk "realagent/vp-sdk"
)

res, err := vpsdk.VerifyVP(ctx, 
    vpSdJwt,                          // 待验证的VP原文
    vpsdk.WithNonce(expectedNonce),   // 期望 nonce;"" 则跳过,非空时校验 VP.payload.nonce 一致
    vpsdk.WithAud(expectedAud),       // 期望 audience;"" 则跳过,非空时校验 VP.payload.aud 一致
    vpsdk.WithValidityAt(time.Now()), // 时间校验参考点;不调用则跳过所有时间校验(VP iat/exp、VC validFrom/validUntil、VP 时间窗落在 VC 窗内)
)
if err != nil {
    // 处理验证失败
}
// res.Holder / res.InnerVC.CredentialSubject / res.Nonce / ...
```

成功时 `res` 是 `*VPVerifyResult`,内含 holder、nonce、aud、iat/exp、所有 disclosures,以及递归验证后的 `InnerVC *VCVerifyResult`(含 issuer、validFrom/validUntil、subject 等)。

## 错误处理

失败统一返回 `*VerifyError`,用 `errors.As` 解包后按 `Reason` 分支:

```go
import "errors"

var ve *vpsdk.VerifyError
if errors.As(err, &ve) {
    switch ve.Reason {
    case vpsdk.ReasonSigInvalid:
        // 签名失败:可能是公钥不匹配或被篡改
    case vpsdk.ReasonValidityOutOfRange:
        // VC/VP 过期或未生效
    case vpsdk.ReasonHolderMismatch:
        // VP.holder 与内层 VC.subject.id 不一致
    case vpsdk.ReasonNonceMismatch:
        // nonce 不匹配(重放防护)
    case vpsdk.ReasonAudMismatch:
        // aud 不匹配(受众校验)
    case vpsdk.ReasonValidityWindowConflict:
        // VP 的 iat/exp 越过 VC 的 validFrom/validUntil 窗口
    }
    log.Printf("stage=%s field=%s: %s", ve.Stage, ve.Field, ve.Message)
}
```

完整 Reason 枚举见 `internal/api/error.go`。
