package credentialupdate

import (
	"encoding/json"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

type Request struct {
	variant string
	value   any
	unit    bool
}

func PrimaryRemove() Request { return Request{variant: "primaryremove", unit: true} }
func PasswordQualityCheck(password string) Request {
	return Request{variant: "passwordqualitycheck", value: password}
}
func Password(password string) Request { return Request{variant: "password", value: password} }
func CancelMFAReg() Request            { return Request{variant: "cancelmfareg", unit: true} }
func TotpGenerate() Request            { return Request{variant: "totpgenerate", unit: true} }
func TotpVerify(code uint32, label string) Request {
	return Request{variant: "totpverify", value: []any{code, label}}
}
func TotpAcceptSHA1() Request         { return Request{variant: "totpacceptsha1", unit: true} }
func TotpRemove(label string) Request { return Request{variant: "totpremove", value: label} }
func BackupCodeGenerate() Request     { return Request{variant: "backupcodegenerate", unit: true} }
func BackupCodeRemove() Request       { return Request{variant: "backupcoderemove", unit: true} }
func PasskeyInit() Request            { return Request{variant: "passkeyinit", unit: true} }
func PasskeyFinish(label string, credential domain.RegisterPublicKeyCredential) Request {
	return Request{variant: "passkeyfinish", value: []any{label, credential}}
}
func PasskeyRemove(uuid string) Request { return Request{variant: "passkeyremove", value: uuid} }

func (r Request) MarshalJSON() ([]byte, error) {
	if r.unit {
		return json.Marshal(r.variant)
	}
	return json.Marshal(map[string]any{r.variant: r.value})
}

type updateBody struct {
	Request Request
	Token   domain.CUSessionToken
}

func (b updateBody) MarshalJSON() ([]byte, error) { return json.Marshal([]any{b.Request, b.Token}) }
func UpdateBody(request Request, token domain.CUSessionToken) any {
	return updateBody{Request: request, Token: token}
}
