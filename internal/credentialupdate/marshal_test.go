package credentialupdate

import (
	"encoding/json"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestCURequestGoldenPayloads(t *testing.T) {
	credential := domain.RegisterPublicKeyCredential{ID: "id", RawID: "cmF3", Type: "public-key", Response: domain.AuthenticatorAttestationResponse{AttestationObject: "YXR0", ClientDataJSON: "Y2xpZW50"}, Extensions: json.RawMessage(`{"credProps":{"rk":true}}`)}
	tests := []struct {
		name    string
		request Request
		want    string
	}{
		{"PrimaryRemove", PrimaryRemove(), `["primaryremove",{"token":"session-secret"}]`},
		{"PasswordQualityCheck", PasswordQualityCheck("candidate"), `[{"passwordqualitycheck":"candidate"},{"token":"session-secret"}]`},
		{"Password", Password("candidate"), `[{"password":"candidate"},{"token":"session-secret"}]`},
		{"CancelMFAReg", CancelMFAReg(), `["cancelmfareg",{"token":"session-secret"}]`},
		{"TotpGenerate", TotpGenerate(), `["totpgenerate",{"token":"session-secret"}]`},
		{"TotpVerify", TotpVerify(123456, "phone"), `[{"totpverify":[123456,"phone"]},{"token":"session-secret"}]`},
		{"TotpAcceptSha1", TotpAcceptSHA1(), `["totpacceptsha1",{"token":"session-secret"}]`},
		{"TotpRemove", TotpRemove("phone"), `[{"totpremove":"phone"},{"token":"session-secret"}]`},
		{"BackupCodeGenerate", BackupCodeGenerate(), `["backupcodegenerate",{"token":"session-secret"}]`},
		{"BackupCodeRemove", BackupCodeRemove(), `["backupcoderemove",{"token":"session-secret"}]`},
		{"PasskeyInit", PasskeyInit(), `["passkeyinit",{"token":"session-secret"}]`},
		{"PasskeyFinish", PasskeyFinish("laptop", credential), `[{"passkeyfinish":["laptop",{"id":"id","rawId":"cmF3","response":{"attestationObject":"YXR0","clientDataJSON":"Y2xpZW50"},"type":"public-key","extensions":{"credProps":{"rk":true}}}]},{"token":"session-secret"}]`},
		{"PasskeyRemove", PasskeyRemove("00000000-0000-0000-0000-000000000001"), `[{"passkeyremove":"00000000-0000-0000-0000-000000000001"},{"token":"session-secret"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(UpdateBody(tt.request, domain.CUSessionToken{Token: "session-secret"}))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("payload mismatch\n got: %s\nwant: %s", got, tt.want)
			}
		})
	}
}
