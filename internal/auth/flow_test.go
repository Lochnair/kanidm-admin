package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
)

func authServer(t *testing.T, mfa bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Step map[string]json.RawMessage `json:"step"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "flow")
		switch {
		case req.Step["init2"] != nil:
			mechs := []string{"password"}
			if mfa {
				mechs = []string{"passwordmfa"}
			}
			json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": map[string]any{"choose": mechs}})
		case req.Step["begin"] != nil:
			challenge := "password"
			if mfa {
				challenge = "totp"
			}
			json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": map[string]any{"continue": []string{challenge}}})
		case req.Step["cred"] != nil:
			if mfa {
				var cred map[string]json.RawMessage
				json.Unmarshal(req.Step["cred"], &cred)
				if cred["totp"] != nil {
					json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": map[string]any{"continue": []string{"password"}}})
					return
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": map[string]any{"success": "uat"}})
		}
	}))
}

func TestPasswordAndTOTPFlows(t *testing.T) {
	for _, mfa := range []bool{false, true} {
		srv := authServer(t, mfa)
		client, _ := kanidm.New(srv.URL, "", false)
		service := New(client)
		flow, err := service.Init(t.Context(), "alice")
		if err != nil {
			t.Fatal(err)
		}
		flow, err = service.Begin(t.Context(), flow, flow.Mechanisms[0])
		if err != nil {
			t.Fatal(err)
		}
		if mfa {
			result, err := service.Credential(t.Context(), flow, "123456")
			if err != nil {
				t.Fatal(err)
			}
			flow = result.Flow
			if flow.Challenge != "password" {
				t.Fatalf("expected password after TOTP: %#v", flow)
			}
		}
		result, err := service.Credential(t.Context(), flow, "correct horse")
		if err != nil || result.Token != "uat" {
			t.Fatalf("flow failed: %#v %v", result, err)
		}
		srv.Close()
	}
}
func TestAdmissionIsExact(t *testing.T) {
	identity := domain.Identity{Name: "alice", SPN: "alice@example.test", Groups: []string{"admins@example.test"}}
	if !Admit(identity, []string{"alice@example.test"}, nil) || !Admit(identity, nil, []string{"admins@example.test"}) {
		t.Fatal("expected admission")
	}
	if Admit(identity, []string{"ali"}, []string{"admin"}) {
		t.Fatal("substring admission must fail")
	}
}

func TestUnsupportedMechanismAndDeniedCredential(t *testing.T) {
	unsupported := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "flow")
		write := map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": map[string]any{"choose": []string{"passkey"}}}
		json.NewEncoder(w).Encode(write)
	}))
	client, _ := kanidm.New(unsupported.URL, "", false)
	if _, err := New(client).Init(t.Context(), "alice"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected error: %v", err)
	}
	unsupported.Close()

	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Step map[string]json.RawMessage `json:"step"`
		}
		json.NewDecoder(r.Body).Decode(&request)
		w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "flow")
		state := map[string]any{"choose": []string{"password"}}
		if request.Step["begin"] != nil {
			state = map[string]any{"continue": []string{"password"}}
		}
		if request.Step["cred"] != nil {
			state = map[string]any{"denied": "bad credentials"}
		}
		json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": state})
	}))
	defer denied.Close()
	client, _ = kanidm.New(denied.URL, "", false)
	service := New(client)
	flow, _ := service.Init(t.Context(), "alice")
	flow, _ = service.Begin(t.Context(), flow, "password")
	if _, err := service.Credential(t.Context(), flow, "wrong"); !errors.Is(err, ErrDenied) {
		t.Fatalf("unexpected denial: %v", err)
	}
}
