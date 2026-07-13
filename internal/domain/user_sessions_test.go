package domain

import (
	"encoding/json"
	"testing"
	"time"
)

func TestUatStatusTaggedRepresentation(t *testing.T) {
	var status UatStatus
	if err := json.Unmarshal([]byte(`{"account_id":"00000000-0000-4000-8000-000000000001","session_id":"00000000-0000-4000-8000-000000000002","state":{"expiresat":2000},"issued_at":1000,"purpose":"privilegecapable"}`), &status); err != nil {
		t.Fatal(err)
	}
	if status.State.Kind != "expiresat" || status.State.ExpiresAt == nil || !status.State.ExpiresAt.Equal(time.Unix(2000, 0)) || !status.IssuedAt.Equal(time.Unix(1000, 0)) || status.Purpose != UatPrivilegeCapable {
		t.Fatalf("unexpected UAT status %#v", status)
	}
	for _, wire := range []string{
		`{"account_id":"a","session_id":"s","state":"neverexpires","issued_at":1000,"purpose":"readonly"}`,
		`{"account_id":"a","session_id":"s","state":"revoked","issued_at":1000,"purpose":"readwrite"}`,
	} {
		if err := json.Unmarshal([]byte(wire), &status); err != nil {
			t.Fatal(err)
		}
		if status.State.ExpiresAt != nil {
			t.Fatal("unit UAT state retained a previous expiry")
		}
	}
	if err := json.Unmarshal([]byte(`{"account_id":"a","session_id":"s","state":"unknown","issued_at":1000,"purpose":"readonly"}`), &status); err == nil {
		t.Fatal("accepted unknown UAT state")
	}
	if err := json.Unmarshal([]byte(`{"account_id":"a","session_id":"s","state":"revoked","issued_at":1000,"purpose":"unknown"}`), &status); err == nil {
		t.Fatal("accepted unknown UAT purpose")
	}
}
