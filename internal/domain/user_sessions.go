package domain

import (
	"encoding/json"
	"errors"
	"time"
)

type UatStatus struct {
	AccountID string         `json:"account_id"`
	SessionID string         `json:"session_id"`
	State     UatStatusState `json:"state"`
	IssuedAt  time.Time      `json:"-"`
	Purpose   UatPurpose     `json:"purpose"`
}

func (u *UatStatus) UnmarshalJSON(data []byte) error {
	var raw struct {
		AccountID string         `json:"account_id"`
		SessionID string         `json:"session_id"`
		State     UatStatusState `json:"state"`
		IssuedAt  int64          `json:"issued_at"`
		Purpose   UatPurpose     `json:"purpose"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*u = UatStatus{AccountID: raw.AccountID, SessionID: raw.SessionID, State: raw.State, IssuedAt: time.Unix(raw.IssuedAt, 0).UTC(), Purpose: raw.Purpose}
	return nil
}

type UatPurpose string

const (
	UatReadOnly         UatPurpose = "readonly"
	UatReadWrite        UatPurpose = "readwrite"
	UatPrivilegeCapable UatPurpose = "privilegecapable"
)

func (p *UatPurpose) UnmarshalJSON(data []byte) error {
	*p = ""
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	switch UatPurpose(value) {
	case UatReadOnly, UatReadWrite, UatPrivilegeCapable:
		*p = UatPurpose(value)
		return nil
	default:
		return errors.New("invalid UAT purpose")
	}
}

type UatStatusState struct {
	Kind      string
	ExpiresAt *time.Time
}

func (s *UatStatusState) UnmarshalJSON(data []byte) error {
	*s = UatStatusState{}
	var unit string
	if err := json.Unmarshal(data, &unit); err == nil {
		if unit != "neverexpires" && unit != "revoked" {
			return errors.New("invalid UAT state")
		}
		s.Kind = unit
		return nil
	}
	var tagged map[string]int64
	if err := json.Unmarshal(data, &tagged); err != nil || len(tagged) != 1 {
		return errors.New("invalid UAT state")
	}
	value, ok := tagged["expiresat"]
	if !ok {
		return errors.New("invalid UAT state")
	}
	t := time.Unix(value, 0).UTC()
	s.Kind, s.ExpiresAt = "expiresat", &t
	return nil
}

type CurrentUAT struct {
	SessionID string `json:"session_id"`
}
