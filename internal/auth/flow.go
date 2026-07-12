package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
)

var ErrUnsupported = errors.New("Kanidm offered no supported Phase 1 authentication mechanism")
var ErrDenied = errors.New("authentication failed")

type Flow struct {
	Username, SessionToken, Mechanism, Challenge string
	Mechanisms                                   []string
}
type Result struct {
	Flow  Flow
	Token string
}

type Service struct{ client *kanidm.Client }

func New(client *kanidm.Client) *Service { return &Service{client: client} }

func (s *Service) Init(ctx context.Context, username string) (Flow, error) {
	response, flowToken, err := s.client.AuthStep(ctx, "", map[string]any{"init2": map[string]any{"username": username, "issue": "token", "privileged": true}})
	if err != nil {
		return Flow{}, err
	}
	supported := make([]string, 0, 2)
	for _, mech := range response.State.Choose {
		if mech == "password" || mech == "passwordmfa" {
			supported = append(supported, mech)
		}
	}
	if len(supported) == 0 {
		return Flow{}, ErrUnsupported
	}
	return Flow{Username: username, SessionToken: flowToken, Mechanisms: supported}, nil
}

func (s *Service) Begin(ctx context.Context, flow Flow, mechanism string) (Flow, error) {
	found := false
	for _, candidate := range flow.Mechanisms {
		if candidate == mechanism {
			found = true
		}
	}
	if !found {
		return Flow{}, ErrUnsupported
	}
	response, token, err := s.client.AuthStep(ctx, flow.SessionToken, map[string]string{"begin": mechanism})
	if err != nil {
		return Flow{}, err
	}
	flow.SessionToken = token
	flow.Mechanism = mechanism
	challenge, err := nextChallenge(response.State)
	if err != nil {
		return Flow{}, err
	}
	flow.Challenge = challenge
	return flow, nil
}

func nextChallenge(state kanidm.AuthState) (string, error) {
	if state.Denied != nil {
		return "", ErrDenied
	}
	for _, raw := range state.Continue {
		var name string
		if json.Unmarshal(raw, &name) == nil && (name == "password" || name == "totp") {
			return name, nil
		}
	}
	return "", ErrUnsupported
}

func (s *Service) Credential(ctx context.Context, flow Flow, value string) (Result, error) {
	var credential any
	switch flow.Challenge {
	case "password":
		credential = map[string]string{"password": value}
	case "totp":
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return Result{}, ErrDenied
		}
		credential = map[string]uint64{"totp": number}
	default:
		return Result{}, ErrUnsupported
	}
	response, token, err := s.client.AuthStep(ctx, flow.SessionToken, map[string]any{"cred": credential})
	if err != nil {
		return Result{}, err
	}
	flow.SessionToken = token
	if response.State.Denied != nil {
		return Result{}, ErrDenied
	}
	if response.State.Success != nil {
		return Result{Flow: flow, Token: *response.State.Success}, nil
	}
	challenge, err := nextChallenge(response.State)
	if err != nil {
		return Result{}, err
	}
	flow.Challenge = challenge
	return Result{Flow: flow}, nil
}

func Admit(identity domain.Identity, principals, groups []string) bool {
	for _, allowed := range principals {
		if identity.SPN == allowed || identity.Name == allowed {
			return true
		}
	}
	for _, actual := range identity.Groups {
		for _, allowed := range groups {
			if actual == allowed {
				return true
			}
		}
	}
	return false
}

func FriendlyMechanism(value string) string {
	if value == "passwordmfa" {
		return "Password + TOTP"
	}
	if value == "password" {
		return "Password"
	}
	return fmt.Sprintf("Unsupported (%s)", value)
}
