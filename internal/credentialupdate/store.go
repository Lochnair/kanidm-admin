package credentialupdate

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

var (
	ErrNotFound      = errors.New("credential flow not found")
	ErrWrongOwner    = errors.New("credential flow belongs to another panel session")
	ErrExpired       = errors.New("credential flow expired")
	ErrAlreadyActive = errors.New("an assisted credential flow is already active for this session and target")
)

type Flow struct {
	ID                   string
	OwnerSessionID       string
	OperatorUUID         string
	OperatorPrincipal    string
	TargetID             string
	SessionToken         domain.CUSessionToken
	Status               domain.CUStatus
	CreatedAt            time.Time
	LastActivity         time.Time
	AbsoluteExpiry       time.Time
	Dirty                bool
	PendingOneTimeSecret bool
	StagedCategories     []string
}

type CreateInput struct {
	OwnerSessionID, OperatorUUID, OperatorPrincipal, TargetID string
	SessionToken                                              domain.CUSessionToken
	Status                                                    domain.CUStatus
}

type Store struct {
	mu             sync.Mutex
	flows          map[string]Flow
	byOwnerTarget  map[string]string
	idle, absolute time.Duration
	now            func() time.Time
}

func NewStore(idle, absolute time.Duration) *Store {
	return &Store{flows: map[string]Flow{}, byOwnerTarget: map[string]string{}, idle: idle, absolute: absolute, now: time.Now}
}

func flowID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func ownerTarget(owner, target string) string { return owner + "\x00" + target }

func (s *Store) Create(input CreateInput) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := ownerTarget(input.OwnerSessionID, input.TargetID)
	if _, ok := s.byOwnerTarget[key]; ok {
		return Flow{}, ErrAlreadyActive
	}
	id, err := flowID()
	if err != nil {
		return Flow{}, err
	}
	now := s.now()
	f := Flow{ID: id, OwnerSessionID: input.OwnerSessionID, OperatorUUID: input.OperatorUUID, OperatorPrincipal: input.OperatorPrincipal, TargetID: input.TargetID, SessionToken: input.SessionToken, Status: input.Status, CreatedAt: now, LastActivity: now, AbsoluteExpiry: now.Add(s.absolute)}
	s.flows[id] = f
	s.byOwnerTarget[key] = id
	return f, nil
}

func (s *Store) getLocked(owner, id string, touch bool) (Flow, error) {
	f, ok := s.flows[id]
	if !ok {
		return Flow{}, ErrNotFound
	}
	if f.OwnerSessionID != owner {
		return Flow{}, ErrWrongOwner
	}
	now := s.now()
	if now.After(f.AbsoluteExpiry) || now.Sub(f.LastActivity) > s.idle {
		return Flow{}, ErrExpired
	}
	if touch {
		f.LastActivity = now
		s.flows[id] = f
	}
	return f, nil
}

func (s *Store) TakeExpired(owner, id string) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[id]
	if !ok {
		return Flow{}, ErrNotFound
	}
	if f.OwnerSessionID != owner {
		return Flow{}, ErrWrongOwner
	}
	now := s.now()
	if !now.After(f.AbsoluteExpiry) && now.Sub(f.LastActivity) <= s.idle {
		return Flow{}, ErrNotFound
	}
	s.deleteLocked(f)
	return f, nil
}
func (s *Store) Get(owner, id string) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(owner, id, true)
}

func (s *Store) SetStatus(owner, id string, status domain.CUStatus, category string, pendingSecret bool) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.getLocked(owner, id, false)
	if err != nil {
		return Flow{}, err
	}
	f.Status = status
	f.LastActivity = s.now()
	f.Dirty = true
	f.PendingOneTimeSecret = pendingSecret
	if category != "" {
		found := false
		for _, v := range f.StagedCategories {
			if v == category {
				found = true
			}
		}
		if !found {
			f.StagedCategories = append(f.StagedCategories, category)
		}
	}
	s.flows[id] = f
	return f, nil
}

func (s *Store) ReplaceStatus(owner, id string, status domain.CUStatus) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.getLocked(owner, id, false)
	if err != nil {
		return Flow{}, err
	}
	f.Status = status
	f.LastActivity = s.now()
	s.flows[id] = f
	return f, nil
}

func (s *Store) ClearOneTimeSecret(owner, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.getLocked(owner, id, false)
	if err != nil {
		return err
	}
	f.Status.ClearOneTimeSecrets()
	f.PendingOneTimeSecret = false
	s.flows[id] = f
	return nil
}

func (s *Store) deleteLocked(f Flow) {
	delete(s.flows, f.ID)
	delete(s.byOwnerTarget, ownerTarget(f.OwnerSessionID, f.TargetID))
	f.SessionToken.Token = ""
	f.Status.ClearRegistrationSecrets()
}
func (s *Store) Delete(owner, id string) (Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.getLocked(owner, id, false)
	if err != nil {
		return Flow{}, err
	}
	s.deleteLocked(f)
	return f, nil
}
func (s *Store) DeleteOwned(owner string) []Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Flow
	for _, f := range s.flows {
		if f.OwnerSessionID == owner {
			out = append(out, f)
			s.deleteLocked(f)
		}
	}
	return out
}
func (s *Store) DeleteAll() []Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Flow, 0, len(s.flows))
	for _, f := range s.flows {
		out = append(out, f)
		s.deleteLocked(f)
	}
	return out
}
func (s *Store) Cleanup() []Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []Flow
	for _, f := range s.flows {
		if now.After(f.AbsoluteExpiry) || now.Sub(f.LastActivity) > s.idle {
			out = append(out, f)
			s.deleteLocked(f)
		}
	}
	return out
}
func (s *Store) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.flows) }
func (s *Store) RunCleanup(stop <-chan struct{}, expired func(Flow)) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			for _, f := range s.Cleanup() {
				expired(f)
			}
		case <-stop:
			return
		}
	}
}
