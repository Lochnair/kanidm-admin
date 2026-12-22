package session

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/auth"
)

const CookieName = "kanidm_admin_session"
const PreAuthCookieName = "kanidm_admin_preauth"
const defaultMaxPreAuth = 2048

type Session struct {
	ID, Token, UserUUID, Principal, DisplayName, CSRF string
	CreatedAt, LastActivity, AbsoluteExpiry           time.Time
	RecentAuthAt                                      time.Time
}
type PreAuth struct {
	ID, CSRF             string
	Flow                 auth.Flow
	CreatedAt, ExpiresAt time.Time
}

type Store struct {
	mu                         sync.RWMutex
	sessions                   map[string]Session
	preauth                    map[string]PreAuth
	idle, absolute, preauthTTL time.Duration
	maxPreAuth                 int
	now                        func() time.Time
	onDelete                   func(Session)
}

func New(idle, absolute, preauthTTL time.Duration) *Store {
	return &Store{sessions: map[string]Session{}, preauth: map[string]PreAuth{}, idle: idle, absolute: absolute, preauthTTL: preauthTTL, maxPreAuth: defaultMaxPreAuth, now: time.Now}
}
func random() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (s *Store) NewSession(token, uuid, principal, display string) (Session, error) {
	id, err := random()
	if err != nil {
		return Session{}, err
	}
	csrf, err := random()
	if err != nil {
		return Session{}, err
	}
	now := s.now()
	item := Session{ID: id, Token: token, UserUUID: uuid, Principal: principal, DisplayName: display, CSRF: csrf, CreatedAt: now, LastActivity: now, AbsoluteExpiry: now.Add(s.absolute)}
	s.mu.Lock()
	s.sessions[id] = item
	s.mu.Unlock()
	return item, nil
}
func (s *Store) Get(id string) (Session, bool) {
	s.mu.Lock()
	item, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return Session{}, false
	}
	now := s.now()
	if now.After(item.AbsoluteExpiry) || now.Sub(item.LastActivity) > s.idle {
		delete(s.sessions, id)
		hook := s.onDelete
		s.mu.Unlock()
		if hook != nil {
			hook(item)
		}
		return Session{}, false
	}
	item.LastActivity = now
	s.sessions[id] = item
	s.mu.Unlock()
	return item, true
}
func (s *Store) Delete(id string) {
	s.mu.Lock()
	item, ok := s.sessions[id]
	delete(s.sessions, id)
	hook := s.onDelete
	s.mu.Unlock()
	if ok && hook != nil {
		hook(item)
	}
}
func (s *Store) SetDeleteHook(hook func(Session)) { s.mu.Lock(); s.onDelete = hook; s.mu.Unlock() }
func (s *Store) MarkRecentAuth(id string) bool {
	return s.MarkRecentAuthWithToken(id, "")
}
func (s *Store) MarkRecentAuthWithToken(id, token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.sessions[id]
	if !ok {
		return false
	}
	item.RecentAuthAt = s.now()
	if token != "" {
		item.Token = token
	}
	s.sessions[id] = item
	return true
}
func (s *Store) IsRecentAuth(id string, window time.Duration) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item, ok := s.sessions[id]
	return ok && !item.RecentAuthAt.IsZero() && s.now().Sub(item.RecentAuthAt) <= window
}
func (s *Store) NewPreAuth(flow auth.Flow) (PreAuth, error) {
	id, err := random()
	if err != nil {
		return PreAuth{}, err
	}
	csrf, err := random()
	if err != nil {
		return PreAuth{}, err
	}
	now := s.now()
	item := PreAuth{ID: id, CSRF: csrf, Flow: flow, CreatedAt: now, ExpiresAt: now.Add(s.preauthTTL)}
	s.mu.Lock()
	if s.maxPreAuth > 0 && len(s.preauth) >= s.maxPreAuth {
		for existingID, existing := range s.preauth {
			if now.After(existing.ExpiresAt) {
				delete(s.preauth, existingID)
			}
		}
		for len(s.preauth) >= s.maxPreAuth {
			var oldestID string
			var oldestTime time.Time
			for existingID, existing := range s.preauth {
				if oldestID == "" || existing.CreatedAt.Before(oldestTime) {
					oldestID = existingID
					oldestTime = existing.CreatedAt
				}
			}
			if oldestID == "" {
				break
			}
			delete(s.preauth, oldestID)
		}
	}
	s.preauth[id] = item
	s.mu.Unlock()
	return item, nil
}
func (s *Store) GetPreAuth(id string) (PreAuth, bool) {
	s.mu.RLock()
	item, ok := s.preauth[id]
	s.mu.RUnlock()
	if !ok || s.now().After(item.ExpiresAt) {
		s.DeletePreAuth(id)
		return PreAuth{}, false
	}
	return item, true
}
func (s *Store) PutPreAuth(item PreAuth) { s.mu.Lock(); s.preauth[item.ID] = item; s.mu.Unlock() }
func (s *Store) DeletePreAuth(id string) { s.mu.Lock(); delete(s.preauth, id); s.mu.Unlock() }
func (s *Store) Cleanup() {
	now := s.now()
	s.mu.Lock()
	var deleted []Session
	for id, item := range s.sessions {
		if now.After(item.AbsoluteExpiry) || now.Sub(item.LastActivity) > s.idle {
			delete(s.sessions, id)
			deleted = append(deleted, item)
		}
	}
	for id, item := range s.preauth {
		if now.After(item.ExpiresAt) {
			delete(s.preauth, id)
		}
	}
	hook := s.onDelete
	s.mu.Unlock()
	if hook != nil {
		for _, item := range deleted {
			hook(item)
		}
	}
}
func (s *Store) RunCleanup(stop <-chan struct{}) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.Cleanup()
		case <-stop:
			return
		}
	}
}
