package audit

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

var ErrUnavailable = errors.New("audit log unavailable")

type Event struct {
	Timestamp    time.Time         `json:"timestamp"`
	RequestID    string            `json:"request_id,omitempty"`
	OperatorUUID string            `json:"operator_uuid,omitempty"`
	OperatorSPN  string            `json:"operator_spn,omitempty"`
	Action       string            `json:"action"`
	TargetType   string            `json:"target_type"`
	TargetID     string            `json:"target_identifier"`
	Result       string            `json:"result"`
	APICategory  string            `json:"api_result_category"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}
type Recorder struct {
	mu       sync.Mutex
	path     string
	disabled bool
}

func New(path string, disabled bool) *Recorder { return &Recorder{path: path, disabled: disabled} }
func (r *Recorder) Check() error {
	if r.disabled {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return ErrUnavailable
	}
	return f.Close()
}
func (r *Recorder) Record(event Event) error {
	if r.disabled {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	event.Timestamp = time.Now().UTC()
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return ErrUnavailable
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return ErrUnavailable
	}
	return f.Sync()
}
