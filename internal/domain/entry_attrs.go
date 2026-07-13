package domain

import (
	"errors"
	"fmt"
	"strconv"
)

var ErrMalformedEntry = errors.New("Kanidm returned a malformed entry")

func attr(attrs map[string][]string, names ...string) []string {
	for _, name := range names {
		if values, ok := attrs[name]; ok {
			return values
		}
	}
	return nil
}

func single(attrs map[string][]string, names ...string) (string, error) {
	values := attr(attrs, names...)
	if len(values) > 1 {
		return "", fmt.Errorf("%w: %s has multiple values", ErrMalformedEntry, names[0])
	}
	if len(values) == 1 {
		return values[0], nil
	}
	return "", nil
}

func boolAttr(attrs map[string][]string, names ...string) (*bool, error) {
	value, err := single(attrs, names...)
	if err != nil || value == "" {
		return nil, err
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid boolean %s", ErrMalformedEntry, names[0])
	}
	return &parsed, nil
}

func uint32Attr(attrs map[string][]string, names ...string) (*uint32, error) {
	value, err := single(attrs, names...)
	if err != nil || value == "" {
		return nil, err
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid uint32 %s", ErrMalformedEntry, names[0])
	}
	result := uint32(parsed)
	return &result, nil
}
