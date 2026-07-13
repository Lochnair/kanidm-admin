package domain

import (
	"errors"
	"strconv"
	"strings"
)

type UnixAccountAttributes struct {
	Enabled              bool
	UIDNumber, GIDNumber *uint32
	Shell, HomeDirectory string
}

type UnixGroupAttributes struct {
	Enabled   bool
	GIDNumber *uint32
}

type AccountUnixExtend struct {
	GIDNumber *uint32 `json:"gidnumber"`
	Shell     *string `json:"shell"`
}

type GroupUnixExtend struct {
	GIDNumber *uint32 `json:"gidnumber"`
}

func UnixAccountFromAttrs(attrs map[string][]string) (UnixAccountAttributes, error) {
	var out UnixAccountAttributes
	var err error
	if out.UIDNumber, err = uint32Attr(attrs, "uidnumber"); err != nil {
		return out, err
	}
	if out.GIDNumber, err = uint32Attr(attrs, "gidnumber"); err != nil {
		return out, err
	}
	if out.Shell, err = single(attrs, "loginshell"); err != nil {
		return out, err
	}
	if out.HomeDirectory, err = single(attrs, "homedirectory"); err != nil {
		return out, err
	}
	out.Enabled = out.UIDNumber != nil || out.GIDNumber != nil || out.Shell != "" || out.HomeDirectory != ""
	return out, nil
}

func UnixGroupFromAttrs(attrs map[string][]string) (UnixGroupAttributes, error) {
	gid, err := uint32Attr(attrs, "gidnumber")
	return UnixGroupAttributes{Enabled: gid != nil, GIDNumber: gid}, err
}

func ParseGID(raw string) (*uint32, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return nil, errors.New("GID must be an unsigned 32-bit integer")
	}
	if value == 0 {
		return nil, errors.New("GID zero is not allowed")
	}
	result := uint32(value)
	return &result, nil
}

func ValidateShell(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > 256 || !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "\x00\r\n\t") || strings.Contains(raw, "..") {
		return errors.New("shell must be a plain absolute path of at most 256 characters")
	}
	return nil
}
