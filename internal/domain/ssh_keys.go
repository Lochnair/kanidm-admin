package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type SSHKey struct {
	Tag, Algorithm, PublicKey, Comment, Fingerprint, Abbreviated string
	Removable                                                    bool
}

func SSHKeysFromTaggedValues(values []string) ([]SSHKey, error) {
	keys := make([]SSHKey, 0, len(values))
	for _, value := range values {
		parts := strings.SplitN(value, ": ", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("%w: malformed SSH key attribute", ErrMalformedEntry)
		}
		key, err := ParseSSHKey(parts[0], parts[1])
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

var safeSSHAlgorithms = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func ParseSSHKey(tag, value string) (SSHKey, error) {
	if strings.TrimSpace(tag) == "" || len(tag) > 128 || strings.ContainsAny(tag, "\r\n\x00") {
		return SSHKey{}, errors.New("SSH key tag is invalid")
	}
	upper := strings.ToUpper(value)
	if strings.Contains(upper, "BEGIN OPENSSH PRIVATE KEY") || strings.Contains(upper, "BEGIN PRIVATE KEY") || strings.Contains(upper, "BEGIN RSA PRIVATE KEY") {
		return SSHKey{}, errors.New("private key material is not accepted")
	}
	if strings.ContainsAny(value, "\r\n") {
		return SSHKey{}, errors.New("SSH public key must be one line")
	}
	fields := strings.Fields(value)
	if len(fields) < 2 || !safeSSHAlgorithms[fields[0]] {
		return SSHKey{}, errors.New("unsupported or malformed SSH public key")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) < 4 {
		return SSHKey{}, errors.New("SSH public key has malformed base64")
	}
	nameLen := int(binary.BigEndian.Uint32(blob[:4]))
	if nameLen <= 0 || 4+nameLen > len(blob) || string(blob[4:4+nameLen]) != fields[0] {
		return SSHKey{}, errors.New("SSH public key algorithm does not match its blob")
	}
	digest := sha256.Sum256(blob)
	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
	}
	abbrev := fields[1]
	if len(abbrev) > 24 {
		abbrev = abbrev[:12] + "…" + abbrev[len(abbrev)-10:]
	}
	return SSHKey{Tag: tag, Algorithm: fields[0], PublicKey: value, Comment: comment, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:]), Abbreviated: fields[0] + " " + abbrev, Removable: true}, nil
}
