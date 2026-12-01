package sshagent

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Purpose says what the data of a sign request is.
type Purpose int

const (
	// PurposeUnknown is data that the agent does not recognise.
	PurposeUnknown Purpose = iota
	// PurposeLogin is the public key authentication of an SSH session.
	PurposeLogin
	// PurposeSignature is a signature of "ssh-keygen -Y sign", which is how
	// Git signs commits with an SSH key.
	PurposeSignature
)

// Request describes a sign request for the user: which key, who asks and
// what for. Everything but the key comes from the client, so it is as
// trustworthy as the program that connected.
type Request struct {
	Key     KeyInfo
	Client  string // the program that asks; empty when the endpoint cannot tell
	Purpose Purpose
	User    string // PurposeLogin: the login name
	// Host is the name of the server in known_hosts and HostKey the
	// fingerprint of its host key. Both are empty when the client did not
	// say which server it logs in to; Host is empty as well for a server
	// that is not in known_hosts by name.
	Host      string
	HostKey   string
	Namespace string // PurposeSignature: what is signed, such as "git"
	// Forwarded is set when the request came in through agent forwarding:
	// it is the server (name or fingerprint) that the agent was forwarded to.
	Forwarded string
}

// What describes the request in a few words, as in "Log in as git on
// github.com".
func (r Request) What() string {
	switch r.Purpose {
	case PurposeLogin:
		s := "Log in"
		if r.User != "" {
			s += " as " + r.User
		}
		switch {
		case r.Host != "":
			s += " on " + r.Host
		case r.HostKey != "":
			s += " on a server with key " + r.HostKey
		}
		return s
	case PurposeSignature:
		switch r.Namespace {
		case "git":
			return "Sign a Git commit or tag"
		case "file":
			return "Sign a file"
		}
		return fmt.Sprintf("Sign data for %q", r.Namespace)
	}
	return "Sign data of an unknown kind"
}

// signData is what a sign request tells about itself.
type signData struct {
	purpose   Purpose
	sessionID []byte
	user      string
	hostKey   []byte // of the server, when the request is bound to it
	namespace string
}

// wire reads the strings of an SSH message.
type wire struct {
	b   []byte
	bad bool
}

func (w *wire) str() []byte {
	if len(w.b) < 4 {
		w.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(w.b)
	if uint64(n) > uint64(len(w.b)-4) {
		w.bad = true
		return nil
	}
	s := w.b[4 : 4+n]
	w.b = w.b[4+n:]
	return s
}

func (w *wire) byte() byte {
	if len(w.b) < 1 {
		w.bad = true
		return 0
	}
	c := w.b[0]
	w.b = w.b[1:]
	return c
}

func (w *wire) done() bool { return !w.bad && len(w.b) == 0 }

const (
	msgUserAuthRequest = 50
	methodPublicKey    = "publickey"
	methodHostBound    = "publickey-hostbound-v00@openssh.com"
	sshsigMagic        = "SSHSIG"
)

// parseSignData recognises the two things that ssh asks an agent to sign.
func parseSignData(data []byte) signData {
	// A login (RFC 4252, section 7): the session identifier and the
	// authentication request. The hostbound method of OpenSSH adds the
	// host key of the server.
	w := wire{b: data}
	d := signData{purpose: PurposeLogin}
	d.sessionID = w.str()
	msg := w.byte()
	d.user = string(w.str())
	service := string(w.str())
	method := string(w.str())
	hasSig := w.byte()
	w.str() // algorithm
	w.str() // public key
	if method == methodHostBound {
		d.hostKey = w.str()
	}
	if w.done() && msg == msgUserAuthRequest && service == "ssh-connection" && hasSig == 1 &&
		(method == methodPublicKey || method == methodHostBound) {
		return d
	}

	// A signature of ssh-keygen -Y sign (PROTOCOL.sshsig).
	if rest, ok := bytes.CutPrefix(data, []byte(sshsigMagic)); ok {
		w = wire{b: rest}
		namespace := string(w.str())
		w.str() // reserved
		w.str() // hash algorithm
		w.str() // hash of the message
		if w.done() {
			return signData{purpose: PurposeSignature, namespace: namespace}
		}
	}
	return signData{}
}

// describe makes the Request for a sign request on this connection.
func (s *Session) describe(key KeyInfo, data []byte) Request {
	d := parseSignData(data)
	r := Request{Key: key, Client: s.client, Purpose: d.purpose, User: d.user, Namespace: d.namespace}
	var hostKey ssh.PublicKey
	if len(d.hostKey) > 0 {
		hostKey, _ = ssh.ParsePublicKey(d.hostKey)
	}
	for _, b := range s.binds {
		switch {
		case b.forwarding:
			if r.Forwarded = s.hostName(b.hostKey); r.Forwarded == "" {
				r.Forwarded = ssh.FingerprintSHA256(b.hostKey)
			}
		case hostKey == nil && d.purpose == PurposeLogin && bytes.Equal(b.sessionID, d.sessionID):
			hostKey = b.hostKey
		}
	}
	if hostKey != nil {
		r.Host, r.HostKey = s.hostName(hostKey), ssh.FingerprintSHA256(hostKey)
	}
	return r
}

func (s *Session) hostName(key ssh.PublicKey) string {
	if s.kr.KnownHost == nil {
		return ""
	}
	return s.kr.KnownHost(key)
}

// LookupHost returns the name under which a host key is in one of the
// known_hosts files, or "". Names that ssh stored hashed (HashKnownHosts)
// cannot be read back and are skipped.
func LookupHost(files []string, key ssh.PublicKey) string {
	blob := key.Marshal()
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			fields := strings.Fields(line)
			if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], "@") {
				continue // empty, a comment, or a revoked or CA key
			}
			if fields[1] != key.Type() {
				continue
			}
			if b, err := base64.StdEncoding.DecodeString(fields[2]); err != nil || !bytes.Equal(b, blob) {
				continue
			}
			for _, host := range strings.Split(fields[0], ",") {
				if host == "" || strings.ContainsAny(host, "|*?!") {
					continue // hashed, or a pattern
				}
				// "[host]:port" is how a port other than 22 is written.
				if h, port, ok := strings.Cut(host, "]:"); ok && strings.HasPrefix(h, "[") {
					return h[1:] + ":" + port
				}
				return host
			}
		}
	}
	return ""
}
