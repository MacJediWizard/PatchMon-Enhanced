package handler

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testClientConfig() *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "u",
		Auth:            []ssh.AuthMethod{ssh.Password("p")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test server
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// A host that accepts the connection and never answers fails within the wait.
func TestDialSSH_SilentHostTimesOut(t *testing.T) {
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	wait := 300 * time.Millisecond
	start := time.Now()
	client, err := dialSSH(ln.Addr().String(), testClientConfig(), wait)
	if err == nil {
		_ = client.Close()
		t.Fatal("connected to a silent host")
	}
	if took := time.Since(start); took > wait+2*time.Second {
		t.Fatalf("took %v, want about %v", took, wait)
	}
	msg := sshDialErrorMessage(ln.Addr().String(), err, wait)
	if !strings.Contains(msg, "Could not reach "+ln.Addr().String()+" within 300ms") {
		t.Fatalf("message %q (error %v)", msg, err)
	}
}

// A refused connection keeps its own error, not the timeout text.
func TestDialSSH_RefusedKeepsError(t *testing.T) {
	ln := listen(t)
	addr := ln.Addr().String()
	_ = ln.Close()
	_, err := dialSSH(addr, testClientConfig(), time.Second)
	if err == nil {
		t.Fatal("connected to a closed port")
	}
	if msg := sshDialErrorMessage(addr, err, time.Second); strings.Contains(msg, "Could not reach") {
		t.Fatalf("refusal reported as a timeout: %q", msg)
	}
}

// A working host connects, and the session outlives the dial deadline.
func TestDialSSH_DeadlineLiftedAfterLogin(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln := listen(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for ch := range chans {
			_ = ch.Reject(ssh.Prohibited, "test")
		}
	}()

	wait := 300 * time.Millisecond
	client, err := dialSSH(ln.Addr().String(), testClientConfig(), wait)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	time.Sleep(3 * wait)
	if _, _, err := client.SendRequest("keepalive@patchmon", true, nil); err != nil {
		t.Fatalf("session died after the dial deadline: %v", err)
	}
}
