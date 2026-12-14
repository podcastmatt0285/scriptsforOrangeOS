package door

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// JoinConfig is what a client needs to join a host's session.
type JoinConfig struct {
	Addr   string // host:port of the host's gate
	Code   string // the one-time code, as typed or pasted
	Sealer Sealer
	Opener Opener
	// Paired is called once the check code is known, while the client
	// waits for the host's OK. host is the host's name, client the name
	// the host gave this device.
	Paired func(host, client, mode, words string)
}

// ErrNoAnswer is what a client sees when the gate stays silent.
type ErrNoAnswer struct{ Port string }

func (e ErrNoAnswer) Error() string {
	return "No answer from the host. The code may be mistyped, expired or already used, " +
		"the host may have no session open, or this network may block UDP port " + e.Port + "."
}

// Join knocks with the code, pairs, waits for the host's OK and returns
// the tunnel.
func Join(ctx context.Context, cfg JoinConfig) (*Tunnel, error) {
	code, err := NormalizeCode(cfg.Code)
	if err != nil {
		return nil, err
	}
	if cfg.Sealer == nil {
		return nil, errors.New("the vault is locked")
	}
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("use host:port for the address: %w", err)
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	key := CodeKey(code)
	defer wipe(key[:])
	cert, myFP, err := sessionCert()
	if err != nil {
		return nil, err
	}
	knock, hs, err := buildKnock(key, myFP)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if raddr.IP.To4() == nil {
		network = "udp6"
	}
	udp, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			udp.Close()
		}
	}()

	var answer []byte
	buf := make([]byte, 4096)
	for try := 0; try < 6 && answer == nil; try++ {
		if _, err := udp.WriteToUDP(knock, raddr); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(1500 * time.Millisecond)
		for answer == nil {
			_ = udp.SetReadDeadline(deadline)
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if from.IP.Equal(raddr.IP) && from.Port == raddr.Port {
				answer = append([]byte(nil), buf[:n]...)
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if answer == nil {
		return nil, ErrNoAnswer{Port: port}
	}
	_ = udp.SetReadDeadline(time.Time{})
	hl, hk, err := clientRead(hs, answer)
	if err != nil {
		return nil, errors.New("the host's answer didn't check out")
	}

	tr := &quic.Transport{Conn: udp}
	tlsConf := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // checked below against the fingerprint from the pairing
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{alpn},
		ServerName:         "ssh-vault",
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || sha256.Sum256(raw[0]) != hl.HostFP {
				return errors.New("the host's certificate doesn't match the pairing")
			}
			return nil
		},
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := tr.Dial(dctx, raddr, tlsConf, quicConfig())
	cancel()
	if err != nil {
		tr.Close()
		return nil, fmt.Errorf("couldn't open the session: %w", err)
	}
	closeAll := func(reason string) {
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = conn.CloseWithError(0, reason)
			_ = tr.Close()
			_ = udp.Close()
		}()
	}
	// Leaving while pairing or waiting for the host's OK ends it at once.
	stopWatch := context.AfterFunc(ctx, func() { _ = conn.CloseWithError(0, "the client left") })
	fail := func(err error) (*Tunnel, error) {
		stopWatch()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		_ = conn.CloseWithError(0, "")
		_ = tr.Close()
		return nil, err
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fail(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(hl.KEMKey)
	if err != nil {
		return fail(errors.New("the host's answer didn't check out"))
	}
	ss, ct := ek.Encapsulate()
	f, err := hk.c2h.Encrypt(nil, nil, ct)
	if err != nil {
		return fail(err)
	}
	if err := writeFrame(st, f); err != nil {
		return fail(err)
	}
	pr := derivePairing(hk, ct, ss)
	wipe(ss)
	defer wipe(pr.kemSecret)
	mine, err := randomSeed()
	if err != nil {
		return fail(err)
	}
	defer wipe(mine)
	if err := writeFrame(st, sealFrame(pr.c2h, 0, mine)); err != nil {
		return fail(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
	if f, err = readFrame(st); err != nil {
		return fail(err)
	}
	theirs, err := openFrame(pr.h2c, 0, f)
	if err != nil || len(theirs) != SeedLen {
		return fail(errors.New("pairing failed"))
	}
	defer wipe(theirs)
	words := checkWords(pr.transcript, "pair", 3)
	if cfg.Paired != nil {
		cfg.Paired(hl.HostName, hl.ClientName, hl.Mode, words)
	}
	_ = st.SetReadDeadline(time.Now().Add(ApproveWait + 10*time.Second))
	if f, err = readFrame(st); err != nil {
		return fail(errors.New("the host didn't let this device in"))
	}
	_ = st.SetReadDeadline(time.Time{})
	ans, err := openFrame(pr.h2c, 1, f)
	if err != nil || len(ans) < 1 {
		return fail(errors.New("pairing failed"))
	}
	if ans[0] != 1 || len(ans) != 1+SeedLen {
		return fail(errors.New("the host declined"))
	}
	holes := make([]byte, 0, 3*SeedLen)
	holes = append(holes, mine...)
	holes = append(holes, theirs...)
	holes = append(holes, ans[1:]...)
	wipe(ans)
	defer wipe(holes)
	sealed, err := cfg.Sealer.Seal("holes", holes)
	if err != nil {
		return fail(err)
	}
	if !stopWatch() {
		return fail(ctx.Err())
	}
	c2h, h2c := rootChains(hk, pr, holes, hl.Mode, hl.SessionID, hl.ClientName)
	t := newTunnel(roleClient, st, closeAll, func() ([]byte, error) { return cfg.Sealer.Open("holes", sealed) },
		holes, c2h, h2c, RekeyPolicy{}, cfg.Opener)
	wipe(c2h[:])
	wipe(h2c[:])
	t.Mode, t.Peer, t.Self, t.SessionID, t.Words = hl.Mode, hl.HostName, hl.ClientName, hl.SessionID, words
	ok = true
	t.start()
	return t, nil
}
