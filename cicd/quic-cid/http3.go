// Adapted from the Phase 4.4b FullNAT S2 fixture.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/logging"
)

const blocks = 128
const cr = 3
const sdk = "v0.53.0"

var block = bytes.Repeat([]byte("qlb-v1-http3-123"), 1024)

type cidGen struct{ ip net.IP }

func (g cidGen) ConnectionIDLen() int { return 9 }
func (g cidGen) GenerateConnectionID() (quic.ConnectionID, error) {
	b := [9]byte{cr << 5}
	copy(b[1:5], g.ip)
	_, err := rand.Read(b[5:])
	if err == nil {
		emit(map[string]any{"event": "issued-cid", "cid": hex.EncodeToString(b[:])})
	}
	return quic.ConnectionIDFromBytes(b[:]), err
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func emit(v any) { must(json.NewEncoder(os.Stdout).Encode(v)) }

func server(ip, release string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), DNSNames: []string{"qlb-e2e-private"}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	must(err)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: 17666})
	must(err)
	type connectionKey struct{}
	var seq atomic.Uint64
	tr := &quic.Transport{
		Conn:                  sock,
		ConnectionIDGenerator: cidGen{net.ParseIP(ip).To4()},
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			return context.WithValue(ctx, connectionKey{}, seq.Add(1)), nil
		},
	}
	tl := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{http3.NextProtoH3}}
	sentFrames := func(connection uint64, frames []logging.Frame) {
		for _, frame := range frames {
			if cid, ok := frame.(*logging.NewConnectionIDFrame); ok {
				emit(map[string]any{"event": "server-new-cid", "backend": ip, "time_ns": time.Now().UnixNano(),
					"connection": connection, "sequence": cid.SequenceNumber, "cid": cid.ConnectionID.String(), "length": cid.ConnectionID.Len()})
			}
		}
	}
	trace := func(ctx context.Context, _ logging.Perspective, _ quic.ConnectionID) *logging.ConnectionTracer {
		connection := ctx.Value(connectionKey{}).(uint64)
		return &logging.ConnectionTracer{
			SentShortHeaderPacket: func(_ *logging.ShortHeader, _ logging.ByteCount, _ logging.ECN, _ *logging.AckFrame, frames []logging.Frame) {
				sentFrames(connection, frames)
			},
			SentLongHeaderPacket: func(hdr *logging.ExtendedHeader, _ logging.ByteCount, _ logging.ECN, _ *logging.AckFrame, frames []logging.Frame) {
				if logging.PacketTypeFromHeader(&hdr.Header) == logging.PacketTypeInitial {
					emit(map[string]any{"event": "server-initial-cid", "backend": ip, "time_ns": time.Now().UnixNano(),
						"connection": connection, "cid": hdr.SrcConnectionID.String()})
				}
				sentFrames(connection, frames)
			},
		}
	}
	l, err := tr.Listen(tl, &quic.Config{MaxIdleTimeout: 75 * time.Second, Tracer: trace})
	must(err)
	srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connection := r.Context().Value(connectionKey{})
			emit(map[string]any{"event": "start", "backend": ip, "path": r.URL.Path, "connection": connection})
			w.Header().Set("X-QLB-Backend", ip)
			for i := 0; i < blocks; i++ {
				if _, err := w.Write(block); err != nil {
					return
				}
				if i == 3 {
					w.(http.Flusher).Flush()
					// Hold the remainder of the original response until the new socket has sent.
					until := time.Now().Add(8 * time.Second)
					for {
						if _, err := os.Stat(release); err == nil {
							break
						} else if !os.IsNotExist(err) || time.Now().After(until) || r.Context().Err() != nil {
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
			}
			emit(map[string]any{"event": "complete", "backend": ip, "path": r.URL.Path,
				"connection": connection, "bytes": blocks * len(block)})
		}),
	}
	emit(map[string]any{"event": "ready", "backend": ip, "sdk": sdk, "cr": cr,
		"sid": hex.EncodeToString(net.ParseIP(ip).To4()), "length": 9})
	must(srv.ServeListener(l))
}

type rebindConn struct {
	net.PacketConn
	active     atomic.Pointer[net.UDPConn]
	writeMu    sync.Mutex
	original   *net.UDPConn
	release    string
	postWrites atomic.Uint32
	postReads  atomic.Uint32
}

func (r *rebindConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		current := r.active.Load()
		n, a, err := current.ReadFrom(p)
		if err == nil && current != r.original && r.postReads.Add(1) <= 5 {
			emit(map[string]any{"event": "socket-read-new", "time_ns": time.Now().UnixNano(), "bytes": n, "remote": a.String(), "local": current.LocalAddr().String()})
		}
		if err == nil || current == r.active.Load() {
			return n, a, err
		}
	}
}
func (r *rebindConn) WriteTo(p []byte, a net.Addr) (int, error) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	current := r.active.Load()
	sentAt := time.Now().UnixNano()
	n, err := current.WriteTo(p, a)
	if current != r.original && err == nil && r.postWrites.Add(1) == 1 {
		if n != len(p) || len(p) < 10 || p[0]&0xc0 != 0x40 {
			return n, fmt.Errorf("first new-port packet was not a complete short header")
		}
		emit(map[string]any{"event": "socket-write-new", "local": current.LocalAddr().String(),
			"sha256": fmt.Sprintf("%x", sha256.Sum256(p)), "cid": hex.EncodeToString(p[1:10]), "time_ns": sentAt})
		must(os.WriteFile(r.release, []byte("new socket sent\n"), 0644))
	}
	return n, err
}
func (r *rebindConn) switchSocket(next *net.UDPConn) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	old := r.active.Swap(next)
	return old.Close()
}

func (r *rebindConn) SetReadDeadline(t time.Time) error  { return r.active.Load().SetReadDeadline(t) }
func (r *rebindConn) SetWriteDeadline(t time.Time) error { return r.active.Load().SetWriteDeadline(t) }
func (r *rebindConn) SetDeadline(t time.Time) error      { return r.active.Load().SetDeadline(t) }

func client(addr, ip, caseID, release string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg := &quic.Config{HandshakeIdleTimeout: 4 * time.Second, MaxIdleTimeout: 10 * time.Second}
	cfg.Tracer = func(_ context.Context, _ logging.Perspective, _ quic.ConnectionID) *logging.ConnectionTracer {
		return &logging.ConnectionTracer{
			StartedConnection: func(_, _ net.Addr, _, _ logging.ConnectionID) {
				emit(map[string]any{"event": "connection-start"})
			},
		}
	}
	dest, err := net.ResolveUDPAddr("udp4", addr)
	must(err)
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	must(err)
	defer sock.Close()
	migrator := &rebindConn{PacketConn: sock, original: sock, release: release}
	migrator.active.Store(sock)
	tr := &quic.Transport{Conn: migrator}
	defer tr.Close()
	// Both ends are disposable fixture endpoints with an ephemeral server certificate.
	emit(map[string]any{"event": "dial", "connection": caseID, "sdk": sdk})
	q, err := tr.Dial(ctx, dest, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, cfg)
	must(err)
	defer q.CloseWithError(0, "done")
	emit(map[string]any{"event": "handshake", "connection": caseID, "alpn": q.ConnectionState().TLS.NegotiatedProtocol})
	// Bind HTTP/3 to this QUIC connection. There is no transport dial callback.
	h3 := (&http3.Transport{}).NewClientConn(q)
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/"+caseID, nil)
	must(err)
	response, err := h3.RoundTrip(req)
	must(err)
	defer response.Body.Close()
	old := sock.LocalAddr().String()
	backend := response.Header.Get("X-QLB-Backend")
	emit(map[string]any{"event": "headers", "connection": caseID, "backend": backend,
		"old": old, "status": response.StatusCode})
	hash := sha256.New()
	before, err := io.CopyN(hash, response.Body, 4*int64(len(block)))
	must(err)
	next, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	must(err)
	defer next.Close()
	newAddr := next.LocalAddr().String()
	emit(map[string]any{"event": "switching", "connection": caseID, "old": old, "new": newAddr, "before": before})
	must(migrator.switchSocket(next))
	// Queue an authenticated, ACK-eliciting frame without touching the response stream.
	probe, err := q.OpenUniStream()
	must(err)
	probe.CancelWrite(0)
	after, err := io.Copy(hash, response.Body)
	must(err)
	emit(map[string]any{"event": "result", "connection": caseID, "backend": backend, "status": response.StatusCode,
		"protocol": response.Proto, "old": old, "new": newAddr, "before": before, "after": after,
		"bytes": before + after, "sha256": hex.EncodeToString(hash.Sum(nil))})
}

func main() {
	switch os.Args[1] {
	case "server":
		server(os.Args[2], os.Args[3])
	case "client":
		client(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	default:
		panic("expected server or client")
	}
}
