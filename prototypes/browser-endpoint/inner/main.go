//go:build js

// PROTOTYPE for #553, throwaway. The caller half of an Endpoint link, inside a browser.
//
// quic-go runs over a virtual PacketConn whose packets the page moves through outer WebTransport
// datagrams. The identity key stays in WebCrypto: every TLS signature goes through `sign`.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// carrier is the link's PacketConn. It drops instead of blocking, in both directions.
type carrier struct {
	send    js.Value
	packets chan []byte
	closed  chan struct{}
	sent    atomic.Int64
	largest atomic.Int64
	dropped atomic.Int64
}

var virtualPeer = &net.UDPAddr{IP: net.ParseIP("fd00::1"), Port: 1}

func (c *carrier) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.packets:
		return copy(p, packet), virtualPeer, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *carrier) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.sent.Add(1)
	c.largest.Store(max(c.largest.Load(), int64(len(p))))
	c.send.Invoke(toJS(p))
	return len(p), nil
}

func (c *carrier) Close() error                     { return nil }
func (c *carrier) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.ParseIP("fd00::2"), Port: 1} }
func (c *carrier) SetDeadline(time.Time) error      { return nil }
func (c *carrier) SetReadDeadline(time.Time) error  { return nil }
func (c *carrier) SetWriteDeadline(time.Time) error { return nil }

func toJS(p []byte) js.Value {
	array := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(array, p)
	return array
}

func fromJS(value js.Value) []byte {
	p := make([]byte, value.Get("length").Int())
	js.CopyBytesToGo(p, value)
	return p
}

// await blocks this goroutine, not the browser's event loop.
func await(promise js.Value) (js.Value, error) {
	type result struct {
		value js.Value
		err   error
	}
	done := make(chan result, 1)
	resolve := js.FuncOf(func(_ js.Value, args []js.Value) any { done <- result{value: args[0]}; return nil })
	reject := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- result{err: errors.New(args[0].Call("toString").String())}
		return nil
	})
	defer resolve.Release()
	defer reject.Release()
	promise.Call("then", resolve, reject)
	r := <-done
	return r.value, r.err
}

// webCryptoKey signs with a non-extractable WebCrypto P-256 key. WebCrypto hashes the message
// itself, so this needs crypto.MessageSigner rather than a pre-hashed Sign.
type webCryptoKey struct {
	public     *ecdsa.PublicKey
	sign       js.Value
	signatures int
}

func (k *webCryptoKey) Public() crypto.PublicKey { return k.public }
func (k *webCryptoKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("WebCrypto cannot sign a digest")
}
func (k *webCryptoKey) SignMessage(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("want SHA-256")
	}
	value, err := await(k.sign.Invoke(toJS(message)))
	if err != nil {
		return nil, err
	}
	k.signatures++
	raw := fromJS(value)
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
}

type report map[string]any

func dial(options js.Value, link *carrier) (out report, err error) {
	out = report{}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	defer close(link.closed)
	defer func() {
		out["packets_sent"], out["largest_packet"] = link.sent.Load(), link.largest.Load()
		out["receive_queue_drops"] = link.dropped.Load()
	}()

	public, err := x509.ParsePKIXPublicKey(fromJS(options.Get("spki")))
	if err != nil {
		return out, err
	}
	key := &webCryptoKey{public: public.(*ecdsa.PublicKey), sign: options.Get("sign")}
	defer func() { out["webcrypto_signatures"] = key.signatures }()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(10, 0, 0),
		DNSNames: []string{"runewarp-endpoint"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		return out, fmt.Errorf("certificate: %w", err)
	}

	pin := options.Get("pin").String()
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13, NextProtos: []string{"h3"},
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
		// No WebPKI name exists for a peer. crypto/tls still checks the CertificateVerify signature,
		// and VerifyConnection applies the pin, which did not come from the Relay.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(digest[:]) != pin {
				return errors.New("pinned identity mismatch")
			}
			return nil
		},
	}
	packetSize := uint16(options.Get("packetSize").Int())
	started := time.Now()
	transport := &quic.Transport{Conn: link}
	conn, err := transport.Dial(ctx, virtualPeer, tlsConfig, &quic.Config{
		EnableDatagrams: true, InitialPacketSize: packetSize, DisablePathMTUDiscovery: true,
		KeepAlivePeriod: 5 * time.Second, MaxIdleTimeout: 20 * time.Second,
	})
	if err != nil {
		return out, fmt.Errorf("link handshake: %w", err)
	}
	defer conn.CloseWithError(0x100, "") // H3_NO_ERROR
	state := conn.ConnectionState()
	out["handshake_ms"] = time.Since(started).Milliseconds()
	out["kx"], out["alpn"], out["tls"] = state.TLS.CurveID.String(), state.TLS.NegotiatedProtocol, tls.VersionName(state.TLS.Version)
	out["packet_size"] = packetSize

	// WebTransport on draft-07, which Core's stack speaks: webtransport-go 0.14 is draft-15 only.
	h3 := (&http3.Transport{EnableDatagrams: true, AdditionalSettings: map[uint64]uint64{
		0x2b603742: 1, 0xc671706a: 1,
	}}).NewClientConn(conn)
	session, err := h3.OpenRequestStream(ctx)
	if err != nil {
		return out, err
	}
	target, _ := url.Parse("https://link/v1/link")
	if err = session.SendRequestHeader(&http.Request{Method: http.MethodConnect, Proto: "webtransport", Host: "link", URL: target, Header: http.Header{}}); err != nil {
		return out, err
	}
	response, err := session.ReadResponse()
	if err != nil {
		return out, err
	}
	if response.StatusCode != 200 {
		return out, fmt.Errorf("link CONNECT: %d", response.StatusCode)
	}

	flow := func(service, transport string) (*quic.Stream, error) {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		header := quicvarint.Append(nil, 0x41)
		header = quicvarint.Append(header, uint64(session.StreamID()))
		_, err = fmt.Fprintf(stream, "%s{\"service\":%q,\"transport\":%q}\n", header, service, transport)
		return stream, err
	}

	// One reliable exchange: a canary, then bulk, then FIN both ways.
	stream, err := flow("notes", "tcp")
	if err != nil {
		return out, err
	}
	body := append([]byte(options.Get("canary").String()), bytes.Repeat([]byte("stream body "), options.Get("bulk").Int()/12)...)
	started = time.Now()
	go func() { stream.Write(body); stream.Close() }()
	answer, err := io.ReadAll(stream)
	if err != nil {
		return out, fmt.Errorf("stream: %w", err)
	}
	out["stream_ok"], out["stream_bytes"] = bytes.Equal(answer, bytes.ToUpper(body)), len(answer)
	out["stream_ms"] = time.Since(started).Milliseconds()

	// An unknown Service is refused without reaching anything.
	if stream, err = flow("other", "tcp"); err != nil {
		return out, err
	}
	_, err = io.ReadAll(stream)
	out["unknown_service"] = fmt.Sprint(err)
	stream.Close()

	// One unreliable exchange, then the real payload limits in both directions.
	if stream, err = flow("notes", "udp"); err != nil {
		return out, err
	}
	line := make([]byte, 256)
	n, err := stream.Read(line)
	if err != nil {
		return out, err
	}
	var accepted struct{ Flow, Peer_max int }
	if err = json.Unmarshal(line[:n], &accepted); err != nil {
		return out, err
	}
	out["peer_claimed_max_udp"] = accepted.Peer_max
	exchange := func(payload []byte) ([]byte, error) {
		if err := session.SendDatagram(append([]byte{byte(accepted.Flow)}, payload...)); err != nil {
			return nil, err
		}
		wait, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		reply, err := session.ReceiveDatagram(wait)
		if err != nil {
			return nil, err
		}
		return reply[1:], nil
	}
	canary := []byte(options.Get("canary").String() + " datagram")
	reply, err := exchange(canary)
	out["datagram_ok"] = err == nil && bytes.Equal(reply, bytes.ToUpper(canary))
	_, err = exchange(bytes.Repeat([]byte("u"), 1200))
	out["udp_1200_error"] = fmt.Sprint(err)
	for size := 1200; size > 1000; size-- {
		if reply, err = exchange(bytes.Repeat([]byte("u"), size)); err == nil {
			out["max_udp_round_trip"] = len(reply)
			break
		}
	}
	reply, err = exchange([]byte("MAX"))
	out["max_udp_from_peer"], out["max_udp_from_peer_error"] = len(reply), fmt.Sprint(err)
	stream.Close()
	io.Copy(io.Discard, stream)
	return out, nil
}

func main() {
	js.Global().Set("linkOpen", js.FuncOf(func(_ js.Value, args []js.Value) any {
		options := args[0]
		link := &carrier{send: options.Get("send"), packets: make(chan []byte, 4096), closed: make(chan struct{})}
		handle := js.Global().Get("Object").New()
		handle.Set("receive", js.FuncOf(func(_ js.Value, args []js.Value) any {
			select {
			case link.packets <- fromJS(args[0]):
			default:
				link.dropped.Add(1)
			}
			return nil
		}))
		handle.Set("run", js.Global().Get("Promise").New(js.FuncOf(func(_ js.Value, settle []js.Value) any {
			resolve := settle[0]
			go func() {
				out, err := dial(options, link)
				if err != nil {
					out["error"] = err.Error()
				}
				encoded, _ := json.Marshal(out)
				resolve.Invoke(string(encoded))
			}()
			return nil
		})))
		return handle
	}))
	js.Global().Get("linkReady").Invoke()
	select {}
}
