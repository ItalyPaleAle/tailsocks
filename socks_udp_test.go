package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func requestUDP(t *testing.T, listener net.Listener) (net.Conn, []byte) {
	t.Helper()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	dialer := net.Dialer{Timeout: 3 * time.Second}
	control, err := dialer.DialContext(t.Context(), "tcp4", net.JoinHostPort("127.0.0.1", port))
	require.NoError(t, err)
	t.Cleanup(func() { _ = control.Close() })
	require.NoError(t, control.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = control.Write([]byte{5, 1, 0})
	require.NoError(t, err)
	greeting := make([]byte, 2)
	_, err = io.ReadFull(control, greeting)
	require.NoError(t, err)
	require.Equal(t, []byte{5, 0}, greeting)
	_, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	response := make([]byte, 10)
	_, err = io.ReadFull(control, response)
	require.NoError(t, err)
	return control, response
}

func TestUDPAssociation(t *testing.T) {
	resolver := &stubResolver{ip: net.IPv4(127, 0, 0, 1)}
	l, _, err := startSocksProxy(t.Context(), newTunnelDialer(directDialer{}, resolver), resolver, "127.0.0.1:0", "", "")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	control, reply := requestUDP(t, l)
	require.Equal(t, []byte{5, 0, 0, 1, 127, 0, 0, 1}, reply[:8])
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
	client, err := net.DialUDP("udp4", nil, relay)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	// One control connection must serve multiple destinations through the configured resolver
	for _, host := range []string{"alpha.invalid", "bravo.invalid"} {
		target, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		t.Cleanup(func() { _ = target.Close() })
		require.NoError(t, target.SetDeadline(time.Now().Add(5*time.Second)))
		// Both test names have the same wire length
		const nameLen = len("alpha.invalid")
		require.Len(t, host, nameLen)
		header := append([]byte{0, 0, 0, 3, byte(nameLen)}, host...)
		header = binary.BigEndian.AppendUint16(header, netip.MustParseAddrPort(target.LocalAddr().String()).Port())
		_, err = client.Write(append(header, "request"...))
		require.NoError(t, err)
		buf := make([]byte, 256)
		n, peer, readErr := target.ReadFromUDP(buf)
		require.NoError(t, readErr)
		require.Equal(t, "request", string(buf[:n]))
		_, err = target.WriteToUDP([]byte("response"), peer)
		require.NoError(t, err)
		n, err = client.Read(buf)
		require.NoError(t, err)
		require.Equal(t, append(header, "response"...), buf[:n])
	}
	require.Equal(t, []string{"alpha.invalid", "bravo.invalid"}, resolver.resolved())
	require.NoError(t, control.Close())
	require.Eventually(t, func() bool {
		probe, listenErr := net.ListenUDP("udp4", relay)
		if listenErr != nil {
			return false
		}
		_ = probe.Close()
		return true
	}, 2*time.Second, 20*time.Millisecond)
}

func TestWildcardListenerStaysTCPOnly(t *testing.T) {
	resolver := &stubResolver{}
	l, _, err := startSocksProxy(t.Context(), directDialer{}, resolver, "0.0.0.0:0", "", "")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	_, reply := requestUDP(t, l)
	require.Equal(t, byte(7), reply[1])
}

func TestUDPFailedTunnelDoesNotDialDirect(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = target.Close() }()

	tunnel := &recordingDialer{}
	l, _, err := startSocksProxy(t.Context(), tunnel, &stubResolver{}, "127.0.0.1:0", "", "")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	_, reply := requestUDP(t, l)
	require.Equal(t, byte(0), reply[1])
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
	client, err := net.DialUDP("udp4", nil, relay)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	header := binary.BigEndian.AppendUint16([]byte{0, 0, 0, 1, 127, 0, 0, 1}, netip.MustParseAddrPort(target.LocalAddr().String()).Port())
	_, err = client.Write(append(header, "must not arrive"...))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(tunnel.dialed()) > 0 }, time.Second, 10*time.Millisecond)
	require.Equal(t, []string{target.LocalAddr().String()}, tunnel.dialed())
	require.NoError(t, target.SetReadDeadline(time.Now().Add(250*time.Millisecond)))
	_, _, err = target.ReadFromUDP(make([]byte, 128))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}
