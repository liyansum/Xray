package trojan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	internetstat "github.com/xtls/xray-core/transport/internet/stat"
)

const testUUID = "550e8400-e29b-41d4-a716-446655440000"

const secondTestUUID = "7d9e5f26-75e4-4f7e-9c49-2b8d619cdb93"

func testMultiUser(t testing.TB) *protocol.MemoryUser {
	t.Helper()
	return testMultiUserWithCredentials(t, testUUID, "multi@example.com")
}

func testMultiUserWithCredentials(t testing.TB, password, email string) *protocol.MemoryUser {
	t.Helper()
	account, err := (&Account{Password: password}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.MemoryUser{Email: email, Level: 1, Account: account}
}

func testMultiServer(t testing.TB) (*Server, *protocol.MemoryUser) {
	t.Helper()
	server := &Server{validator: new(Validator), multi: newMultiUserRegistry()}
	user := testMultiUser(t)
	if err := server.addUser(user); err != nil {
		t.Fatal(err)
	}
	return server, user
}

func TestMultiProtocolAuthentication(t *testing.T) {
	server, user := testMultiServer(t)

	trojanCredential := append(append([]byte(nil), user.Account.(*MemoryAccount).Key...), '\r', '\n')
	anyTLSCredential := sha256.Sum256([]byte(testUUID))
	vlessID, _, err := userProtocolKeys(user)
	if err != nil {
		t.Fatal(err)
	}
	vlessCredential := append([]byte{0}, vlessID[:]...)

	tests := []struct {
		name       string
		credential []byte
		kind       inboundProtocol
	}{
		{name: "trojan", credential: trojanCredential, kind: inboundTrojan},
		{name: "vless", credential: vlessCredential, kind: inboundVLESS},
		{name: "anytls-v2", credential: anyTLSCredential[:], kind: inboundAnyTLS},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			kind, gotUser, err := server.detectProtocol(test.credential)
			if err != nil || kind != test.kind || gotUser != user {
				t.Fatalf("kind=%d user=%v err=%v", kind, gotUser, err)
			}
		})
	}
	for split := 1; split < len(trojanCredential); split++ {
		kind, gotUser, err := server.detectProtocol(trojanCredential[:split])
		if err != errNeedMoreData {
			t.Fatalf("fragmented Trojan split %d: expected more data, got kind=%d user=%v err=%v", split, kind, gotUser, err)
		}
	}

	for name, probe := range map[string][]byte{
		"matching AnyTLS hash prefix": anyTLSCredential[:16],
		"unrelated binary prefix":     {0xff, 0x7f, 0x10, 0x80},
		"VLESS-looking prefix":        vlessCredential[:16],
	} {
		if _, gotUser, err := server.detectProtocol(probe); err == nil || err == errNeedMoreData || gotUser != nil {
			t.Fatalf("%s exposed a credential-dependent wait: user=%v err=%v", name, gotUser, err)
		}
	}

	if _, _, err := server.detectProtocol([]byte("GET / HTTP/1.1\r\n")); err == nil || err == errNeedMoreData {
		t.Fatalf("HTTP probe should be sent to fallback, got %v", err)
	}
}

func TestMultiProtocolDynamicUserUpdate(t *testing.T) {
	server, user := testMultiServer(t)
	credential := sha256.Sum256([]byte(testUUID))
	if err := server.removeUser(user.Email); err != nil {
		t.Fatal(err)
	}
	if _, gotUser, err := server.detectProtocol(credential[:]); err == nil || gotUser != nil {
		t.Fatalf("removed AnyTLS user was accepted: user=%v err=%v", gotUser, err)
	}
	if err := server.addUser(user); err != nil {
		t.Fatal(err)
	}
	if kind, gotUser, err := server.detectProtocol(credential[:]); err != nil || kind != inboundAnyTLS || gotUser != user {
		t.Fatalf("re-added AnyTLS user was not accepted: kind=%d user=%v err=%v", kind, gotUser, err)
	}
}

func TestMultiProtocolAuthenticationSeparatesUsers(t *testing.T) {
	server := &Server{validator: new(Validator), multi: newMultiUserRegistry()}
	users := []*protocol.MemoryUser{
		testMultiUserWithCredentials(t, testUUID, "first@example.com"),
		testMultiUserWithCredentials(t, secondTestUUID, "second@example.com"),
	}
	for _, user := range users {
		if err := server.addUser(user); err != nil {
			t.Fatal(err)
		}
	}

	for _, user := range users {
		vlessID, anyTLSHash, err := userProtocolKeys(user)
		if err != nil {
			t.Fatal(err)
		}
		credentials := []struct {
			kind inboundProtocol
			data []byte
		}{
			{kind: inboundTrojan, data: append(append([]byte(nil), user.Account.(*MemoryAccount).Key...), '\r', '\n')},
			{kind: inboundVLESS, data: append([]byte{0}, vlessID[:]...)},
			{kind: inboundAnyTLS, data: anyTLSHash[:]},
		}
		for _, credential := range credentials {
			kind, authenticated, err := server.detectProtocol(credential.data)
			if err != nil || kind != credential.kind || authenticated != user {
				t.Fatalf("email=%s kind=%d authenticated=%v err=%v", user.Email, kind, authenticated, err)
			}
		}
	}

	unknown := testMultiUserWithCredentials(t, "c5d92df3-b90a-4adb-94d6-818a28bff9c0", "unknown@example.com")
	unknownVLESS, unknownAnyTLS, err := userProtocolKeys(unknown)
	if err != nil {
		t.Fatal(err)
	}
	for name, credential := range map[string][]byte{
		"trojan": append(append([]byte(nil), unknown.Account.(*MemoryAccount).Key...), '\r', '\n'),
		"vless":  append([]byte{0}, unknownVLESS[:]...),
		"anytls": unknownAnyTLS[:],
	} {
		if _, authenticated, err := server.detectProtocol(credential); err == nil || authenticated != nil {
			t.Fatalf("unknown %s credential was accepted as %v", name, authenticated)
		}
	}
}

func TestMultiProtocolRejectsDuplicateUUID(t *testing.T) {
	server := &Server{validator: new(Validator), multi: newMultiUserRegistry()}
	first := testMultiUserWithCredentials(t, testUUID, "first@example.com")
	// UUID parsing is case-insensitive for VLESS, so a differently formatted
	// password must not overwrite the first user's normalized VLESS identity.
	duplicate := testMultiUserWithCredentials(t, strings.ToUpper(testUUID), "duplicate@example.com")
	if err := server.addUser(first); err != nil {
		t.Fatal(err)
	}
	if err := server.addUser(duplicate); err == nil {
		t.Fatal("the same UUID was assigned to two users")
	}

	vlessID, anyTLSHash, err := userProtocolKeys(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range [][]byte{
		append(append([]byte(nil), first.Account.(*MemoryAccount).Key...), '\r', '\n'),
		append([]byte{0}, vlessID[:]...),
		anyTLSHash[:],
	} {
		_, authenticated, err := server.detectProtocol(credential)
		if err != nil || authenticated != first {
			t.Fatalf("duplicate UUID changed credential ownership: user=%v err=%v", authenticated, err)
		}
	}
	if server.validator.GetByEmail(duplicate.Email) != nil {
		t.Fatal("rejected duplicate user remained registered by email")
	}
}

func TestMultiProtocolAuthenticationDuringUserUpdates(t *testing.T) {
	server := &Server{validator: new(Validator), multi: newMultiUserRegistry()}
	stable := testMultiUserWithCredentials(t, testUUID, "stable@example.com")
	rotating := testMultiUserWithCredentials(t, secondTestUUID, "rotating@example.com")
	if err := server.addUser(stable); err != nil {
		t.Fatal(err)
	}
	if err := server.addUser(rotating); err != nil {
		t.Fatal(err)
	}
	stableVLESS, stableAnyTLS, err := userProtocolKeys(stable)
	if err != nil {
		t.Fatal(err)
	}
	credentials := [][]byte{
		append(append([]byte(nil), stable.Account.(*MemoryAccount).Key...), '\r', '\n'),
		append([]byte{0}, stableVLESS[:]...),
		stableAnyTLS[:],
	}

	updates := make(chan error, 1)
	go func() {
		for range 1_000 {
			if err := server.removeUser(rotating.Email); err != nil {
				updates <- err
				return
			}
			if err := server.addUser(rotating); err != nil {
				updates <- err
				return
			}
		}
		updates <- nil
	}()

	for range 5_000 {
		for _, credential := range credentials {
			_, authenticated, err := server.detectProtocol(credential)
			if err != nil || authenticated != stable {
				t.Fatalf("stable credential changed during another user update: user=%v err=%v", authenticated, err)
			}
		}
	}
	if err := <-updates; err != nil {
		t.Fatal(err)
	}
}

func makeVLESSRequest(t *testing.T, user *protocol.MemoryUser, flow string) []byte {
	return makeVLESSRequestFor(t, user, flow, protocol.RequestCommandTCP, net.TCPDestination(net.DomainAddress("example.com"), 443))
}

func makeVLESSRequestFor(t *testing.T, user *protocol.MemoryUser, flow string, command protocol.RequestCommand, destination net.Destination) []byte {
	t.Helper()
	id, _, err := userProtocolKeys(user)
	if err != nil {
		t.Fatal(err)
	}
	request := append([]byte{0}, id[:]...)
	var addons []byte
	if flow != "" {
		addons = protowire.AppendTag(addons, 1, protowire.BytesType)
		addons = protowire.AppendString(addons, flow)
	}
	request = append(request, byte(len(addons)))
	request = append(request, addons...)
	request = append(request, byte(command))
	if command == protocol.RequestCommandMux {
		return request
	}
	var encodedDestination bytes.Buffer
	if err := vlessAddressParser.WriteAddressPort(&encodedDestination, destination.Address, destination.Port); err != nil {
		t.Fatal(err)
	}
	return append(request, encodedDestination.Bytes()...)
}

func TestVLESSRequestFlowModes(t *testing.T) {
	user := testMultiUser(t)
	for _, expectedFlow := range []string{"", "xtls-rprx-vision"} {
		request := makeVLESSRequest(t, user, expectedFlow)
		id, destination, flow, command, err := readVLESSRequest(bytes.NewReader(request), user)
		if err != nil {
			t.Fatal(err)
		}
		if len(id) != 16 || destination.String() != "tcp:example.com:443" || flow != expectedFlow || command != protocol.RequestCommandTCP {
			t.Fatalf("id=%x destination=%s flow=%q command=%v", id, destination.String(), flow, command)
		}
	}
	if _, _, _, _, err := readVLESSRequest(bytes.NewReader(makeVLESSRequest(t, user, "unsupported-flow")), user); err == nil {
		t.Fatal("unsupported VLESS flow was accepted")
	}

	udpDestination := net.UDPDestination(net.DomainAddress("quic.example"), 443)
	udpRequest := makeVLESSRequestFor(t, user, "", protocol.RequestCommandUDP, udpDestination)
	_, destination, flow, command, err := readVLESSRequest(bytes.NewReader(udpRequest), user)
	if err != nil || destination != udpDestination || flow != "" || command != protocol.RequestCommandUDP {
		t.Fatalf("UDP destination=%s flow=%q command=%v err=%v", destination, flow, command, err)
	}
	for _, wireFlow := range []string{vlessVisionFlow, vlessVisionUDP443Flow} {
		visionUDP := makeVLESSRequestFor(t, user, wireFlow, protocol.RequestCommandUDP, udpDestination)
		_, destination, flow, command, err := readVLESSRequest(bytes.NewReader(visionUDP), user)
		if err != nil || destination != udpDestination || flow != vlessVisionFlow || command != protocol.RequestCommandUDP {
			t.Fatalf("flow=%q UDP destination=%s normalizedFlow=%q command=%v err=%v", wireFlow, destination, flow, command, err)
		}
	}

	for _, wireFlow := range []string{vlessVisionFlow, vlessVisionUDP443Flow} {
		muxRequest := makeVLESSRequestFor(t, user, wireFlow, protocol.RequestCommandMux, net.Destination{})
		_, destination, flow, command, err := readVLESSRequest(bytes.NewReader(muxRequest), user)
		if err != nil || destination != vlessMuxDestination || flow != vlessVisionFlow || command != protocol.RequestCommandMux {
			t.Fatalf("flow=%q Mux destination=%s normalizedFlow=%q command=%v err=%v", wireFlow, destination, flow, command, err)
		}
	}
}

func TestVLESSUDPPacketCodecPreservesDatagrams(t *testing.T) {
	var wire bytes.Buffer
	writer := newVLESSMultiLengthPacketWriter(buf.NewWriter(&wire))
	largePacket := bytes.Repeat([]byte{0x5a}, buf.Size+1024)
	packets := [][]byte{{0xc3, 0, 0, 1, 'q'}, []byte("second-datagram"), bytes.Repeat([]byte{0x35}, buf.Size), largePacket}
	mb := buf.MultiBuffer{buf.New()}
	for i, payload := range packets {
		if i%2 == 0 {
			packet := buf.NewPacket()
			if _, err := packet.Write(payload); err != nil {
				t.Fatal(err)
			}
			mb = append(mb, packet)
		} else {
			mb = append(mb, buf.FromBytes(payload))
		}
	}
	mb = append(mb, buf.FromBytes(make([]byte, 65536)))
	if err := writer.WriteMultiBuffer(mb); err != nil {
		t.Fatal(err)
	}

	reader := newVLESSLengthPacketReader(&wire)
	for _, expected := range packets {
		packet, err := reader.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, packet.Len())
		packet.Copy(data)
		buf.ReleaseMulti(packet)
		if !bytes.Equal(data, expected) {
			t.Fatalf("packet=%x expected=%x", data, expected)
		}
		if len(packet) != 1 {
			t.Fatalf("one datagram was split into %d buffers", len(packet))
		}
	}
	if wire.Len() != 0 {
		t.Fatalf("unexpected bytes after final datagram: %d", wire.Len())
	}
}

type testActivity struct{}

func (testActivity) Update() {}

type anyTLSDeadlineRecordingConn struct {
	stdnet.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *anyTLSDeadlineRecordingConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, deadline)
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(deadline)
}

func (c *anyTLSDeadlineRecordingConn) recordedDeadlines() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.deadlines...)
}

type anyTLSGatedWriteConn struct {
	mu                sync.Mutex
	writes            [][]byte
	firstWriteStarted chan struct{}
	releaseFirstWrite chan struct{}
	firstWriteOnce    sync.Once
	writeDeadlineSet  chan struct{}
	deadlineOnce      sync.Once
}

func newAnyTLSGatedWriteConn() *anyTLSGatedWriteConn {
	return &anyTLSGatedWriteConn{
		firstWriteStarted: make(chan struct{}),
		releaseFirstWrite: make(chan struct{}),
		writeDeadlineSet:  make(chan struct{}),
	}
}

func (c *anyTLSGatedWriteConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *anyTLSGatedWriteConn) Write(payload []byte) (int, error) {
	copyOfPayload := append([]byte(nil), payload...)
	c.mu.Lock()
	c.writes = append(c.writes, copyOfPayload)
	first := len(c.writes) == 1
	c.mu.Unlock()
	if first {
		c.firstWriteOnce.Do(func() { close(c.firstWriteStarted) })
		<-c.releaseFirstWrite
	}
	return len(payload), nil
}

func (c *anyTLSGatedWriteConn) Close() error                    { return nil }
func (c *anyTLSGatedWriteConn) LocalAddr() stdnet.Addr          { return nil }
func (c *anyTLSGatedWriteConn) RemoteAddr() stdnet.Addr         { return nil }
func (c *anyTLSGatedWriteConn) SetDeadline(time.Time) error     { return nil }
func (c *anyTLSGatedWriteConn) SetReadDeadline(time.Time) error { return nil }
func (c *anyTLSGatedWriteConn) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		c.deadlineOnce.Do(func() { close(c.writeDeadlineSet) })
	}
	return nil
}

func (c *anyTLSGatedWriteConn) recordedWrites() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	writes := make([][]byte, len(c.writes))
	for index, payload := range c.writes {
		writes[index] = append([]byte(nil), payload...)
	}
	return writes
}

func writeTestAnyTLSFrame(t *testing.T, writer io.Writer, command byte, streamID uint32, data []byte) {
	t.Helper()
	frame := make([]byte, anyTLSFrameHeaderSize+len(data))
	frame[0] = command
	binary.BigEndian.PutUint32(frame[1:5], streamID)
	binary.BigEndian.PutUint16(frame[5:7], uint16(len(data)))
	copy(frame[7:], data)
	if _, err := writer.Write(frame); err != nil {
		t.Fatal(err)
	}
}

func readTestAnyTLSFrame(t *testing.T, reader io.Reader) (byte, uint32, []byte) {
	t.Helper()
	var header [anyTLSFrameHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, int(binary.BigEndian.Uint16(header[5:7])))
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	return header[0], binary.BigEndian.Uint32(header[1:5]), data
}

func TestAnyTLSControlFrameUsesBoundedWriteDeadline(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	conn := &anyTLSDeadlineRecordingConn{Conn: serverConn}
	session := newAnyTLSServerSession(context.Background(), conn, conn, testActivity{}, func(*anyTLSStream) {})

	started := time.Now()
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- session.writeControlFrame(anyTLSCmdHeartResponse, 9, nil)
	}()
	command, streamID, data := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdHeartResponse || streamID != 9 || len(data) != 0 {
		t.Fatalf("unexpected control frame: command=%d stream=%d data=%x", command, streamID, data)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	deadlines := conn.recordedDeadlines()
	if len(deadlines) != 2 {
		t.Fatalf("control write installed %d deadlines, want set and clear", len(deadlines))
	}
	if deadlines[0].Before(started.Add(anyTLSControlTimeout-time.Second)) || deadlines[0].After(time.Now().Add(anyTLSControlTimeout)) {
		t.Fatalf("unexpected AnyTLS control deadline: %s", deadlines[0])
	}
	if !deadlines[1].IsZero() {
		t.Fatalf("AnyTLS control deadline was not cleared: %s", deadlines[1])
	}
	session.close()
}

func TestAnyTLSStreamWriteDeadline(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(3, session)

	if err := stream.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired stream write returned %v, want deadline exceeded", err)
	}
	if err := stream.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := stream.Write([]byte("ok"))
		writeDone <- err
	}()
	command, streamID, data := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdPSH || streamID != stream.id || string(data) != "ok" {
		t.Fatalf("unexpected data after clearing deadline: command=%d stream=%d data=%q", command, streamID, data)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	stream.abortRemote()
	session.close()
}

func TestAnyTLSLargeWriteFramesStayContiguous(t *testing.T) {
	conn := newAnyTLSGatedWriteConn()
	session := newAnyTLSServerSession(context.Background(), conn, conn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(5, session)
	payload := bytes.Repeat([]byte{0x5a}, 65536)

	dataDone := make(chan error, 1)
	go func() {
		written, err := stream.Write(payload)
		if err == nil && written != len(payload) {
			err = fmt.Errorf("large write returned %d bytes, want %d", written, len(payload))
		}
		dataDone <- err
	}()
	select {
	case <-conn.firstWriteStarted:
	case <-time.After(time.Second):
		t.Fatal("large AnyTLS write did not start")
	}

	controlStarted := make(chan struct{})
	controlDone := make(chan error, 1)
	go func() {
		close(controlStarted)
		controlDone <- session.writeControlFrame(anyTLSCmdHeartResponse, 0, nil)
	}()
	<-controlStarted
	select {
	case <-conn.writeDeadlineSet:
		// The deadline must be active while the control writer waits for a data
		// write that is already holding writeMu.
	case <-time.After(time.Second):
		t.Fatal("control deadline was not installed before waiting for the data writer")
	}
	close(conn.releaseFirstWrite)
	if err := <-dataDone; err != nil {
		t.Fatal(err)
	}
	if err := <-controlDone; err != nil {
		t.Fatal(err)
	}

	writes := conn.recordedWrites()
	if len(writes) != 3 {
		t.Fatalf("large write produced %d connection writes, want two PSH frames and one control frame", len(writes))
	}
	wantCommands := []byte{anyTLSCmdPSH, anyTLSCmdPSH, anyTLSCmdHeartResponse}
	wantLengths := []int{anyTLSInitialFramePayloadSize, len(payload) - anyTLSInitialFramePayloadSize, 0}
	for index, frame := range writes {
		if len(frame) < anyTLSFrameHeaderSize {
			t.Fatalf("write %d is shorter than an AnyTLS frame header", index)
		}
		if frame[0] != wantCommands[index] || int(binary.BigEndian.Uint16(frame[5:7])) != wantLengths[index] {
			t.Fatalf("write %d command=%d length=%d, want command=%d length=%d", index, frame[0], binary.BigEndian.Uint16(frame[5:7]), wantCommands[index], wantLengths[index])
		}
	}
	stream.abortRemote()
	session.close()
}

func TestAnyTLSV2Session(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	session := newAnyTLSServerSession(ctx, serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		if err := stream.handshakeSuccess(); err != nil {
			return
		}
		payload := make([]byte, 4)
		if _, err := io.ReadFull(stream, payload); err == nil && bytes.Equal(payload, []byte("ping")) {
			_, _ = stream.Write([]byte("pong"))
		}
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=2\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	command, _, data := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdServerSetting || string(data) != "v=2" {
		t.Fatalf("unexpected server settings: command=%d data=%q", command, data)
	}

	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, 1, nil)
	command, streamID, _ := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdSYNACK || streamID != 1 {
		t.Fatalf("unexpected SYNACK: command=%d stream=%d", command, streamID)
	}

	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdPSH, 1, []byte("ping"))
	command, streamID, data = readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdPSH || streamID != 1 || string(data) != "pong" {
		t.Fatalf("unexpected stream payload: command=%d stream=%d data=%q", command, streamID, data)
	}
	command, streamID, _ = readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdFIN || streamID != 1 {
		t.Fatalf("unexpected FIN: command=%d stream=%d", command, streamID)
	}

	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS server session did not stop")
	}
}

func TestAnyTLSV1Session(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	session := newAnyTLSServerSession(ctx, serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		if err := stream.handshakeSuccess(); err != nil {
			return
		}
		payload := make([]byte, 4)
		if _, err := io.ReadFull(stream, payload); err == nil && bytes.Equal(payload, []byte("ping")) {
			_, _ = stream.Write([]byte("pong"))
		}
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=1\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdHeartRequest, 0, nil)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, 1, nil)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdPSH, 1, []byte("ping"))

	command, streamID, data := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdPSH || streamID != 1 || string(data) != "pong" {
		t.Fatalf("v1 received a v2 control frame or bad payload: command=%d stream=%d data=%q", command, streamID, data)
	}
	command, streamID, _ = readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdFIN || streamID != 1 {
		t.Fatalf("unexpected FIN: command=%d stream=%d", command, streamID)
	}

	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS v1 server session did not stop")
	}
}

func TestAnyTLSV1V2AcceptOutOfOrderStreamIDs(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			serverConn, clientConn := stdnet.Pipe()
			defer clientConn.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			opened := make(chan uint32, 4)
			handlerErrors := make(chan error, 4)
			release := make(chan struct{})
			session := newAnyTLSServerSession(ctx, serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
				opened <- stream.id
				handlerErrors <- stream.handshakeSuccess()
				<-release
			})
			done := make(chan error, 1)
			go func() { done <- session.run() }()

			settings := []byte(fmt.Sprintf("v=%d\nclient=xray-test\npadding-md5=%s", version, anyTLSPaddingMD5))
			writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
			if version >= 2 {
				if command, _, _ := readTestAnyTLSFrame(t, clientConn); command != anyTLSCmdServerSetting {
					t.Fatalf("unexpected server settings command: %d", command)
				}
			}

			writeSYN := func(streamID uint32, expectSYNACK bool) {
				writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, streamID, nil)
				if expectSYNACK {
					command, responseStreamID, data := readTestAnyTLSFrame(t, clientConn)
					if command != anyTLSCmdSYNACK || responseStreamID != streamID || len(data) != 0 {
						t.Fatalf("SYN %d response: command=%d stream=%d data=%q", streamID, command, responseStreamID, data)
					}
				}
			}

			writeSYN(2, version >= 2)
			writeSYN(1, version >= 2) // Legal concurrent arrival after stream 2.
			writeSYN(2, false)        // Active duplicate is ignored by official servers.
			writeSYN(3, version >= 2) // Session must remain usable after both cases.

			openedIDs := make(map[uint32]bool, 3)
			for range 3 {
				select {
				case streamID := <-opened:
					openedIDs[streamID] = true
				case <-time.After(time.Second):
					t.Fatal("out-of-order AnyTLS stream did not open")
				}
			}
			if !openedIDs[1] || !openedIDs[2] || !openedIDs[3] {
				t.Fatalf("opened stream IDs=%v", openedIDs)
			}
			select {
			case duplicateID := <-opened:
				t.Fatalf("active duplicate SYN created another stream %d", duplicateID)
			case <-time.After(25 * time.Millisecond):
			}
			for range 3 {
				if err := <-handlerErrors; err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				t.Fatalf("out-of-order SYN killed the AnyTLS session: %v", err)
			default:
			}

			_ = clientConn.Close()
			close(release)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("AnyTLS session did not stop")
			}
		})
	}
}

func TestAnyTLSDoesNotCapActiveIncreasingStreams(t *testing.T) {
	const streamCount = 300
	serverConn, clientConn := stdnet.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	opened := make(chan uint32, streamCount)
	release := make(chan struct{})
	session := newAnyTLSServerSession(ctx, serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		opened <- stream.id
		<-release
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=1\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	for i := uint32(0); i < streamCount; i++ {
		writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, i*2+1, nil)
	}
	for i := uint32(0); i < streamCount; i++ {
		select {
		case streamID := <-opened:
			if streamID == 0 || streamID%2 == 0 {
				t.Fatalf("unexpected stream ID: %d", streamID)
			}
		case <-time.After(time.Second):
			t.Fatalf("only %d of %d increasing streams were opened", i, streamCount)
		}
	}

	_ = clientConn.Close()
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS server session did not stop")
	}
}

func TestAnyTLSSynchronousPipeBackpressuresSession(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	slowOpened := make(chan struct{})
	releaseRead := make(chan struct{})
	slowConsumed := make(chan struct{})
	releaseSlow := make(chan struct{})
	session := newAnyTLSServerSession(ctx, serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		if stream.id == 1 {
			close(slowOpened)
			<-releaseRead
			payload := make([]byte, len("unread payload"))
			_, _ = io.ReadFull(stream, payload)
			close(slowConsumed)
			<-releaseSlow
			return
		}
		_ = stream.handshakeSuccess()
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=2\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	if command, _, _ := readTestAnyTLSFrame(t, clientConn); command != anyTLSCmdServerSetting {
		t.Fatalf("unexpected server settings command: %d", command)
	}
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, 1, nil)
	<-slowOpened
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdPSH, 1, []byte("unread payload"))

	nextFrame := make([]byte, anyTLSFrameHeaderSize)
	nextFrame[0] = anyTLSCmdSYN
	binary.BigEndian.PutUint32(nextFrame[1:5], 3)
	nextWrite := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(nextFrame)
		nextWrite <- err
	}()
	select {
	case err := <-nextWrite:
		t.Fatalf("session read another frame before the stream consumed PSH: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	close(releaseRead)
	select {
	case <-slowConsumed:
	case <-time.After(time.Second):
		t.Fatal("slow stream did not consume its synchronous PSH")
	}
	select {
	case err := <-nextWrite:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("session did not resume after the stream consumed PSH")
	}

	command, streamID, _ := readTestAnyTLSFrame(t, clientConn)
	if command != anyTLSCmdSYNACK || streamID != 3 {
		t.Fatalf("unexpected resumed stream response: command=%d stream=%d", command, streamID)
	}

	_ = clientConn.Close()
	close(releaseSlow)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS server session did not stop")
	}
}

func TestAnyTLSSynchronousPipeHasNoReceiveQueue(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(1, session)

	payload := bytes.Repeat([]byte{0x5a}, 8192)
	delivered := make(chan error, 1)
	go func() { delivered <- stream.deliver(payload) }()
	select {
	case err := <-delivered:
		stream.abortRemote()
		t.Fatalf("synchronous delivery returned before a reader consumed it: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	readBuffer := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, readBuffer); err != nil {
		stream.abortRemote()
		t.Fatal(err)
	}
	select {
	case err := <-delivered:
		if err != nil {
			stream.abortRemote()
			t.Fatalf("synchronous delivery failed after consumption: %v", err)
		}
	case <-time.After(time.Second):
		stream.abortRemote()
		t.Fatal("synchronous delivery remained blocked after consumption")
	}
	stream.abortRemote()
}

func TestAnyTLSReadMultiBufferUses32KiBBatches(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(1, session)

	expected := bytes.Repeat([]byte{0x5a}, 65535)
	delivered := make(chan error, 1)
	go func() { delivered <- stream.deliver(expected) }()

	first, err := stream.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	firstLength := first.Len()
	if firstLength != anyTLSReadBatchSize || !bytes.Equal(first[0].Bytes(), expected[:anyTLSReadBatchSize]) {
		buf.ReleaseMulti(first)
		t.Fatalf("first AnyTLS uplink batch has length %d, want %d", firstLength, anyTLSReadBatchSize)
	}
	buf.ReleaseMulti(first)
	select {
	case err := <-delivered:
		stream.abortRemote()
		t.Fatalf("delivery returned before the complete PSH was consumed: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	second, err := stream.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	wantSecond := len(expected) - anyTLSReadBatchSize
	secondLength := second.Len()
	if secondLength != int32(wantSecond) || !bytes.Equal(second[0].Bytes(), expected[anyTLSReadBatchSize:]) {
		buf.ReleaseMulti(second)
		t.Fatalf("second AnyTLS uplink batch has length %d, want %d", secondLength, wantSecond)
	}
	buf.ReleaseMulti(second)
	select {
	case err := <-delivered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("delivery remained blocked after the complete PSH was consumed")
	}
	stream.abortRemote()
}

func TestAnyTLSReadMultiBufferPreservesHeaderRemainder(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(1, session)

	expected := bytes.Repeat([]byte{0x6b}, anyTLSReadBatchSize+17)
	delivered := make(chan error, 1)
	go func() { delivered <- stream.deliver(expected) }()

	header := make([]byte, 7)
	if _, err := io.ReadFull(stream, header); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header, expected[:len(header)]) {
		t.Fatal("AnyTLS stream header read changed payload contents")
	}

	var received []byte
	for len(received) < len(expected)-len(header) {
		batch, err := stream.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range batch {
			received = append(received, part.Bytes()...)
		}
		buf.ReleaseMulti(batch)
	}
	if !bytes.Equal(received, expected[len(header):]) {
		t.Fatal("AnyTLS MultiBuffer reads lost the remainder after header parsing")
	}
	if err := <-delivered; err != nil {
		t.Fatal(err)
	}
	stream.abortRemote()
}

func TestAnyTLSUplinkFramePoolClasses(t *testing.T) {
	for _, test := range []struct {
		length   int
		capacity int
	}{
		{1, 64},
		{64, 64},
		{65, 128},
		{8192, 8192},
		{8193, 16384},
		{anyTLSInitialFrameBufferSize, anyTLSLargeFrameSize},
		{anyTLSInitialFrameBufferSize + 1, anyTLSLargeFrameSize},
		{65535, anyTLSLargeFrameSize},
	} {
		expected := bytes.Repeat([]byte{byte(test.length)}, test.length)
		payload, storage, err := readAnyTLSFramePayload(bytes.NewReader(expected), len(expected))
		if err != nil {
			t.Fatalf("length %d: %v", test.length, err)
		}
		if capacity := cap(payload); capacity != test.capacity {
			putAnyTLSBufferStorage(storage)
			t.Fatalf("length %d has capacity %d, want %d", test.length, capacity, test.capacity)
		}
		if !bytes.Equal(payload, expected) {
			putAnyTLSBufferStorage(storage)
			t.Fatalf("length %d changed payload contents", test.length)
		}
		putAnyTLSBufferStorage(storage)
	}
}

func TestAnyTLSFrameBufferAbovePoolLimit(t *testing.T) {
	const size = anyTLSLargeFrameSize + anyTLSFrameHeaderSize
	storage := getAnyTLSBufferStorage(size)
	if capacity := cap(storage); capacity != size {
		putAnyTLSBufferStorage(storage)
		t.Fatalf("oversized control frame has capacity %d, want %d", capacity, size)
	}
	putAnyTLSBufferStorage(storage)
}

func TestAnyTLSConcurrentUplinkThroughput(t *testing.T) {
	const (
		streamCount    = 8
		bytesPerStream = 2 * 1024 * 1024
		frameSize      = 32 * 1024
	)
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()

	opened := make(chan uint32, streamCount)
	completed := make(chan error, streamCount)
	releaseHandlers := make(chan struct{})
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		opened <- stream.id
		buffer := make([]byte, frameSize)
		remaining := bytesPerStream
		for remaining > 0 {
			length := min(remaining, len(buffer))
			if _, err := io.ReadFull(stream, buffer[:length]); err != nil {
				completed <- err
				return
			}
			for _, value := range buffer[:length] {
				if value != byte(stream.id) {
					completed <- errors.New("payload crossed AnyTLS streams")
					return
				}
			}
			remaining -= length
		}
		completed <- nil
		<-releaseHandlers
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=1\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	for streamID := uint32(1); streamID <= streamCount; streamID++ {
		writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, streamID, nil)
	}
	for range streamCount {
		select {
		case <-opened:
		case <-time.After(time.Second):
			t.Fatal("concurrent AnyTLS stream did not open")
		}
	}

	var wireMu sync.Mutex
	var senders sync.WaitGroup
	sendErrors := make(chan error, streamCount)
	for streamID := uint32(1); streamID <= streamCount; streamID++ {
		senders.Add(1)
		go func() {
			defer senders.Done()
			payload := bytes.Repeat([]byte{byte(streamID)}, frameSize)
			frame := make([]byte, anyTLSFrameHeaderSize+frameSize)
			frame[0] = anyTLSCmdPSH
			binary.BigEndian.PutUint32(frame[1:5], streamID)
			binary.BigEndian.PutUint16(frame[5:7], frameSize)
			copy(frame[7:], payload)
			for sent := 0; sent < bytesPerStream; sent += frameSize {
				wireMu.Lock()
				_, err := clientConn.Write(frame)
				wireMu.Unlock()
				if err != nil {
					sendErrors <- err
					return
				}
			}
		}()
	}
	senders.Wait()
	close(sendErrors)
	for err := range sendErrors {
		if err != nil {
			t.Fatal(err)
		}
	}
	for range streamCount {
		select {
		case err := <-completed:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent AnyTLS throughput test timed out")
		}
	}

	_ = clientConn.Close()
	close(releaseHandlers)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS session did not stop after throughput test")
	}
}

func TestAnyTLSConcurrentDownlinkThroughput(t *testing.T) {
	const (
		streamCount    = 8
		bytesPerStream = 2 * 1024 * 1024
		frameSize      = 32 * 1024
	)
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()

	opened := make(chan uint32, streamCount)
	completed := make(chan error, streamCount)
	start := make(chan struct{})
	releaseHandlers := make(chan struct{})
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(stream *anyTLSStream) {
		opened <- stream.id
		<-start
		payload := bytes.Repeat([]byte{byte(stream.id)}, frameSize)
		for sent := 0; sent < bytesPerStream; sent += frameSize {
			if _, err := stream.Write(payload); err != nil {
				completed <- err
				return
			}
		}
		completed <- nil
		<-releaseHandlers
	})
	done := make(chan error, 1)
	go func() { done <- session.run() }()

	settings := []byte("v=1\nclient=xray-test\npadding-md5=" + anyTLSPaddingMD5)
	writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSettings, 0, settings)
	for streamID := uint32(1); streamID <= streamCount; streamID++ {
		writeTestAnyTLSFrame(t, clientConn, anyTLSCmdSYN, streamID, nil)
	}
	for range streamCount {
		select {
		case <-opened:
		case <-time.After(time.Second):
			t.Fatal("concurrent AnyTLS downlink stream did not open")
		}
	}
	close(start)
	if err := clientConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	received := make(map[uint32]int, streamCount)
	totalRemaining := streamCount * bytesPerStream
	for totalRemaining > 0 {
		command, streamID, payload := readTestAnyTLSFrame(t, clientConn)
		if command != anyTLSCmdPSH || streamID == 0 || streamID > streamCount {
			t.Fatalf("unexpected concurrent downlink frame: command=%d stream=%d", command, streamID)
		}
		for _, value := range payload {
			if value != byte(streamID) {
				t.Fatalf("payload crossed AnyTLS downlink streams: stream=%d", streamID)
			}
		}
		received[streamID] += len(payload)
		totalRemaining -= len(payload)
	}
	for streamID := uint32(1); streamID <= streamCount; streamID++ {
		if received[streamID] != bytesPerStream {
			t.Fatalf("stream %d received %d bytes, want %d", streamID, received[streamID], bytesPerStream)
		}
	}
	for range streamCount {
		select {
		case err := <-completed:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent AnyTLS downlink writer did not finish")
		}
	}

	_ = clientConn.Close()
	close(releaseHandlers)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("AnyTLS session did not stop after downlink throughput test")
	}
}

func TestAnyTLSWriteMultiBufferPacksPoolAlignedFrames(t *testing.T) {
	storage := getAnyTLSDataFrameStorage(anyTLSInitialFramePayloadSize)
	if capacity := cap(storage); capacity != anyTLSInitialFrameBufferSize {
		putAnyTLSDataFrameStorage(storage)
		t.Fatalf("pool-aligned AnyTLS frame has capacity %d, want %d", capacity, anyTLSInitialFrameBufferSize)
	}
	putAnyTLSDataFrameStorage(storage)
	storage = getAnyTLSDataFrameStorage(anyTLSMaxFramePayloadSize)
	if capacity := cap(storage); capacity != anyTLSMaxFrameBufferSize {
		putAnyTLSDataFrameStorage(storage)
		t.Fatalf("large AnyTLS frame has capacity %d, want %d", capacity, anyTLSMaxFrameBufferSize)
	}
	putAnyTLSDataFrameStorage(storage)

	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(7, session)

	parts := [][]byte{
		bytes.Repeat([]byte{1}, 24*1024),
		bytes.Repeat([]byte{2}, 24*1024),
		bytes.Repeat([]byte{3}, 24*1024),
	}
	expected := bytes.Join(parts, nil)
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- stream.WriteMultiBuffer(buf.MultiBuffer{
			buf.FromBytes(parts[0]),
			buf.FromBytes(parts[1]),
			buf.FromBytes(parts[2]),
		})
	}()

	var received []byte
	for _, expectedLength := range []int{anyTLSInitialFramePayloadSize, anyTLSInitialFramePayloadSize, len(expected) - 2*anyTLSInitialFramePayloadSize} {
		command, streamID, payload := readTestAnyTLSFrame(t, clientConn)
		if command != anyTLSCmdPSH || streamID != stream.id || len(payload) != expectedLength {
			t.Fatalf("frame command=%d stream=%d length=%d, want PSH stream=%d length=%d", command, streamID, len(payload), stream.id, expectedLength)
		}
		received = append(received, payload...)
	}
	if !bytes.Equal(received, expected) {
		t.Fatal("packed AnyTLS frames changed payload contents or order")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	session.close()
}

func TestAnyTLSWriteMultiBufferGrowsAfterThreshold(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(9, session)
	stream.downlinkWritten = anyTLSDownlinkGrowAfter
	payload := bytes.Repeat([]byte{0x4d}, anyTLSMaxFramePayloadSize+1)

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- stream.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(payload)})
	}()

	var received []byte
	for _, expectedLength := range []int{anyTLSMaxFramePayloadSize, 1} {
		command, streamID, framePayload := readTestAnyTLSFrame(t, clientConn)
		if command != anyTLSCmdPSH || streamID != stream.id || len(framePayload) != expectedLength {
			t.Fatalf("frame command=%d stream=%d length=%d, want PSH stream=%d length=%d", command, streamID, len(framePayload), stream.id, expectedLength)
		}
		received = append(received, framePayload...)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("grown AnyTLS frames changed payload contents or order")
	}
	if stream.downlinkWritten != anyTLSDownlinkGrowAfter+int64(len(payload)) {
		t.Fatalf("downlink counter=%d, want %d", stream.downlinkWritten, anyTLSDownlinkGrowAfter+int64(len(payload)))
	}
	session.close()
}

func TestAnyTLSWriteMultiBufferPreservesConnectionAccounting(t *testing.T) {
	serverConn, clientConn := stdnet.Pipe()
	defer clientConn.Close()
	counter := new(appstats.Counter)
	countedConn := &internetstat.CounterConnection{Connection: serverConn, WriteCounter: counter}
	session := newAnyTLSServerSession(context.Background(), countedConn, countedConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(11, session)

	parts := [][]byte{
		bytes.Repeat([]byte{1}, 20*1024),
		bytes.Repeat([]byte{2}, 20*1024),
		bytes.Repeat([]byte{3}, 20*1024),
	}
	expected := bytes.Join(parts, nil)
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- stream.WriteMultiBuffer(buf.MultiBuffer{
			buf.FromBytes(parts[0]),
			buf.FromBytes(parts[1]),
			buf.FromBytes(parts[2]),
		})
	}()

	received := 0
	frames := 0
	for received < len(expected) {
		command, streamID, payload := readTestAnyTLSFrame(t, clientConn)
		if command != anyTLSCmdPSH || streamID != stream.id {
			t.Fatalf("unexpected accounted frame: command=%d stream=%d", command, streamID)
		}
		received += len(payload)
		frames++
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	wantWireBytes := int64(len(expected) + frames*anyTLSFrameHeaderSize)
	if counter.Value() != wantWireBytes {
		t.Fatalf("AnyTLS connection counter recorded %d bytes, want %d", counter.Value(), wantWireBytes)
	}
	session.close()
}

func TestAnyTLSUoTPacket(t *testing.T) {
	var packet bytes.Buffer
	destination := net.UDPDestination(net.DomainAddress("dns.example"), 53)
	if err := writeAnyTLSUoTPacket(&packet, false, destination, []byte("query")); err != nil {
		t.Fatal(err)
	}
	address, port, err := anyTLSUoTAddressParser.ReadAddressPort(nil, &packet)
	if err != nil {
		t.Fatal(err)
	}
	var length [2]byte
	if _, err := io.ReadFull(&packet, length[:]); err != nil {
		t.Fatal(err)
	}
	if address.Domain() != "dns.example" || port != 53 || binary.BigEndian.Uint16(length[:]) != 5 || packet.String() != "query" {
		t.Fatalf("address=%s port=%d length=%d payload=%q", address, port, binary.BigEndian.Uint16(length[:]), packet.String())
	}
}

func TestAnyTLSUoTRequestUsesSocksAddressFormat(t *testing.T) {
	tests := []struct {
		name        string
		connect     bool
		destination net.Destination
	}{
		{name: "IPv4", connect: true, destination: net.UDPDestination(net.ParseAddress("192.0.2.1"), 53)},
		{name: "domain", destination: net.UDPDestination(net.DomainAddress("dns.example"), 5353)},
		{name: "IPv6", connect: true, destination: net.UDPDestination(net.ParseAddress("2001:db8::1"), 853)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var request bytes.Buffer
			if test.connect {
				request.WriteByte(1)
			} else {
				request.WriteByte(0)
			}
			if err := anyTLSAddressParser.WriteAddressPort(&request, test.destination.Address, test.destination.Port); err != nil {
				t.Fatal(err)
			}
			connect, destination, err := readAnyTLSUoTRequest(&request)
			if err != nil {
				t.Fatal(err)
			}
			if connect != test.connect || destination != test.destination || request.Len() != 0 {
				t.Fatalf("connect=%v destination=%s remaining=%d", connect, destination, request.Len())
			}
		})
	}
}

func BenchmarkMultiProtocolDetection(b *testing.B) {
	server, user := testMultiServer(b)
	vlessID, anyTLSHash, err := userProtocolKeys(user)
	if err != nil {
		b.Fatal(err)
	}
	credentials := map[string][]byte{
		"trojan": append(append([]byte(nil), user.Account.(*MemoryAccount).Key...), '\r', '\n'),
		"vless":  append([]byte{0}, vlessID[:]...),
		"anytls": anyTLSHash[:],
	}
	for name, credential := range credentials {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if _, _, err := server.detectProtocol(credential); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkAnyTLSSynchronousStreamPipe(b *testing.B) {
	serverConn, clientConn := stdnet.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	session := newAnyTLSServerSession(context.Background(), serverConn, serverConn, testActivity{}, func(*anyTLSStream) {})
	stream := newAnyTLSStream(1, session)
	payload := bytes.Repeat([]byte{0x5a}, 1200)
	readBuffer := make([]byte, len(payload))

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	delivered := make(chan error)
	go func() {
		for range b.N {
			err := stream.deliver(payload)
			delivered <- err
		}
	}()
	for range b.N {
		if _, err := io.ReadFull(stream, readBuffer); err != nil {
			b.Fatal(err)
		}
		if err := <-delivered; err != nil {
			b.Fatal(err)
		}
	}
	stream.abortRemote()
}
