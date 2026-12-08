// did9pfs serves a live 9mint (Tendermint v0.34) hybrid-PQ DID blockchain as
// a native 9P2000 filesystem. It compiles with zero external dependencies for
// both Linux and Plan 9 / 9front (GOOS=plan9 GOARCH=amd64).
//
// Namespace layout:
//
//	/status           (0444) live 9mint chain status JSON
//	/submit           (0666) write signed did_put/did_rotate/did_revoke JSON tx; read last result
//	/dids/            (0555) directory of all committed did:9mint identifiers
//	/dids/<id>        (0444) committed application/did+json document from ABCI
//
// Example on 9front:
//
//	did9pfs -listen 127.0.0.1:5649 -rpc http://127.0.0.1:26657 &
//	mount tcp!127.0.0.1!5649 /n/did
//	cat /n/did/status
//	ls /n/did/dids
//	cat /n/did/dids/<id>
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	tVersion = 100
	rVersion = 101
	tAttach  = 104
	rAttach  = 105
	rError   = 107
	tFlush   = 108
	rFlush   = 109
	tWalk    = 110
	rWalk    = 111
	tOpen    = 112
	rOpen    = 113
	tCreate  = 114
	rCreate  = 115
	tRead    = 116
	rRead    = 117
	tWrite   = 118
	rWrite   = 119
	tClunk   = 120
	rClunk   = 121
	tStat    = 124
	rStat    = 125

	qtDir  = 0x80
	qtFile = 0x00

	dmDir  = 0x80000000
	modeRo = 0o444
	modeRw = 0o666
	modeDr = dmDir | 0o555

	oRead  = 0
	oWrite = 1
	oRdwr  = 2

	defaultMaxMsg = 65536
)

type nodeKind int

const (
	kindRoot nodeKind = iota
	kindStatus
	kindSubmit
	kindDidsDir
	kindDidFile
)

type fsNode struct {
	kind  nodeKind
	name  string
	didID string
}

func (n fsNode) isDir() bool {
	return n.kind == kindRoot || n.kind == kindDidsDir
}

func (n fsNode) mode() uint32 {
	switch n.kind {
	case kindRoot, kindDidsDir:
		return modeDr
	case kindSubmit:
		return modeRw
	default:
		return modeRo
	}
}

func (n fsNode) qid() [13]byte {
	var q [13]byte
	if n.isDir() {
		q[0] = qtDir
	} else {
		q[0] = qtFile
	}
	var path uint64
	switch n.kind {
	case kindRoot:
		path = 1
	case kindStatus:
		path = 2
	case kindSubmit:
		path = 3
	case kindDidsDir:
		path = 4
	case kindDidFile:
		h := fnv.New64a()
		h.Write([]byte("did/" + n.didID))
		path = h.Sum64()
		if path < 10 {
			path += 10
		}
	}
	binary.LittleEndian.PutUint64(q[5:13], path)
	return q
}

type fidState struct {
	node    fsNode
	open    bool
	mode    byte
	readBuf []byte
}

type chainBackend struct {
	rpcURL string
	client *http.Client

	mu         sync.Mutex
	lastSubmit []byte
}

func newChainBackend(rpcURL string) *chainBackend {
	return &chainBackend{
		rpcURL:     strings.TrimRight(rpcURL, "/"),
		client:     &http.Client{Timeout: 15 * time.Second},
		lastSubmit: []byte("{\"hint\":\"write a signed did_put/did_rotate/did_revoke JSON tx to /submit\"}\n"),
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5649", "9P2000 TCP listen address")
	rpc := flag.String("rpc", "http://127.0.0.1:26657", "9mint Tendermint RPC URL")
	flag.Parse()

	backend := newChainBackend(*rpc)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("did9pfs listen %s: %v", *listen, err)
	}
	log.Printf("did9pfs 9P2000 listening on %s -> 9mint RPC %s", *listen, backend.rpcURL)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go serveConn(conn, backend)
	}
}

func serveConn(conn net.Conn, backend *chainBackend) {
	defer conn.Close()
	s := &connSession{
		conn:    conn,
		backend: backend,
		msize:   8192,
		fids:    make(map[uint32]*fidState),
		bootSec: uint32(time.Now().Unix()),
	}
	for {
		frame, err := readFrame(conn, defaultMaxMsg)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("9p read: %v", err)
			}
			return
		}
		if err := s.dispatch(frame); err != nil {
			log.Printf("9p dispatch: %v", err)
			return
		}
	}
}

type connSession struct {
	conn    net.Conn
	backend *chainBackend
	msize   uint32
	fids    map[uint32]*fidState
	bootSec uint32
}

func (s *connSession) dispatch(frame []byte) error {
	if len(frame) < 7 {
		return errors.New("short 9P frame")
	}
	mtype := frame[4]
	tag := binary.LittleEndian.Uint16(frame[5:7])
	body := frame[7:]

	switch mtype {
	case tVersion:
		if len(body) < 6 {
			return s.sendError(tag, "bad Tversion")
		}
		reqMsize := binary.LittleEndian.Uint32(body[0:4])
		if reqMsize > defaultMaxMsg {
			reqMsize = defaultMaxMsg
		}
		if reqMsize < 256 {
			reqMsize = 256
		}
		s.msize = reqMsize
		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, s.msize)
		writeString(&out, "9P2000")
		return s.sendMsg(rVersion, tag, out.Bytes())

	case tAttach:
		if len(body) < 8 {
			return s.sendError(tag, "bad Tattach")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		root := fsNode{kind: kindRoot, name: "/"}
		s.fids[fid] = &fidState{node: root}
		q := root.qid()
		return s.sendMsg(rAttach, tag, q[:])

	case tFlush:
		return s.sendMsg(rFlush, tag, nil)

	case tWalk:
		if len(body) < 10 {
			return s.sendError(tag, "bad Twalk")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		newfid := binary.LittleEndian.Uint32(body[4:8])
		nwname := int(binary.LittleEndian.Uint16(body[8:10]))
		off := 10
		names := make([]string, 0, nwname)
		for i := 0; i < nwname; i++ {
			str, next, err := readString(body, off)
			if err != nil {
				return s.sendError(tag, "bad Twalk name")
			}
			names = append(names, str)
			off = next
		}
		src, ok := s.fids[fid]
		if !ok {
			return s.sendError(tag, "unknown fid")
		}
		cur := src.node
		qids := make([][13]byte, 0, len(names))
		for i, name := range names {
			next, ok := s.walkStep(cur, name)
			if !ok {
				if i == 0 {
					return s.sendError(tag, "file does not exist")
				}
				break
			}
			cur = next
			qids = append(qids, cur.qid())
		}
		if len(qids) == len(names) {
			if newfid == fid {
				src.node = cur
				src.readBuf = nil
			} else {
				s.fids[newfid] = &fidState{node: cur}
			}
		}
		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, uint16(len(qids)))
		for _, q := range qids {
			out.Write(q[:])
		}
		return s.sendMsg(rWalk, tag, out.Bytes())

	case tOpen:
		if len(body) < 5 {
			return s.sendError(tag, "bad Topen")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		mode := body[4]
		st, ok := s.fids[fid]
		if !ok {
			return s.sendError(tag, "unknown fid")
		}
		access := mode & 3
		if st.node.isDir() && access != oRead {
			return s.sendError(tag, "cannot open directory for writing")
		}
		if !st.node.isDir() && st.node.kind != kindSubmit && access != oRead {
			return s.sendError(tag, "read-only file")
		}
		st.open = true
		st.mode = mode
		st.readBuf = nil
		var out bytes.Buffer
		q := st.node.qid()
		out.Write(q[:])
		_ = binary.Write(&out, binary.LittleEndian, s.iounit())
		return s.sendMsg(rOpen, tag, out.Bytes())

	case tCreate:
		if len(body) < 11 {
			return s.sendError(tag, "bad Tcreate")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		name, off, err := readString(body, 4)
		if err != nil || len(body) < off+5 {
			return s.sendError(tag, "bad Tcreate")
		}
		mode := body[off+4]
		st, ok := s.fids[fid]
		if !ok {
			return s.sendError(tag, "unknown fid")
		}
		// Allow Plan 9 rc redirection (> /n/did/submit) onto the existing /submit control file.
		if st.node.kind == kindRoot && name == "submit" {
			st.node = fsNode{kind: kindSubmit, name: "submit"}
			st.open = true
			st.mode = mode
			st.readBuf = nil
			var out bytes.Buffer
			q := st.node.qid()
			out.Write(q[:])
			_ = binary.Write(&out, binary.LittleEndian, s.iounit())
			return s.sendMsg(rCreate, tag, out.Bytes())
		}
		return s.sendError(tag, "read-only directory")

	case tRead:
		if len(body) < 16 {
			return s.sendError(tag, "bad Tread")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		offset := binary.LittleEndian.Uint64(body[4:12])
		count := binary.LittleEndian.Uint32(body[12:16])
		st, ok := s.fids[fid]
		if !ok || !st.open {
			return s.sendError(tag, "fid is not open")
		}
		if offset == 0 || st.readBuf == nil {
			data, err := s.readNode(st.node)
			if err != nil {
				return s.sendError(tag, err.Error())
			}
			st.readBuf = data
		}
		var slice []byte
		if offset < uint64(len(st.readBuf)) {
			end := offset + uint64(count)
			if end > uint64(len(st.readBuf)) {
				end = uint64(len(st.readBuf))
			}
			slice = st.readBuf[offset:end]
		}
		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(slice)))
		out.Write(slice)
		return s.sendMsg(rRead, tag, out.Bytes())

	case tWrite:
		if len(body) < 16 {
			return s.sendError(tag, "bad Twrite")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		count := binary.LittleEndian.Uint32(body[12:16])
		if len(body) < 16+int(count) {
			return s.sendError(tag, "truncated Twrite")
		}
		data := body[16 : 16+count]
		st, ok := s.fids[fid]
		if !ok || !st.open {
			return s.sendError(tag, "fid is not open")
		}
		access := st.mode & 3
		if st.node.kind != kindSubmit || (access != oWrite && access != oRdwr) {
			return s.sendError(tag, "read-only file")
		}
		if err := s.backend.submitTx(data); err != nil {
			return s.sendError(tag, err.Error())
		}
		st.readBuf = nil
		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, count)
		return s.sendMsg(rWrite, tag, out.Bytes())

	case tClunk:
		if len(body) < 4 {
			return s.sendError(tag, "bad Tclunk")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		delete(s.fids, fid)
		return s.sendMsg(rClunk, tag, nil)

	case tStat:
		if len(body) < 4 {
			return s.sendError(tag, "bad Tstat")
		}
		fid := binary.LittleEndian.Uint32(body[0:4])
		st, ok := s.fids[fid]
		if !ok {
			return s.sendError(tag, "unknown fid")
		}
		statBytes := s.encodeStat(st.node, 0)
		var out bytes.Buffer
		_ = binary.Write(&out, binary.LittleEndian, uint16(len(statBytes)))
		out.Write(statBytes)
		return s.sendMsg(rStat, tag, out.Bytes())

	default:
		return s.sendError(tag, "operation not supported")
	}
}

func (s *connSession) walkStep(cur fsNode, name string) (fsNode, bool) {
	if name == "." {
		return cur, true
	}
	if name == ".." {
		if cur.kind == kindDidsDir || cur.kind == kindStatus || cur.kind == kindSubmit {
			return fsNode{kind: kindRoot, name: "/"}, true
		}
		if cur.kind == kindDidFile {
			return fsNode{kind: kindDidsDir, name: "dids"}, true
		}
		return cur, true
	}
	switch cur.kind {
	case kindRoot:
		switch name {
		case "status":
			return fsNode{kind: kindStatus, name: "status"}, true
		case "submit":
			return fsNode{kind: kindSubmit, name: "submit"}, true
		case "dids":
			return fsNode{kind: kindDidsDir, name: "dids"}, true
		}
	case kindDidsDir:
		id := strings.TrimPrefix(name, "did:9mint:")
		if id == "" {
			return fsNode{}, false
		}
		if _, err := s.backend.queryDID(id); err == nil {
			return fsNode{kind: kindDidFile, name: id, didID: id}, true
		}
	}
	return fsNode{}, false
}

func (s *connSession) readNode(n fsNode) ([]byte, error) {
	switch n.kind {
	case kindRoot:
		children := []fsNode{
			{kind: kindStatus, name: "status"},
			{kind: kindSubmit, name: "submit"},
			{kind: kindDidsDir, name: "dids"},
		}
		var buf bytes.Buffer
		for _, c := range children {
			buf.Write(s.encodeStat(c, 0))
		}
		return buf.Bytes(), nil

	case kindDidsDir:
		dids, err := s.backend.listDIDs()
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		for _, full := range dids {
			id := strings.TrimPrefix(full, "did:9mint:")
			buf.Write(s.encodeStat(fsNode{kind: kindDidFile, name: id, didID: id}, 0))
		}
		return buf.Bytes(), nil

	case kindStatus:
		return s.backend.getStatus()

	case kindSubmit:
		s.backend.mu.Lock()
		defer s.backend.mu.Unlock()
		return append([]byte(nil), s.backend.lastSubmit...), nil

	case kindDidFile:
		return s.backend.queryDID(n.didID)
	}
	return nil, errors.New("unknown node")
}

func (s *connSession) encodeStat(n fsNode, length uint64) []byte {
	now := uint32(time.Now().Unix())
	var inner bytes.Buffer
	_ = binary.Write(&inner, binary.LittleEndian, uint16(0)) // type
	_ = binary.Write(&inner, binary.LittleEndian, uint32(0)) // dev
	q := n.qid()
	inner.Write(q[:])
	_ = binary.Write(&inner, binary.LittleEndian, n.mode())
	_ = binary.Write(&inner, binary.LittleEndian, now)
	_ = binary.Write(&inner, binary.LittleEndian, s.bootSec)
	_ = binary.Write(&inner, binary.LittleEndian, length)
	writeString(&inner, n.name)
	writeString(&inner, "9mint")
	writeString(&inner, "9mint")
	writeString(&inner, "9mint")

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint16(inner.Len()))
	out.Write(inner.Bytes())
	return out.Bytes()
}

func (s *connSession) iounit() uint32 {
	if s.msize <= 24 {
		return 1024
	}
	return s.msize - 24
}

func (s *connSession) sendError(tag uint16, msg string) error {
	var out bytes.Buffer
	writeString(&out, msg)
	return s.sendMsg(rError, tag, out.Bytes())
}

func (s *connSession) sendMsg(mtype byte, tag uint16, body []byte) error {
	total := uint32(7 + len(body))
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], total)
	buf[4] = mtype
	binary.LittleEndian.PutUint16(buf[5:7], tag)
	copy(buf[7:], body)
	_, err := s.conn.Write(buf)
	return err
}

func readFrame(r io.Reader, maxSize uint32) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(hdr[:])
	if size < 7 || size > maxSize {
		return nil, fmt.Errorf("invalid 9P frame size %d", size)
	}
	frame := make([]byte, size)
	copy(frame[0:4], hdr[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, err
	}
	return frame, nil
}

func writeString(w *bytes.Buffer, s string) {
	_ = binary.Write(w, binary.LittleEndian, uint16(len(s)))
	w.WriteString(s)
}

func readString(b []byte, off int) (string, int, error) {
	if len(b) < off+2 {
		return "", 0, io.ErrUnexpectedEOF
	}
	n := int(binary.LittleEndian.Uint16(b[off : off+2]))
	off += 2
	if len(b) < off+n {
		return "", 0, io.ErrUnexpectedEOF
	}
	return string(b[off : off+n]), off + n, nil
}

func (b *chainBackend) getStatus() ([]byte, error) {
	var statusResp struct {
		Result struct {
			NodeInfo struct {
				ID      string `json:"id"`
				Network string `json:"network"`
				Moniker string `json:"moniker"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestAppHash     string `json:"latest_app_hash"`
				LatestBlockTime   string `json:"latest_block_time"`
				CatchingUp        bool   `json:"catching_up"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := b.getJSON("/status", &statusResp); err != nil {
		return nil, err
	}
	var netResp struct {
		Result struct {
			NPeers string `json:"n_peers"`
		} `json:"result"`
	}
	_ = b.getJSON("/net_info", &netResp)

	out, _ := json.MarshalIndent(map[string]any{
		"chainId":    statusResp.Result.NodeInfo.Network,
		"moniker":    statusResp.Result.NodeInfo.Moniker,
		"nodeId":     statusResp.Result.NodeInfo.ID,
		"height":     statusResp.Result.SyncInfo.LatestBlockHeight,
		"appHash":    statusResp.Result.SyncInfo.LatestAppHash,
		"blockTime":  statusResp.Result.SyncInfo.LatestBlockTime,
		"catchingUp": statusResp.Result.SyncInfo.CatchingUp,
		"peers":      netResp.Result.NPeers,
	}, "", "  ")
	return append(out, '\n'), nil
}

func (b *chainBackend) listDIDs() ([]string, error) {
	val, code, msg, err := b.abciQuery("/dids")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New(msg)
	}
	var dids []string
	_ = json.Unmarshal(val, &dids)
	return dids, nil
}

func (b *chainBackend) queryDID(id string) ([]byte, error) {
	val, code, msg, err := b.abciQuery("/did/" + id)
	if err != nil {
		return nil, err
	}
	if code != 0 || len(val) == 0 {
		if msg == "" {
			msg = "does not exist"
		}
		return nil, errors.New(msg)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, val, "", "  ") == nil {
		pretty.WriteByte('\n')
		return pretty.Bytes(), nil
	}
	return append(val, '\n'), nil
}

func (b *chainBackend) submitTx(raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !json.Valid(raw) {
		return errors.New("submit expects valid JSON transaction")
	}
	rpcReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "broadcast_tx_commit",
		"params": map[string]any{
			"tx": base64.StdEncoding.EncodeToString(raw),
		},
	}
	reqBytes, _ := json.Marshal(rpcReq)
	resp, err := b.client.Post(b.rpcURL, "application/json", bytes.NewReader(reqBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var rpcResp struct {
		Result struct {
			CheckTx struct {
				Code uint32 `json:"code"`
				Log  string `json:"log"`
			} `json:"check_tx"`
			DeliverTx struct {
				Code uint32 `json:"code"`
				Log  string `json:"log"`
			} `json:"deliver_tx"`
			Hash   string `json:"hash"`
			Height string `json:"height"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return err
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("%s: %s", rpcResp.Error.Message, rpcResp.Error.Data)
	}
	if rpcResp.Result.CheckTx.Code != 0 {
		return fmt.Errorf("check_tx (%d): %s", rpcResp.Result.CheckTx.Code, rpcResp.Result.CheckTx.Log)
	}
	if rpcResp.Result.DeliverTx.Code != 0 {
		return fmt.Errorf("deliver_tx (%d): %s", rpcResp.Result.DeliverTx.Code, rpcResp.Result.DeliverTx.Log)
	}
	res, _ := json.MarshalIndent(map[string]any{
		"ok":     true,
		"height": rpcResp.Result.Height,
		"hash":   rpcResp.Result.Hash,
	}, "", "  ")
	b.mu.Lock()
	b.lastSubmit = append(res, '\n')
	b.mu.Unlock()
	return nil
}

func (b *chainBackend) abciQuery(path string) ([]byte, uint32, string, error) {
	q := fmt.Sprintf("/abci_query?path=%s", url.QueryEscape(`"`+path+`"`))
	var resp struct {
		Result struct {
			Response struct {
				Code  uint32 `json:"code"`
				Log   string `json:"log"`
				Value string `json:"value"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := b.getJSON(q, &resp); err != nil {
		return nil, 0, "", err
	}
	r := resp.Result.Response
	var raw []byte
	if r.Value != "" {
		var err error
		raw, err = base64.StdEncoding.DecodeString(r.Value)
		if err != nil {
			return nil, r.Code, r.Log, err
		}
	}
	return raw, r.Code, r.Log, nil
}

func (b *chainBackend) getJSON(path string, dst any) error {
	resp, err := b.client.Get(b.rpcURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(dst)
}
